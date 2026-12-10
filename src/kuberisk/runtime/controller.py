"""Постоянный лабораторный контроллер: сбор, анализ, регистрация и реагирование."""
from __future__ import annotations

import asyncio
import hashlib
import json
import logging
import time
from collections import Counter
from dataclasses import asdict
from datetime import UTC, datetime, timedelta
from pathlib import Path
from uuid import UUID

import httpx

from kuberisk.application.ports import AnalysisUnavailable
from kuberisk.domain.authorization import (
    PolicyDocument, observed_operations, semantic_delta, validate_report,
)
from kuberisk.domain.models import AuditEvent, Event, FlowEvent, ProcessEvent, Profile
from kuberisk.domain.risk import context_delta, decide
from kuberisk.domain.rules import Window, strongest_window
from kuberisk.infrastructure.deterministic_analyzer import DeterministicScopeAnalyzer
from kuberisk.infrastructure.llm import LLMConfig
from kuberisk.infrastructure.semantic_analyzer import SemanticScopeAnalyzer
from kuberisk.runtime.collectors import NS, PROFILE, RECEIVER, SA, SUBJECT, normalize, rows
from kuberisk.runtime.kube import Json, Kube

PODS = f'/api/v1/namespaces/{NS}/pods'
INCIDENTS = f'/apis/security.kuberisk.io/v1alpha1/namespaces/{NS}/securityincidents'
POLICIES = f'/apis/cilium.io/v2/namespaces/{NS}/ciliumnetworkpolicies'
MANAGED = 'security.kuberisk.io/managed'
EXPIRES = 'security.kuberisk.io/expires-at'
SYSTEM = 'security-system'
LOG = logging.getLogger('kuberisk')


def emit(event: str, **fields: object) -> None:
    """Печатает структурированную диагностику без исходных секретов."""
    print(json.dumps({'event': event, 'time': datetime.now(UTC).isoformat(), **fields},
                     ensure_ascii=False), flush=True)


def is_ready(pod: Json) -> bool:
    return not pod['metadata'].get('deletionTimestamp') and any(
        c['type'] == 'Ready' and c['status'] == 'True'
        for c in pod.get('status', {}).get('conditions', []))


def monitored(pod: Json, config: Json) -> bool:
    """Ограничивает мониторинг выделенными лабораторными Pod."""
    meta = pod['metadata']
    labels = meta.get('labels', {})
    try:
        subject = labels[SUBJECT]
        if str(UUID(subject)) != subject:
            return False
    except (KeyError, ValueError, TypeError):
        return False
    return (meta.get('namespace') == NS and meta['name'].startswith('kr-')
            and labels.get(PROFILE) in config['profiles']
            and pod['spec'].get('serviceAccountName') == 'kuberisk-probe'
            and not pod['spec'].get('hostNetwork', False)
            and pod.get('status', {}).get('phase') == 'Running'
            and bool(pod['status'].get('podIP')) and not meta.get('deletionTimestamp'))


def make_profile(pod: Json, cfg: Json) -> Profile:
    """Привязывает доверенный профиль к текущему UID."""
    return Profile(namespace=NS, pod_uid=pod['metadata']['uid'], impact=cfg['impact'],
                   app_binaries=tuple(cfg['appBinaries']),
                   allowed_networks=tuple(cfg['allowedNetworks']),
                   allowed_secrets=tuple(cfg.get('allowedSecrets', [])), actor=SA)


def incident_name(uid: str, window: Window) -> str:
    signature = uid + ':' + ','.join(sorted(window.hits))
    return 'kr-' + hashlib.sha256(signature.encode()).hexdigest()[:40]


def containment_gate(window: Window, decision: Json, scopes: dict, status: str,
                     cfg: Json, healthy: bool, receiver_ip: str) -> bool:
    """Разрешает только адресную лабораторную меру по независимым условиям."""
    return (healthy and cfg.get('allowContainment') is True and status == 'ok'
            and decision['attack'] is True and decision['risk'] >= 10
            and {'X1', 'X2', 'X3'} <= window.hits.keys()
            and scopes.get('network') == 'not_allowed'
            and all(value != 'uncertain' for value in scopes.values())
            and any(isinstance(event, FlowEvent) and event.id in window.hits['X3']
                    and str(event.destination) == receiver_ip and event.verdict == 'FORWARDED'
                    for event in window.events))


def policy_body(pod: Json, receiver: Json, name: str, expires: datetime) -> Json:
    """Создаёт узкую CNP с уникальной меткой источника и одним получателем."""
    meta = pod['metadata']
    return {
        'apiVersion': 'cilium.io/v2', 'kind': 'CiliumNetworkPolicy',
        'metadata': {'name': name, 'namespace': NS, 'labels': {MANAGED: 'true'},
                     'annotations': {EXPIRES: expires.isoformat()},
                     'ownerReferences': [{'apiVersion': 'v1', 'kind': 'Pod',
                                          'name': meta['name'], 'uid': meta['uid'],
                                          'controller': False, 'blockOwnerDeletion': False}]},
        'spec': {'endpointSelector': {'matchLabels': {SUBJECT: meta['labels'][SUBJECT]}},
                 'enableDefaultDeny': {'ingress': False, 'egress': False},
                 'egressDeny': [{'toEndpoints': [{'matchLabels': {
                     'k8s:io.kubernetes.pod.namespace': NS,
                     RECEIVER: receiver['metadata']['labels'][RECEIVER],
                 }}], 'toPorts': [{'ports': [{'port': '8080', 'protocol': 'TCP'}]}]}]},
    }


async def analyze(window: Window, profile: Profile, cfg: Json, created: datetime,
                  baseline: DeterministicScopeAnalyzer, llm: SemanticScopeAnalyzer) -> Json:
    """Интерпретирует один доверенный документ; эталонная разметка отсутствует."""
    operations = observed_operations(window)
    requested = tuple(sorted(set(operations.values())))
    document = PolicyDocument(id=cfg['documentId'], namespace=NS, pod_uid=profile.pod_uid,
                              audit_actor=profile.actor, verified=True,
                              valid_from=created, valid_until=created + timedelta(hours=24),
                              text=cfg['document'])
    base, chosen = dict.fromkeys(requested, 'uncertain'), dict.fromkeys(requested, 'uncertain')
    report_json = None
    status = 'not_applicable'
    elapsed = 0.0
    evidence = {event.id: event for event in window.events}
    if requested and all(document.applies_to(evidence[key]) for key in operations):
        report = await baseline.analyze(document, requested)
        base = validate_report(report, document, requested)
        chosen = base
        start = time.perf_counter()
        try:
            report = await llm.analyze(document, requested)
            chosen = validate_report(report, document, requested)
            report_json = report.model_dump(mode='json')
            status = 'ok'
        except AnalysisUnavailable:
            status = 'unavailable'
        except ValueError:
            status = 'rejected'
        elapsed = (time.perf_counter() - start) * 1000
    # Повторяет расчёт v0.3.1 без Oracle и без знания правильных ответов.
    deltas = {'B': 0, 'B_context': context_delta(window, profile),
              'B_text': semantic_delta(base), 'C': semantic_delta(chosen)}
    decisions = {method: asdict(decide(window, profile, delta)) for method, delta in deltas.items()}
    return {'methods': decisions, 'deltas': deltas, 'scopes': {'B_text': base, 'C': chosen},
            'llmStatus': status, 'llmMs': elapsed, 'llmReport': report_json,
            'documentId': document.id,
            'documentSha256': hashlib.sha256(document.text.encode()).hexdigest()}


class Controller:
    """Одна реплика контроллера с ограниченным буфером и отдельным анализатором."""

    def __init__(self, kube: Kube, config: Json, llm: SemanticScopeAnalyzer) -> None:
        self.kube, self.config, self.llm = kube, config, llm
        self.baseline = DeterministicScopeAnalyzer()
        self.events: dict[str, dict[str, Event]] = {}
        self.pending: dict[str, float] = {}
        self.done: dict[str, str] = {}
        self.queued: set[str] = set()
        self.queue: asyncio.Queue[tuple[Json, Window, str]] = asyncio.Queue(maxsize=64)
        self.last_ok = 0.0
        self.last_cleanup = 0.0
        self.healthy = False
        self.counts = Counter()
        ttl = config['response']['ttlSeconds']
        if not isinstance(ttl, int) or not 15 <= ttl <= 300:
            raise ValueError('TTL must be in 15..300 seconds')

    def ready(self) -> bool:
        return (self.healthy and time.monotonic() - self.last_ok < 15
                and time.monotonic() - self.last_cleanup < 15)

    async def source(self, kind: str, namespace: str, selector: str, container: str,
                     expected: int) -> list[tuple[str, Json]]:
        """Читает все ожидаемые реплики источника, не только одну."""
        pods = await self.kube.list(f'/api/v1/namespaces/{namespace}/pods', labelSelector=selector)
        ready = [pod for pod in pods if is_ready(pod)]
        if len(ready) != expected:
            raise RuntimeError(f'{kind}: ready={len(ready)}, expected={expected}')
        logs = await asyncio.gather(*(self.kube.logs(namespace, p['metadata']['name'], container)
                                      for p in ready))
        now = datetime.now(UTC)
        return [(kind, record) for content in logs for record in rows(kind, content, now)]

    async def poll(self) -> None:
        """Непрерывный сбор с перекрытием интервалов и дедупликацией."""
        while True:
            try:
                cfg = self.config['sources']
                batches = await asyncio.gather(
                    self.source('tetragon', 'kube-system', 'app.kubernetes.io/name=tetragon',
                                'export-stdout', cfg['tetragon']),
                    self.source('hubble', SYSTEM, 'app.kubernetes.io/name=kuberisk-hubble',
                                'hubble', 1),
                    self.source('audit', SYSTEM, 'app.kubernetes.io/name=kuberisk-audit',
                                'audit', cfg['audit']),
                    self.kube.list(PODS),
                )
                pods = [p for p in batches[3] if monitored(p, self.config)]
                live = {p['metadata']['uid'] for p in pods}
                now = datetime.now(UTC)
                self.events = {uid: values for uid, values in self.events.items() if uid in live}
                self.done = {name: uid for name, uid in self.done.items() if uid in live}
                for pod in pods:
                    uid = pod['metadata']['uid']
                    values = self.events.setdefault(uid, {})
                    for batch in batches[:3]:
                        for source, record in batch:
                            event = normalize(source, record, pod, now)
                            if event is not None and event.id not in values:
                                values[event.id] = event
                                self.counts[f'events_{event.kind}'] += 1
                                emit('observed', pod=pod['metadata']['name'], kind=event.kind,
                                     id=event.id, binary=event.binary if isinstance(event, ProcessEvent) else None,
                                     code=event.code if isinstance(event, AuditEvent) else None,
                                     verdict=event.verdict if isinstance(event, FlowEvent) else None,
                                     destination=str(event.destination) if isinstance(event, FlowEvent) else None)
                    self.events[uid] = {key: event for key, event in values.items()
                                        if event.time >= now - timedelta(seconds=70)}
                    if len(self.events[uid]) > 1024:
                        self.events[uid].clear()
                        raise RuntimeError('Per-pod buffer overflow')
                self.healthy, self.last_ok = True, time.monotonic()
                current = set()
                for pod in pods:
                    uid = pod['metadata']['uid']
                    profile = make_profile(pod, self.config['profiles'][pod['metadata']['labels'][PROFILE]])
                    window = strongest_window(tuple(self.events[uid].values()), profile)
                    if not window.candidate:
                        continue
                    name = incident_name(uid, window)
                    current.add(name)
                    if name in self.done or name in self.queued:
                        continue
                    first = self.pending.setdefault(name, time.monotonic())
                    if time.monotonic() - first < 5:
                        continue
                    if self.queue.full():
                        self.healthy = False
                        self.counts['queue_full'] += 1
                        continue
                    self.queued.add(name)
                    self.queue.put_nowait((pod, window, name))
                self.pending = {name: first for name, first in self.pending.items() if name in current}
            except Exception as exc:
                self.healthy = False
                self.counts['collection_errors'] += 1
                emit('collection_error', error=type(exc).__name__, detail=str(exc)[:300])
            await asyncio.sleep(3)

    async def target(self, pod: Json) -> tuple[Json, Json] | None:
        """Перепроверяет UID, уникальность селектора и текущий IP получателя."""
        meta = pod['metadata']
        current = await self.kube.get(f'{PODS}/{meta["name"]}')
        if (not current or not monitored(current, self.config)
                or current['metadata']['uid'] != meta['uid']
                or current['metadata']['labels'].get(SUBJECT) != meta['labels'][SUBJECT]
                or current['metadata']['labels'].get(PROFILE) != meta['labels'][PROFILE]):
            return None
        selected = await self.kube.list(PODS, labelSelector=f'{SUBJECT}={meta["labels"][SUBJECT]}')
        receivers = await self.kube.list(PODS, labelSelector=f'{RECEIVER}=lab')
        if (len(selected) != 1 or selected[0]['metadata']['uid'] != meta['uid']
                or len(receivers) != 1 or receivers[0]['metadata']['name'] != 'kuberisk-receiver'
                or receivers[0]['metadata'].get('labels', {}).get('app.kubernetes.io/component') != 'receiver'
                or receivers[0]['metadata'].get('labels', {}).get('app.kubernetes.io/part-of') != 'kuberisk-lab'
                or not is_ready(receivers[0]) or not receivers[0]['status'].get('podIP')):
            return None
        return current, receivers[0]

    async def process(self, pod: Json, window: Window, name: str) -> None:
        """Публикует инцидент до попытки воздействия на сеть."""
        if await self.kube.get(f'{INCIDENTS}/{name}') is not None:
            return
        meta = pod['metadata']
        cfg = self.config['profiles'][meta['labels'][PROFILE]]
        profile = make_profile(pod, cfg)
        result = await analyze(window, profile, cfg, datetime.fromisoformat(meta['creationTimestamp']),
                               self.baseline, self.llm)
        c = result['methods']['C']
        response = {'state': 'not_eligible', 'action': 'notify', 'reason': 'guard'}
        body = {'apiVersion': 'security.kuberisk.io/v1alpha1', 'kind': 'SecurityIncident',
                'metadata': {'name': name, 'namespace': NS, 'labels': {MANAGED: 'true'}},
                'spec': {**result, 'pod': {'name': meta['name'], 'uid': meta['uid'],
                                         'profile': meta['labels'][PROFILE]},
                         'risk': c['risk'], 'attack': c['attack'], 'features': sorted(window.hits),
                         'score': window.score, 'response': {'state': 'pending'},
                         'firstEventAt': min(e.time for e in window.events).isoformat(),
                         'lastEventAt': max(e.time for e in window.events).isoformat(),
                         'evidence': [e.model_dump(mode='json') for e in window.events if e.id in window.evidence]}}
        if not await self.kube.create(INCIDENTS, body):
            return
        self.counts['incidents'] += 1
        try:
            target = await self.target(pod) if cfg.get('allowContainment') is True else None
            fresh = datetime.now(UTC) - min(e.time for e in window.events if e.id in window.evidence) < timedelta(seconds=60)
            if target and containment_gate(window, c, result['scopes']['C'], result['llmStatus'],
                                           cfg, self.ready() and fresh, target[1]['status']['podIP']):
                if not self.config['response']['enabled']:
                    response = {'state': 'dry_run', 'action': 'deny_lab_receiver'}
                else:
                    expiry = datetime.now(UTC) + timedelta(seconds=self.config['response']['ttlSeconds'])
                    # Отдельное имя для каждого набора признаков, один инцидент на UID+признаки.
                    if await self.kube.create(POLICIES, policy_body(*target, name, expiry)):
                        response = {'state': 'policy_created', 'action': 'deny_lab_receiver',
                                    'policyName': name, 'expiresAt': expiry.isoformat()}
                        self.counts['policies_created'] += 1
                    else:
                        response = {'state': 'conflict', 'action': 'notify'}
            elif result['llmStatus'] != 'ok':
                response['reason'] = 'llm_not_validated'
        except Exception as exc:
            response = {'state': 'error', 'action': 'notify', 'reason': type(exc).__name__}
        await self.kube.patch(f'{INCIDENTS}/{name}', {'spec': {'response': response}})
        emit('incident', name=name, pod=meta['name'], risk=c['risk'], attack=c['attack'], response=response)

    async def worker(self) -> None:
        """Выполняет LLM-анализ независимо от сбора и очистки политик."""
        while True:
            pod, window, name = await self.queue.get()
            try:
                await self.process(pod, window, name)
                self.done[name] = pod['metadata']['uid']
            except Exception as exc:
                self.counts['analysis_errors'] += 1
                emit('analysis_error', name=name, error=type(exc).__name__, detail=str(exc)[:300])
            finally:
                self.queued.discard(name)
                self.queue.task_done()

    async def reap_once(self) -> None:
        """Удаляет только политики с нашей меткой и истёкшим TTL."""
        policies = await self.kube.list(POLICIES, labelSelector=f'{MANAGED}=true')
        for policy in policies:
            meta = policy['metadata']
            if meta.get('labels', {}).get(MANAGED) != 'true':
                continue
            try:
                expired = datetime.fromisoformat(meta['annotations'][EXPIRES]) <= datetime.now(UTC)
            except (KeyError, ValueError, TypeError):
                expired = True
            if expired or not self.config['response']['enabled']:
                await self.kube.delete(f'{POLICIES}/{meta["name"]}', meta['uid'])
                remaining = await self.kube.get(f'{POLICIES}/{meta["name"]}')
                if remaining is None or remaining['metadata']['uid'] != meta['uid']:
                    self.counts['policies_removed'] += 1
                    emit('policy_removed', name=meta['name'])
        self.last_cleanup = time.monotonic()

    async def janitor(self) -> None:
        """Удаляет истёкшие политики независимо от скорости LLM."""
        while True:
            try:
                await self.reap_once()
            except Exception as exc:
                self.last_cleanup = 0.0
                self.counts['cleanup_errors'] += 1
                emit('cleanup_error', error=type(exc).__name__)
            await asyncio.sleep(2)

    async def http(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        """Минимальные probes и Prometheus exposition."""
        try:
            request = await asyncio.wait_for(reader.readuntil(b'\r\n\r\n'), timeout=2)
            path = request.split(b' ', 2)[1]
            status = '200 OK'
            content = 'ok\n'
            if path == b'/readyz' and not self.ready():
                status, content = '503 Service Unavailable', 'not ready\n'
            elif path == b'/metrics':
                metrics = {'ready': int(self.ready()), 'queue_depth': self.queue.qsize(), **self.counts}
                content = ''.join(f'kuberisk_{key} {value}\n' for key, value in metrics.items())
            elif path not in {b'/healthz', b'/readyz'}:
                status, content = '404 Not Found', 'not found\n'
            payload = content.encode()
            writer.write(f'HTTP/1.1 {status}\r\nContent-Type: text/plain\r\nContent-Length: {len(payload)}\r\nConnection: close\r\n\r\n'.encode() + payload)
            await writer.drain()
        except (TimeoutError, asyncio.IncompleteReadError, asyncio.LimitOverrunError, IndexError, OSError):
            pass
        finally:
            writer.close()
            await writer.wait_closed()

    async def run(self) -> None:
        server = await asyncio.start_server(self.http, '0.0.0.0', 8080, limit=8192)
        async with server, asyncio.TaskGroup() as group:
            group.create_task(server.serve_forever())
            group.create_task(self.poll())
            group.create_task(self.worker())
            group.create_task(self.janitor())


async def main() -> None:
    config = json.loads(Path('/config/runtime.json').read_text(encoding='utf-8'))
    llm_config = LLMConfig.from_env()
    kube = Kube()
    async with kube.client, httpx.AsyncClient(timeout=llm_config.timeout, trust_env=False) as client:
        await Controller(kube, config, SemanticScopeAnalyzer(client, llm_config)).run()


if __name__ == '__main__':
    asyncio.run(main())
