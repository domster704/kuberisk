"""Постоянный лабораторный контроллер: сбор, анализ, регистрация и реагирование."""
from __future__ import annotations

import asyncio
import hashlib
import json
import time
from collections import Counter, deque
from dataclasses import asdict, dataclass, field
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


@dataclass(slots=True)
class SourceBatch:
    """Частичный результат одного источника телеметрии."""
    records: list[tuple[str, Json]] = field(default_factory=list)
    issues: list[str] = field(default_factory=list)
    audit_agents: dict[str, tuple[bool, str]] = field(default_factory=dict)
    loss_markers: list[tuple[str, int]] = field(default_factory=list)
    healthy: bool = False

    @property
    def detail(self) -> str:
        return '; '.join(self.issues[:8]) if self.issues else 'ok'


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
        self.last_cleanup = 0.0
        self.counts = Counter()

        self.source_status = {
            name: {'healthy': False, 'checked': 0.0, 'detail': 'not_started', 'last_log': 0.0}
            for name in ('tetragon', 'hubble', 'audit', 'targets', 'controller', 'cleanup')
        }
        self.audit_agents: dict[str, dict[str, object]] = {}
        self.seen_hubble_loss_ids: set[str] = set()
        self.hubble_loss_order: deque[str] = deque()
        self.seen_invalid_record_ids: set[str] = set()
        self.invalid_record_order: deque[str] = deque()
        self.last_hubble_loss = 0.0
        self.overloaded_until = 0.0

        ttl = config['response']['ttlSeconds']
        if not isinstance(ttl, int) or not 15 <= ttl <= 300:
            raise ValueError('TTL must be in 15..300 seconds')

    def set_source_health(self, name: str, healthy: bool, detail: str) -> None:
        """Обновляет состояние источника и ограничивает повторяющиеся сообщения."""
        now = time.monotonic()
        status = self.source_status[name]
        previous = status['healthy']
        first_check = not status['checked']
        status.update(healthy=healthy, checked=now, detail=detail[:300])

        should_log = (first_check or previous != healthy
                      or (not healthy and now - status['last_log'] >= 30))
        if should_log:
            emit('source_health', source=name, healthy=healthy, detail=detail[:300])
            status['last_log'] = now
            if not healthy:
                self.counts['cleanup_errors' if name == 'cleanup' else 'collection_errors'] += 1

    def update_audit_agents(self, agents: dict[str, tuple[bool, str]]) -> None:
        """Обновляет состояние каждого Audit Agent отдельно."""
        now = time.monotonic()
        current = {}
        for name, (healthy, detail) in agents.items():
            previous = self.audit_agents.get(name)
            current[name] = {'healthy': healthy, 'checked': now, 'detail': detail}
            if previous is None or previous['healthy'] != healthy:
                emit('audit_agent_health', pod=name, healthy=healthy, detail=detail)
        self.audit_agents = current

    def register_hubble_losses(self, batch: SourceBatch) -> None:
        """Учитывает каждое сообщение о потере событий Hubble только один раз."""
        now = time.monotonic()
        for marker, count in batch.loss_markers:
            if marker in self.seen_hubble_loss_ids:
                continue
            if len(self.hubble_loss_order) >= 4096:
                old_marker = self.hubble_loss_order.popleft()
                self.seen_hubble_loss_ids.discard(old_marker)
            self.hubble_loss_order.append(marker)
            self.seen_hubble_loss_ids.add(marker)
            self.last_hubble_loss = now
            self.counts['hubble_lost_events'] += count
            emit('telemetry_loss', source='hubble', lost_events=count, marker=marker[:16])

    def reject_record(self, source: str, record: Json, exc: Exception) -> None:
        """Учитывает некорректную запись один раз, не прерывая сбор остальных."""
        marker = hashlib.sha256(
            (source + ':' + json.dumps(record, sort_keys=True, ensure_ascii=False,
                                       default=str)).encode()
        ).hexdigest()
        if marker in self.seen_invalid_record_ids:
            return
        if len(self.invalid_record_order) >= 4096:
            old_marker = self.invalid_record_order.popleft()
            self.seen_invalid_record_ids.discard(old_marker)
        self.invalid_record_order.append(marker)
        self.seen_invalid_record_ids.add(marker)
        self.counts['invalid_events'] += 1
        emit('event_rejected', source=source, error=type(exc).__name__, marker=marker[:16])

    def ready(self) -> bool:
        """Ready только при исправных источниках, Audit Agents и очистке политик."""
        now = time.monotonic()
        for status in self.source_status.values():
            checked = status['checked']
            if not status['healthy'] or not checked or now - checked > 15:
                return False
        if not self.audit_agents:
            return False
        for agent in self.audit_agents.values():
            checked = agent['checked']
            if not agent['healthy'] or not checked or now - checked > 15:
                return False
        if now - self.last_cleanup > 15 or now < self.overloaded_until:
            return False
        return True

    async def source(self, kind: str, namespace: str, selector: str, container: str,
                     expected: int) -> SourceBatch:
        """Читает все реплики; сбой одного Pod не отменяет остальные."""
        pods = await self.kube.list(f'/api/v1/namespaces/{namespace}/pods',
                                    labelSelector=selector)
        ready = [pod for pod in pods if is_ready(pod)]
        batch = SourceBatch()

        if len(pods) != expected:
            batch.issues.append(f'{kind}:pods={len(pods)}, expected={expected}')
        if len(ready) != expected:
            batch.issues.append(f'{kind}:ready={len(ready)}, expected={expected}')

        for pod in pods:
            if not is_ready(pod) and kind == 'audit':
                batch.audit_agents[pod['metadata']['name']] = (False, 'pod_not_ready')

        logs = await asyncio.gather(
            *(self.kube.logs(namespace, pod['metadata']['name'], container) for pod in ready),
            return_exceptions=True,
        )
        now = datetime.now(UTC)

        for pod, content in zip(ready, logs):
            name = pod['metadata']['name']
            if isinstance(content, Exception):
                detail = f'logs_unavailable:{type(content).__name__}'
                batch.issues.append(f'{name}:{detail}')
                if kind == 'audit':
                    batch.audit_agents[name] = (False, detail)
                continue

            parsed = rows(kind, content, now)
            batch.records.extend((kind, record) for record in parsed.records)
            batch.issues.extend(f'{name}:{issue}' for issue in parsed.issues)

            if kind == 'audit':
                healthy = not parsed.issues
                detail = ';'.join(parsed.issues) if parsed.issues else 'ok'
                batch.audit_agents[name] = (healthy, detail)
            elif kind == 'hubble':
                batch.loss_markers.extend(parsed.loss_markers)

        batch.healthy = (len(pods) == expected and len(ready) == expected
                         and not batch.issues)
        if kind == 'audit':
            batch.healthy = (batch.healthy and len(batch.audit_agents) == expected
                             and all(healthy for healthy, _ in batch.audit_agents.values()))
        return batch

    async def poll(self) -> None:
        """Непрерывный сбор; сбой одного источника не прерывает остальные."""
        while True:
            try:
                cfg = self.config['sources']
                results = await asyncio.gather(
                    self.source('tetragon', 'kube-system', 'app.kubernetes.io/name=tetragon',
                                'export-stdout', cfg['tetragon']),
                    self.source('hubble', SYSTEM, 'app.kubernetes.io/name=kuberisk-hubble',
                                'hubble', 1),
                    self.source('audit', SYSTEM, 'app.kubernetes.io/name=kuberisk-audit',
                                'audit', cfg['audit']),
                    self.kube.list(PODS),
                    return_exceptions=True,
                )

                batches: dict[str, SourceBatch] = {}
                for kind, result in zip(('tetragon', 'hubble', 'audit'), results[:3]):
                    if isinstance(result, Exception):
                        self.set_source_health(kind, False,
                                               f'{type(result).__name__}:{str(result)[:200]}')
                        continue

                    batch = result
                    batches[kind] = batch
                    if kind == 'audit':
                        self.update_audit_agents(batch.audit_agents)

                    if kind == 'hubble':
                        self.register_hubble_losses(batch)
                        recent_loss = (self.last_hubble_loss > 0
                                       and time.monotonic() - self.last_hubble_loss < 15)
                        healthy = batch.healthy and not recent_loss
                        detail = 'recent_hubble_event_loss' if recent_loss and batch.healthy else batch.detail
                    else:
                        healthy, detail = batch.healthy, batch.detail

                    self.set_source_health(kind, healthy, detail)

                pod_result = results[3]
                if isinstance(pod_result, Exception):
                    detail = f'{type(pod_result).__name__}:{str(pod_result)[:200]}'
                    self.set_source_health('targets', False, detail)
                    self.set_source_health('controller', False, 'unable_to_list_lab_pods')
                    await asyncio.sleep(3)
                    continue

                self.set_source_health('targets', True, 'ok')
                pods = [pod for pod in pod_result if monitored(pod, self.config)]
                live = {pod['metadata']['uid'] for pod in pods}
                now = datetime.now(UTC)

                self.events = {uid: values for uid, values in self.events.items() if uid in live}
                self.done = {name: uid for name, uid in self.done.items() if uid in live}

                for pod in pods:
                    uid = pod['metadata']['uid']
                    values = self.events.setdefault(uid, {})

                    # Используем все доступные записи, даже если другой источник
                    # в этом цикле сообщил о проблеме.
                    for batch in batches.values():
                        for source_name, record in batch.records:
                            try:
                                event = normalize(source_name, record, pod, now)
                            except Exception as exc:
                                self.reject_record(source_name, record, exc)
                                continue

                            if event is not None and event.id not in values:
                                values[event.id] = event
                                self.counts[f'events_{event.kind}'] += 1
                                emit('observed', pod=pod['metadata']['name'], kind=event.kind,
                                     id=event.id,
                                     binary=event.binary if isinstance(event, ProcessEvent) else None,
                                     code=event.code if isinstance(event, AuditEvent) else None,
                                     verdict=event.verdict if isinstance(event, FlowEvent) else None,
                                     destination=str(event.destination) if isinstance(event, FlowEvent) else None)

                    self.events[uid] = {key: event for key, event in values.items()
                                        if event.time >= now - timedelta(seconds=70)}
                    if len(self.events[uid]) > 1024:
                        self.events[uid].clear()
                        raise RuntimeError('Per-pod buffer overflow')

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
                        self.overloaded_until = max(self.overloaded_until, time.monotonic() + 15)
                        self.counts['queue_full'] += 1
                        continue

                    self.queued.add(name)
                    self.queue.put_nowait((pod, window, name))

                self.pending = {name: first for name, first in self.pending.items() if name in current}
                self.set_source_health('controller', True, 'ok')

            except Exception as exc:
                self.set_source_health('controller', False,
                                       f'{type(exc).__name__}:{str(exc)[:200]}')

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
            fresh = datetime.now(UTC) - min(e.time for e in window.events if e.id in window.evidence) < timedelta(
                seconds=60)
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
        self.set_source_health('cleanup', True, 'ok')

    async def janitor(self) -> None:
        """Удаляет истёкшие политики независимо от скорости LLM."""
        while True:
            try:
                await self.reap_once()
            except Exception as exc:
                self.last_cleanup = 0.0
                self.set_source_health('cleanup', False,
                                       f'{type(exc).__name__}:{str(exc)[:200]}')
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
                now = time.monotonic()
                metrics = {'ready': int(self.ready()), 'queue_depth': self.queue.qsize(), **self.counts}
                for name, source_status in self.source_status.items():
                    checked = source_status['checked']
                    metrics[f'source_{name}_healthy'] = int(
                        source_status['healthy'] and checked and now - checked <= 15)
                metrics['audit_agents_total'] = len(self.audit_agents)
                metrics['audit_agents_healthy'] = sum(
                    agent['healthy'] and now - agent['checked'] <= 15
                    for agent in self.audit_agents.values())
                content = ''.join(f'kuberisk_{key} {value}\n' for key, value in metrics.items())
            elif path not in {b'/healthz', b'/readyz'}:
                status, content = '404 Not Found', 'not found\n'

            payload = content.encode()
            writer.write(
                f'HTTP/1.1 {status}\r\nContent-Type: text/plain\r\nContent-Length: {len(payload)}\r\nConnection: close\r\n\r\n'.encode() + payload)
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
