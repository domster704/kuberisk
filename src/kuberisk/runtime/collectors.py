"""Нормализация телеметрии с проверкой принадлежности Pod."""
import hashlib
import json
from datetime import UTC, datetime, timedelta
from typing import Any

from kuberisk.domain.models import AuditEvent, Event, FlowEvent, ProcessEvent

NS = 'security-lab'
SA = f'system:serviceaccount:{NS}:kuberisk-probe'
PROFILE = 'security.kuberisk.io/profile'
SUBJECT = 'security.kuberisk.io/subject'
RECEIVER = 'security.kuberisk.io/receiver'
type Json = dict[str, Any]


def identity(prefix: str, value: str) -> str:
    return prefix + ':' + hashlib.sha256(value.encode()).hexdigest()


def normalize(source: str, record: Json, pod: Json, now: datetime) -> Event | None:
    """Возвращает только событие указанного живого лабораторного Pod."""
    meta = pod['metadata']
    uid, name = meta['uid'], meta['name']
    common = {'namespace': NS, 'pod_uid': uid}
    if source == 'tetragon':
        payload = record.get('process_exec') or {}
        process = payload.get('process') or {}
        subject = process.get('pod') or {}
        if subject.get('uid') != uid or subject.get('namespace') != NS:
            return None
        stamp = record['time']
        parent = payload.get('parent') or {}
        event = ProcessEvent(**common, id=identity('tetragon', process['exec_id']),
                             time=stamp, binary=process['binary'], exec_id=process['exec_id'],
                             parent_exec_id=process.get('parent_exec_id') or parent.get('exec_id') or '',
                             parent_binary=parent.get('binary') or '')
    elif source == 'hubble':
        flow = record.get('flow') or {}
        subject = flow.get('source') or {}
        ip = flow.get('IP') or flow.get('ip') or {}
        if (subject.get('namespace') != NS or subject.get('pod_name') != name
                or ip.get('source') != pod['status'].get('podIP')
                or f'k8s:{SUBJECT}={meta["labels"][SUBJECT]}' not in subject.get('labels', [])):
            return None
        if flow.get('traffic_direction') != 'EGRESS' or flow.get('verdict') not in {'FORWARDED', 'DROPPED'}:
            return None
        if not ip.get('destination'):
            return None
        stamp = flow.get('time') or record['time']
        event = FlowEvent(**common, id=identity('hubble', flow.get('uuid') or json.dumps(flow, sort_keys=True)),
                          time=stamp, destination=ip['destination'], direction='EGRESS', verdict=flow['verdict'])
    elif source == 'audit':
        user = record.get('user') or {}
        extra = user.get('extra') or {}
        obj = record.get('objectRef') or {}
        if (record.get('stage') != 'ResponseComplete' or record.get('impersonatedUser')
                or user.get('username') != SA or obj.get('namespace') != NS
                or obj.get('resource') != 'secrets'
                or extra.get('authentication.kubernetes.io/pod-uid') != [uid]
                or extra.get('authentication.kubernetes.io/pod-name') != [name]):
            return None
        stamp = record['stageTimestamp']
        event = AuditEvent(**common, id=identity('audit', record['auditID']), time=stamp,
                           actor=SA, verb=record['verb'], resource='secrets',
                           name=obj.get('name') or '', code=record['responseStatus']['code'])
    else:
        raise ValueError('Unknown source')
    created = datetime.fromisoformat(meta['creationTimestamp'])
    if event.time < max(created, now - timedelta(seconds=70)):
        return None
    if event.time > now + timedelta(seconds=5):
        raise ValueError('Future event timestamp')
    return event


def rows(source: str, content: str, now: datetime) -> list[Json]:
    """Проверяет сообщения об ошибках и heartbeat Audit."""
    result = []
    heartbeat = None
    for line in content.splitlines():
        if not line.strip():
            continue
        try:
            record = json.loads(line)
        except ValueError:
            # CLI может писать служебные сообщения в stderr, объединённый с stdout.
            if source == 'hubble' and not line.lstrip().startswith('{'):
                continue
            raise ValueError(f'Invalid {source} log line') from None
        if not isinstance(record, dict):
            raise ValueError('Invalid event object')
        if source == 'audit' and record.get('audit_agent_error'):
            raise RuntimeError('Audit agent reported malformed record')
        if source == 'audit' and 'audit_heartbeat' in record:
            heartbeat = datetime.fromisoformat(record['audit_heartbeat'])
            continue
        if source == 'hubble' and (record.get('lost_events') or record.get('lostEvents')):
            raise RuntimeError('Hubble lost events')
        if source == 'hubble' and (record.get('node_status') or record.get('nodeStatus') or {}).get('state') in {'NODE_UNAVAILABLE', 'NODE_ERROR', 'NODE_GONE'}:
            raise RuntimeError('Hubble node unavailable')
        result.append(record)
    if source == 'audit' and (heartbeat is None or now - heartbeat > timedelta(seconds=20)):
        raise RuntimeError('Audit agent heartbeat missing')
    return result
