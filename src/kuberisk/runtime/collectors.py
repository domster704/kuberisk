"""Нормализация телеметрии с проверкой принадлежности Pod."""
import hashlib
import json
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Any

from kuberisk.domain.models import AuditEvent, Event, FlowEvent, ProcessEvent

NS = 'security-lab'
SA = f'system:serviceaccount:{NS}:kuberisk-probe'
PROFILE = 'security.kuberisk.io/profile'
SUBJECT = 'security.kuberisk.io/subject'
RECEIVER = 'security.kuberisk.io/receiver'

type Json = dict[str, Any]


@dataclass(slots=True)
class ParsedRows:
    """Результат разбора одного потока логов одного Pod."""

    records: list[Json] = field(default_factory=list)
    issues: list[str] = field(default_factory=list)
    heartbeat: datetime | None = None
    audit_file_available: bool | None = None
    lost_events: int = 0
    loss_markers: list[tuple[str, int]] = field(default_factory=list)


def parse_timestamp(value: Any) -> datetime | None:
    """Разбирает ISO timestamp и приводит его к UTC."""
    if not isinstance(value, str) or not value:
        return None

    try:
        stamp = datetime.fromisoformat(value.replace('Z', '+00:00'))
    except ValueError:
        return None

    if stamp.tzinfo is None:
        stamp = stamp.replace(tzinfo=UTC)

    return stamp.astimezone(UTC)


def loss_count(value: Any) -> int:
    """Извлекает число потерянных событий из разных вариантов формата Hubble."""
    if isinstance(value, int) and not isinstance(value, bool):
        return max(value, 1)

    if isinstance(value, dict):
        for key in ('count', 'lost', 'num_events_lost', 'numEventsLost'):
            count = value.get(key)
            if isinstance(count, int) and not isinstance(count, bool):
                return max(count, 1)

    return 1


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

        event = ProcessEvent(
            **common,
            id=identity('tetragon', process['exec_id']),
            time=stamp,
            binary=process['binary'],
            exec_id=process['exec_id'],
            parent_exec_id=process.get('parent_exec_id') or parent.get('exec_id') or '',
            parent_binary=parent.get('binary') or '',
        )

    elif source == 'hubble':
        flow = record.get('flow') or {}
        subject = flow.get('source') or {}
        ip = flow.get('IP') or flow.get('ip') or {}

        if (
                subject.get('namespace') != NS
                or subject.get('pod_name') != name
                or ip.get('source') != pod['status'].get('podIP')
                or f'k8s:{SUBJECT}={meta["labels"][SUBJECT]}' not in subject.get('labels', [])
        ):
            return None

        if (
                flow.get('traffic_direction') != 'EGRESS'
                or flow.get('verdict') not in {'FORWARDED', 'DROPPED'}
        ):
            return None

        if not ip.get('destination'):
            return None

        stamp = flow.get('time') or record['time']

        event = FlowEvent(
            **common,
            id=identity('hubble', flow.get('uuid') or json.dumps(flow, sort_keys=True)),
            time=stamp,
            destination=ip['destination'],
            direction='EGRESS',
            verdict=flow['verdict'],
        )

    elif source == 'audit':
        user = record.get('user') or {}
        extra = user.get('extra') or {}
        obj = record.get('objectRef') or {}

        if (
                record.get('stage') != 'ResponseComplete'
                or record.get('impersonatedUser')
                or user.get('username') != SA
                or obj.get('namespace') != NS
                or obj.get('resource') != 'secrets'
                or extra.get('authentication.kubernetes.io/pod-uid') != [uid]
                or extra.get('authentication.kubernetes.io/pod-name') != [name]
        ):
            return None

        stamp = record['stageTimestamp']

        event = AuditEvent(
            **common,
            id=identity('audit', record['auditID']),
            time=stamp,
            actor=SA,
            verb=record['verb'],
            resource='secrets',
            name=obj.get('name') or '',
            code=record['responseStatus']['code'],
        )

    else:
        raise ValueError('Unknown source')

    created = datetime.fromisoformat(meta['creationTimestamp'])

    if event.time < max(created, now - timedelta(seconds=70)):
        return None

    if event.time > now + timedelta(seconds=5):
        raise ValueError('Future event timestamp')

    return event


def rows(source: str, content: str, now: datetime) -> ParsedRows:
    """
    Разбирает один поток логов.

    Ошибка отдельной записи не прерывает обработку остальных записей.
    Heartbeat проверяется отдельно для каждого Audit Agent.
    Потеря событий Hubble возвращается как диагностическое состояние,
    а не как исключение.
    """
    if source not in {'tetragon', 'hubble', 'audit'}:
        raise ValueError(f'Unknown source: {source}')

    result = ParsedRows()

    for line in content.splitlines():
        if not line.strip():
            continue

        try:
            record = json.loads(line)
        except ValueError:
            # Hubble CLI может писать служебные сообщения в stderr,
            # объединённый с stdout. Такие строки не являются событиями.
            if source == 'hubble' and not line.lstrip().startswith('{'):
                continue

            result.issues.append('invalid_json')
            continue

        if not isinstance(record, dict):
            result.issues.append('invalid_event_object')
            continue

        if source == 'audit':
            agent_error = record.get('audit_agent_error')

            if agent_error:
                error_time = parse_timestamp(record.get('time'))

                # Учитываем только актуальные ошибки. Старые строки из
                # сохранённого лога не должны навсегда блокировать Ready.
                if error_time and timedelta(seconds=0) <= now - error_time <= timedelta(seconds=30):
                    result.issues.append(f'audit_agent_error:{agent_error}')

                continue

            if 'audit_heartbeat' in record:
                heartbeat = parse_timestamp(record.get('audit_heartbeat'))

                if heartbeat is not None and (
                        result.heartbeat is None or heartbeat > result.heartbeat
                ):
                    result.heartbeat = heartbeat
                    available = record.get('audit_file_available')
                    if isinstance(available, bool):
                        result.audit_file_available = available

                continue

        if source == 'hubble':
            lost = record.get('lost_events') or record.get('lostEvents')

            if lost:
                count = loss_count(lost)
                marker = hashlib.sha256(
                    json.dumps(record, sort_keys=True, ensure_ascii=False).encode()
                ).hexdigest()

                result.lost_events += count
                result.loss_markers.append((marker, count))
                continue

            node_status = record.get('node_status') or record.get('nodeStatus')

            if node_status:
                state = node_status.get('state')

                if state in {'NODE_UNAVAILABLE', 'NODE_ERROR', 'NODE_GONE'}:
                    result.issues.append(f'hubble_node_status:{state}')

                continue

        result.records.append(record)

    if source == 'audit':
        if result.heartbeat is None:
            result.issues.append('heartbeat_missing')
        else:
            age = now - result.heartbeat

            if age > timedelta(seconds=20) or age < timedelta(seconds=-5):
                result.issues.append('heartbeat_stale')

        if result.audit_file_available is False:
            result.issues.append('audit_file_unavailable')

    return result
