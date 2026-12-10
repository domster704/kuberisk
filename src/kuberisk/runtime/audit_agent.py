"""Читает локальный audit.log, включая смену inode при ротации."""
import json
import os
import time
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

PATH = Path('/audit/audit.log')
HEARTBEAT_INTERVAL = 5
RECENT_EVENT_WINDOW = 90


def timestamp() -> datetime:
    return datetime.now(UTC)


def emit_heartbeat(file_available: bool) -> None:
    """Сообщает о состоянии агента и доступности audit.log."""
    print(
        json.dumps(
            {
                'audit_heartbeat': timestamp().isoformat(),
                'audit_file_available': file_available,
            }
        ),
        flush=True,
    )


def emit_error(error: str) -> None:
    """Публикует диагностическую ошибку без содержимого исходной записи."""
    print(
        json.dumps(
            {
                'audit_agent_error': error,
                'time': timestamp().isoformat(),
            }
        ),
        flush=True,
    )


def project(record: dict[str, Any]) -> dict[str, Any] | None:
    """Оставляет только нужные метаданные лабораторных событий."""
    if not isinstance(record, dict):
        raise TypeError('audit record is not an object')

    user = record.get('user') or {}
    obj = record.get('objectRef') or {}

    if (
            record.get('stage') != 'ResponseComplete'
            or user.get('username') != 'system:serviceaccount:security-lab:kuberisk-probe'
            or obj.get('namespace') != 'security-lab'
            or obj.get('resource') != 'secrets'
    ):
        return None

    extra = user.get('extra') or {}
    response = record.get('responseStatus') or {}
    code = response.get('code')

    if not isinstance(code, int):
        raise ValueError('invalid_response_status')

    return {
        'auditID': record['auditID'],
        'stage': record['stage'],
        'stageTimestamp': record['stageTimestamp'],
        'verb': record['verb'],
        'objectRef': {
            key: obj.get(key)
            for key in ('namespace', 'resource', 'name')
        },
        'responseStatus': {'code': code},
        'impersonatedUser': bool(record.get('impersonatedUser')),
        'user': {
            'username': user['username'],
            'extra': {
                key: extra.get(key)
                for key in (
                    'authentication.kubernetes.io/pod-uid',
                    'authentication.kubernetes.io/pod-name',
                )
            },
        },
    }


def main() -> None:
    """Следит за файлом без доступа к Kubernetes API."""
    last_heartbeat = 0.0

    def heartbeat_if_due(file_available: bool) -> None:
        nonlocal last_heartbeat

        current = time.monotonic()

        if current - last_heartbeat >= HEARTBEAT_INTERVAL:
            emit_heartbeat(file_available)
            last_heartbeat = current

    while True:
        try:
            with PATH.open(encoding='utf-8') as file:
                inode = os.fstat(file.fileno()).st_ino

                # Heartbeat отправляется сразу после открытия файла,
                # а затем регулярно даже во время чтения большого лога.
                heartbeat_if_due(True)

                while True:
                    heartbeat_if_due(True)

                    position = file.tell()
                    line = file.readline()

                    if line and line.endswith('\n'):
                        try:
                            result = project(json.loads(line))

                            if result:
                                event_time = datetime.fromisoformat(
                                    result['stageTimestamp'].replace('Z', '+00:00')
                                )

                                if event_time.tzinfo is None:
                                    event_time = event_time.replace(tzinfo=UTC)

                                if event_time >= timestamp() - timedelta(
                                        seconds=RECENT_EVENT_WINDOW
                                ):
                                    print(
                                        json.dumps(result, ensure_ascii=False),
                                        flush=True,
                                    )

                        except (ValueError, KeyError, TypeError):
                            emit_error('invalid_record')

                        continue

                    if line:
                        # Необработанная часть последней строки:
                        # дождёмся её завершения при следующем чтении.
                        file.seek(position)

                    try:
                        stat = PATH.stat()
                    except FileNotFoundError:
                        # Файл удалён при ротации. Закрываем старый inode
                        # и открываем актуальный файл заново.
                        break

                    if stat.st_ino != inode:
                        break

                    if stat.st_size < file.tell():
                        # Файл был усечён без смены inode.
                        file.seek(0)

                    time.sleep(0.2)

        except FileNotFoundError:
            heartbeat_if_due(False)
            time.sleep(1)

        except OSError as exc:
            heartbeat_if_due(False)
            emit_error(type(exc).__name__)
            time.sleep(1)


if __name__ == '__main__':
    main()
