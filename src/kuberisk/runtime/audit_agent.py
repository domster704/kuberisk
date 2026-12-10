"""Читает локальный audit.log, включая смену inode при ротации."""
import json
import time
from datetime import UTC, datetime, timedelta
from pathlib import Path

PATH = Path('/audit/audit.log')


def project(record: dict) -> dict | None:
    """Оставляет только нужные метаданные лабораторных событий."""
    user = record.get('user') or {}
    obj = record.get('objectRef') or {}
    if (record.get('stage') != 'ResponseComplete'
            or user.get('username') != 'system:serviceaccount:security-lab:kuberisk-probe'
            or obj.get('namespace') != 'security-lab'
            or obj.get('resource') != 'secrets'):
        return None
    extra = user.get('extra') or {}
    return {
        'auditID': record['auditID'], 'stage': record['stage'],
        'stageTimestamp': record['stageTimestamp'], 'verb': record['verb'],
        'objectRef': {k: obj.get(k) for k in ('namespace', 'resource', 'name')},
        'responseStatus': {'code': (record.get('responseStatus') or {}).get('code')},
        'impersonatedUser': bool(record.get('impersonatedUser')),
        'user': {'username': user['username'], 'extra': {
            k: extra.get(k) for k in ('authentication.kubernetes.io/pod-uid',
                                     'authentication.kubernetes.io/pod-name')
        }},
    }


def main() -> None:
    """Следит за файлом без доступа к Kubernetes API."""
    while True:
        try:
            with PATH.open(encoding='utf-8') as file:
                import os
                inode = os.fstat(file.fileno()).st_ino
                heartbeat = 0.0
                while True:
                    position = file.tell()
                    line = file.readline()
                    if line and line.endswith('\n'):
                        try:
                            result = project(json.loads(line))
                            if result and datetime.fromisoformat(result['stageTimestamp']) >= datetime.now(UTC) - timedelta(seconds=90):
                                print(json.dumps(result, ensure_ascii=False), flush=True)
                        except (ValueError, KeyError, TypeError):
                            print('{"audit_agent_error":"invalid_record"}', flush=True)
                        continue
                    if line:
                        file.seek(position)
                    try:
                        stat = PATH.stat()
                    except FileNotFoundError:
                        time.sleep(0.2)
                        continue
                    if stat.st_ino != inode:
                        break
                    if stat.st_size < position:
                        file.seek(0)
                    if time.monotonic() - heartbeat >= 5:
                        print(json.dumps({'audit_heartbeat': datetime.now(UTC).isoformat()}), flush=True)
                        heartbeat = time.monotonic()
                    time.sleep(0.2)
        except FileNotFoundError:
            time.sleep(1)


if __name__ == '__main__':
    main()
