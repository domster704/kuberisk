import json
from pathlib import Path

import pytest

from kuberisk.application.live_experiment import (
    Capture,
    build_profile,
    collect_events,
    verify_telemetry,
)
from kuberisk.domain.rules import strongest_window
from kuberisk.infrastructure.collectors.audit import AuditCollector
from kuberisk.infrastructure.collectors.hubble import HubbleCollector
from kuberisk.infrastructure.collectors.tetragon import TetragonCollector


@pytest.fixture
def capture() -> Capture:
    """Создаёт метаданные лабораторного эксперимента."""
    return Capture(
        scenario="network-allowed",
        namespace="security-lab",
        pod_name="probe-test",
        pod_uid="pod-uid-1",
        pod_ip="10.42.3.10",
        node_name="k3s-worker1",
        actor="system:serviceaccount:security-lab:kuberisk-probe",
        api_ip="192.168.69.161",
        receiver_ip="10.42.4.20",
        started_at="2026-12-09T19:00:00Z",
        finished_at="2026-12-09T19:00:30Z",
    )


def process_record(
    binary: str,
    exec_id: str,
    parent_binary: str,
    parent_id: str,
    timestamp: str,
) -> dict:
    """Создаёт событие в формате Tetragon."""
    return {
        "time": timestamp,
        "process_exec": {
            "process": {
                "binary": binary,
                "exec_id": exec_id,
                "parent_exec_id": parent_id,
                "pod": {
                    "namespace": "security-lab",
                    "name": "probe-test",
                    "uid": "pod-uid-1",
                },
            },
            "parent": {
                "binary": parent_binary,
                "exec_id": parent_id,
            },
        },
    }


@pytest.fixture
def shell_record() -> dict:
    """Создаёт событие запуска командной оболочки."""
    return process_record(
        binary="/bin/sh",
        exec_id="shell-1",
        parent_binary="/usr/local/bin/python3.13",
        parent_id="python-1",
        timestamp="2026-12-09T19:00:01Z",
    )


@pytest.fixture
def client_record() -> dict:
    """Создаёт событие запуска сетевого клиента."""
    return process_record(
        binary="/usr/bin/curl",
        exec_id="curl-1",
        parent_binary="/bin/sh",
        parent_id="shell-1",
        timestamp="2026-12-09T19:00:02Z",
    )


@pytest.fixture
def flow_record() -> dict:
    """Создаёт событие в формате Hubble JSON."""
    return {
        "flow": {
            "uuid": "flow-1",
            "time": "2026-12-09T19:00:03Z",
            "verdict": "FORWARDED",
            "traffic_direction": "EGRESS",
            "IP": {
                "source": "10.42.3.10",
                "destination": "10.42.4.20",
            },
            "source": {
                "namespace": "security-lab",
                "pod_name": "probe-test",
            },
        },
    }


@pytest.fixture
def audit_record() -> dict:
    """Создаёт событие Kubernetes Audit от ServiceAccount."""
    return {
        "auditID": "audit-1",
        "level": "Metadata",
        "stage": "ResponseComplete",
        "stageTimestamp": "2026-12-09T19:00:04Z",
        "verb": "get",
        "user": {
            "username": ("system:serviceaccount:security-lab:kuberisk-probe"),
            "extra": {
                "authentication.kubernetes.io/pod-uid": ["pod-uid-1"],
                "authentication.kubernetes.io/pod-name": ["probe-test"],
            },
        },
        "objectRef": {
            "namespace": "security-lab",
            "resource": "secrets",
            "name": "kuberisk-fixture",
        },
        "responseStatus": {
            "code": 200,
        },
    }


def test_tetragon(
    capture: Capture,
    shell_record: dict,
) -> None:
    """Проверяет нормализацию process_exec."""
    event = TetragonCollector().normalize(
        shell_record,
        capture,
    )

    assert event is not None
    assert event.binary == "/bin/sh"
    assert event.pod_uid == capture.pod_uid
    assert event.parent_binary == "/usr/local/bin/python3.13"


def test_tetragon_wrong_pod(
    capture: Capture,
    shell_record: dict,
) -> None:
    """Исключает события другого Pod."""
    shell_record["process_exec"]["process"]["pod"]["uid"] = "other"

    assert (
        TetragonCollector().normalize(
            shell_record,
            capture,
        )
        is None
    )


def test_tetragon_exit(capture: Capture) -> None:
    """Игнорирует события завершения процесса."""
    assert (
        TetragonCollector().normalize(
            {"process_exit": {}},
            capture,
        )
        is None
    )


def test_hubble(
    capture: Capture,
    flow_record: dict,
) -> None:
    """Проверяет преобразование исходящего сетевого потока."""
    event = HubbleCollector().normalize(
        flow_record,
        capture,
    )

    assert event is not None
    assert event.destination == capture.receiver_ip
    assert event.direction == "EGRESS"
    assert event.verdict == "FORWARDED"


def test_hubble_wrong_ip(
    capture: Capture,
    flow_record: dict,
) -> None:
    """Исключает поток с несовпадающим IP источника."""
    flow_record["flow"]["IP"]["source"] = "10.42.3.99"

    assert (
        HubbleCollector().normalize(
            flow_record,
            capture,
        )
        is None
    )


def test_hubble_wrong_uid(
    capture: Capture,
    flow_record: dict,
) -> None:
    """Запрещает сопоставление с другим UID Pod."""
    flow_record["flow"]["source"]["pod_uid"] = "another-pod"

    with pytest.raises(ValueError):
        HubbleCollector().normalize(
            flow_record,
            capture,
        )


def test_hubble_lost_events(
    capture: Capture,
) -> None:
    """Обнаруживает сообщение о потере телеметрии."""
    with pytest.raises(ValueError):
        HubbleCollector().normalize(
            {
                "lost_events": {
                    "num_events_lost": 10,
                }
            },
            capture,
        )


def test_audit(
    capture: Capture,
    audit_record: dict,
) -> None:
    """Проверяет нормализацию успешной операции Kubernetes API."""
    event = AuditCollector().normalize(
        audit_record,
        capture,
    )

    assert event is not None
    assert event.pod_uid == capture.pod_uid
    assert event.resource == "secrets"
    assert event.code == 200


def test_audit_admin(
    capture: Capture,
    audit_record: dict,
) -> None:
    """Исключает административные операции вне эксперимента."""
    audit_record["user"]["username"] = "system:admin"

    assert (
        AuditCollector().normalize(
            audit_record,
            capture,
        )
        is None
    )


def test_audit_without_uid(
    capture: Capture,
    audit_record: dict,
) -> None:
    """Не допускает произвольного сопоставления ServiceAccount и Pod."""
    audit_record["user"]["extra"] = {}

    with pytest.raises(ValueError):
        AuditCollector().normalize(
            audit_record,
            capture,
        )


def test_rbac_denied(
    capture: Capture,
    audit_record: dict,
) -> None:
    """Проверяет отсутствие X4 при отклонённом запросе."""
    capture = capture.model_copy(update={"scenario": "rbac-denied"})

    audit_record["objectRef"]["name"] = "kuberisk-denied"
    audit_record["responseStatus"]["code"] = 403

    event = AuditCollector().normalize(
        audit_record,
        capture,
    )

    assert event is not None

    window = strongest_window(
        (event,),
        build_profile(capture),
    )

    assert not window.hits

    verify_telemetry(capture, (event,))


@pytest.mark.asyncio
async def test_full_collection(
    tmp_path: Path,
    capture: Capture,
    shell_record: dict,
    client_record: dict,
    flow_record: dict,
) -> None:
    """Проверяет сквозную нормализацию и корреляцию X1–X3."""
    files = {
        "tetragon.jsonl": [
            shell_record,
            client_record,
        ],
        "hubble.jsonl": [
            flow_record,
        ],
        "audit.jsonl": [],
    }

    for filename, records in files.items():
        (tmp_path / filename).write_text(
            "".join(json.dumps(record) + "\n" for record in records),
            encoding="utf-8",
        )

    events = await collect_events(
        tmp_path,
        capture,
        (
            TetragonCollector(),
            HubbleCollector(),
            AuditCollector(),
        ),
    )

    assert len(events) == 3

    window = strongest_window(
        events,
        build_profile(capture),
    )

    assert set(window.hits) == {
        "X1",
        "X2",
        "X3",
    }

    assert window.score == 5
    assert window.candidate

    verify_telemetry(
        capture,
        events,
    )
