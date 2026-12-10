"""Partial collector failures must not discard other replicas' records."""

from datetime import UTC, datetime

import pytest

from kuberisk.runtime.controller.source_reader import SourceReader


@pytest.mark.asyncio
async def test_source_reader_keeps_records_when_one_replica_log_fails() -> None:
    class FakeKube:
        async def list(self, path, **params):
            return [
                {
                    "metadata": {"name": "tetragon-good"},
                    "status": {"conditions": [{"type": "Ready", "status": "True"}]},
                },
                {
                    "metadata": {"name": "tetragon-broken"},
                    "status": {"conditions": [{"type": "Ready", "status": "True"}]},
                },
            ]

        async def logs(self, namespace, pod, container):
            if pod == "tetragon-broken":
                raise RuntimeError("synthetic log failure")

            return '{"process_exec":{"process":{"binary":"/bin/sh"}}}\n'

    batch = await SourceReader(FakeKube()).collect(
        "tetragon",
        "kube-system",
        "app.kubernetes.io/name=tetragon",
        "export-stdout",
        2,
    )

    assert len(batch.records) == 1
    assert batch.records[0][1]["process_exec"]["process"]["binary"] == "/bin/sh"
    assert not batch.healthy
    assert any("logs_unavailable:RuntimeError" in issue for issue in batch.issues)


@pytest.mark.asyncio
async def test_audit_agent_health_is_tracked_per_pod() -> None:
    now = datetime.now(UTC).isoformat()

    class FakeKube:
        async def list(self, path, **params):
            return [
                {
                    "metadata": {"name": "audit-ready"},
                    "status": {"conditions": [{"type": "Ready", "status": "True"}]},
                },
                {
                    "metadata": {"name": "audit-unready"},
                    "status": {"conditions": [{"type": "Ready", "status": "False"}]},
                },
            ]

        async def logs(self, namespace, pod, container):
            return f'{{"audit_heartbeat":"{now}","audit_file_available":true}}\n'

    batch = await SourceReader(FakeKube()).collect(
        "audit",
        "security-system",
        "app.kubernetes.io/name=kuberisk-audit",
        "audit",
        2,
    )

    assert batch.audit_agents["audit-ready"] == (True, "ok")
    assert batch.audit_agents["audit-unready"] == (False, "pod_not_ready")
    assert not batch.healthy
