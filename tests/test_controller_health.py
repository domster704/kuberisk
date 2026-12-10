"""Readiness and telemetry health tests for the runtime controller."""

from collections import Counter

from kuberisk.runtime.controller.health import HealthMonitor
from kuberisk.runtime.controller.models import SourceBatch


def test_readiness_requires_all_sources_and_each_audit_agent(monkeypatch) -> None:
    clock = [100.0]
    monkeypatch.setattr("kuberisk.runtime.controller.health.time.monotonic", lambda: clock[0])

    health = HealthMonitor(Counter())

    for source in health.source_status:
        health.set_source_health(source, True, "test")

    health.update_audit_agents(
        {
            "kuberisk-audit-cp1": (True, "ok"),
            "kuberisk-audit-cp2": (False, "heartbeat_stale"),
        }
    )

    assert not health.ready(last_cleanup=100.0, overloaded_until=0.0)

    health.update_audit_agents(
        {
            "kuberisk-audit-cp1": (True, "ok"),
            "kuberisk-audit-cp2": (True, "ok"),
        }
    )

    assert health.ready(last_cleanup=100.0, overloaded_until=0.0)

    clock[0] += 16
    assert not health.ready(last_cleanup=100.0, overloaded_until=0.0)


def test_hubble_loss_markers_are_counted_once() -> None:
    counts = Counter()
    health = HealthMonitor(counts)
    batch = SourceBatch(loss_markers=[("same-marker", 3)])

    health.register_hubble_losses(batch)
    health.register_hubble_losses(batch)

    assert counts["hubble_lost_events"] == 3


def test_health_metrics_include_source_and_audit_agent_state(monkeypatch) -> None:
    monkeypatch.setattr("kuberisk.runtime.controller.health.time.monotonic", lambda: 10.0)
    health = HealthMonitor(Counter())

    health.set_source_health("audit", True, "ok")
    health.update_audit_agents({"audit-cp1": (True, "ok"), "audit-cp2": (False, "stale")})

    metrics = health.metrics()

    assert metrics["source_audit_healthy"] == 1
    assert metrics["audit_agents_total"] == 2
    assert metrics["audit_agents_healthy"] == 1
