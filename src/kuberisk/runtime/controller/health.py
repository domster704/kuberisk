import hashlib
import json
import time
from collections import Counter, deque
from typing import Any

from kuberisk.runtime.controller.helpers import emit
from kuberisk.runtime.controller.models import SourceBatch


class HealthMonitor:
    """Track collector, per-agent and cleanup health for readiness and metrics."""

    def __init__(self, counts: Counter[str]) -> None:
        self.counts = counts
        self.source_status = {
            name: {"healthy": False, "checked": 0.0, "detail": "not_started", "last_log": 0.0}
            for name in ("tetragon", "hubble", "audit", "targets", "controller", "cleanup")
        }
        self.audit_agents: dict[str, dict[str, Any]] = {}
        self.seen_hubble_loss_ids: set[str] = set()
        self.hubble_loss_order: deque[str] = deque()
        self.seen_invalid_record_ids: set[str] = set()
        self.invalid_record_order: deque[str] = deque()
        self.last_hubble_loss = 0.0

    def set_source_health(self, name: str, healthy: bool, detail: str) -> None:
        now = time.monotonic()
        status = self.source_status[name]
        previous = status["healthy"]
        first_check = not status["checked"]
        status.update(healthy=healthy, checked=now, detail=detail[:300])

        should_log = (
            first_check or previous != healthy or (not healthy and now - status["last_log"] >= 30)
        )

        if should_log:
            emit("source_health", source=name, healthy=healthy, detail=detail[:300])
            status["last_log"] = now

            if not healthy:
                counter = "cleanup_errors" if name == "cleanup" else "collection_errors"
                self.counts[counter] += 1

    def update_audit_agents(self, agents: dict[str, tuple[bool, str]]) -> None:
        now = time.monotonic()
        current = {}

        for name, (healthy, detail) in agents.items():
            previous = self.audit_agents.get(name)
            current[name] = {"healthy": healthy, "checked": now, "detail": detail}

            if previous is None or previous["healthy"] != healthy:
                emit("audit_agent_health", pod=name, healthy=healthy, detail=detail)

        self.audit_agents = current

    def register_hubble_losses(self, batch: SourceBatch) -> None:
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
            self.counts["hubble_lost_events"] += count
            emit("telemetry_loss", source="hubble", lost_events=count, marker=marker[:16])

    def reject_record(self, source: str, record: dict[str, Any], exc: Exception) -> None:
        marker = hashlib.sha256(
            (
                source + ":" + json.dumps(record, sort_keys=True, ensure_ascii=False, default=str)
            ).encode()
        ).hexdigest()

        if marker in self.seen_invalid_record_ids:
            return

        if len(self.invalid_record_order) >= 4096:
            old_marker = self.invalid_record_order.popleft()
            self.seen_invalid_record_ids.discard(old_marker)

        self.invalid_record_order.append(marker)
        self.seen_invalid_record_ids.add(marker)
        self.counts["invalid_events"] += 1
        emit("event_rejected", source=source, error=type(exc).__name__, marker=marker[:16])

    def ready(self, last_cleanup: float, overloaded_until: float) -> bool:
        now = time.monotonic()

        for status in self.source_status.values():
            checked = status["checked"]

            if not status["healthy"] or not checked or now - checked > 15:
                return False

        if not self.audit_agents:
            return False

        for agent in self.audit_agents.values():
            checked = agent["checked"]

            if not agent["healthy"] or not checked or now - checked > 15:
                return False

        return now - last_cleanup <= 15 and now >= overloaded_until

    def metrics(self, now: float | None = None) -> dict[str, int]:
        now = time.monotonic() if now is None else now
        result: dict[str, int] = {}

        for name, status in self.source_status.items():
            checked = status["checked"]
            result[f"source_{name}_healthy"] = int(
                status["healthy"] and checked and now - checked <= 15
            )

        result["audit_agents_total"] = len(self.audit_agents)
        result["audit_agents_healthy"] = sum(
            agent["healthy"] and now - agent["checked"] <= 15
            for agent in self.audit_agents.values()
        )

        return result
