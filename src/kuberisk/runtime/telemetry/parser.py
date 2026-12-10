import hashlib
import json
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Any


@dataclass(slots=True)
class ParsedRows:
    """Parsed records and non-fatal telemetry issues for one collector Pod."""

    records: list[dict[str, Any]] = field(default_factory=list)
    issues: list[str] = field(default_factory=list)
    heartbeat: datetime | None = None
    audit_file_available: bool | None = None
    lost_events: int = 0
    loss_markers: list[tuple[str, int]] = field(default_factory=list)


def parse_timestamp(value: Any) -> datetime | None:
    """Parse an ISO timestamp and normalize it to UTC."""
    if not isinstance(value, str) or not value:
        return None

    try:
        stamp = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None

    if stamp.tzinfo is None:
        stamp = stamp.replace(tzinfo=UTC)

    return stamp.astimezone(UTC)


def loss_count(value: Any) -> int:
    """Extract a lost-event count from supported Hubble payload shapes."""
    if isinstance(value, int) and not isinstance(value, bool):
        return max(value, 1)

    if isinstance(value, dict):
        for key in ("count", "lost", "num_events_lost", "numEventsLost"):
            count = value.get(key)

            if isinstance(count, int) and not isinstance(count, bool):
                return max(count, 1)

    return 1


def rows(source: str, content: str, now: datetime) -> ParsedRows:
    """Parse one log stream without discarding valid records after bad lines."""
    if source not in {"tetragon", "hubble", "audit"}:
        raise ValueError(f"Unknown source: {source}")

    result = ParsedRows()

    for line in content.splitlines():
        if not line.strip():
            continue

        try:
            record = json.loads(line)
        except ValueError:
            # Hubble CLI may write human-readable diagnostics to merged stderr/stdout.
            if source == "hubble" and not line.lstrip().startswith("{"):
                continue

            result.issues.append("invalid_json")
            continue

        if not isinstance(record, dict):
            result.issues.append("invalid_event_object")
            continue

        if source == "audit":
            agent_error = record.get("audit_agent_error")

            if agent_error:
                error_time = parse_timestamp(record.get("time"))

                if error_time and timedelta(0) <= now - error_time <= timedelta(seconds=30):
                    result.issues.append(f"audit_agent_error:{agent_error}")

                continue

            if "audit_heartbeat" in record:
                heartbeat = parse_timestamp(record.get("audit_heartbeat"))

                if heartbeat is not None and (
                    result.heartbeat is None or heartbeat > result.heartbeat
                ):
                    result.heartbeat = heartbeat
                    available = record.get("audit_file_available")

                    if isinstance(available, bool):
                        result.audit_file_available = available

                continue

        if source == "hubble":
            lost = record.get("lost_events") or record.get("lostEvents")

            if lost:
                count = loss_count(lost)
                marker = hashlib.sha256(
                    json.dumps(record, sort_keys=True, ensure_ascii=False).encode()
                ).hexdigest()

                result.lost_events += count
                result.loss_markers.append((marker, count))
                continue

            node_status = record.get("node_status") or record.get("nodeStatus")

            if node_status:
                state = node_status.get("state")

                if state in {"NODE_UNAVAILABLE", "NODE_ERROR", "NODE_GONE"}:
                    result.issues.append(f"hubble_node_status:{state}")

                continue

        result.records.append(record)

    if source == "audit":
        if result.heartbeat is None:
            result.issues.append("heartbeat_missing")
        else:
            age = now - result.heartbeat

            if age > timedelta(seconds=20) or age < timedelta(seconds=-5):
                result.issues.append("heartbeat_stale")

        if result.audit_file_available is False:
            result.issues.append("audit_file_unavailable")

    return result
