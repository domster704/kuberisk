import hashlib
import json
from datetime import datetime, timedelta
from typing import Any

from kuberisk.domain.models import AuditEvent, Event, FlowEvent, ProcessEvent
from kuberisk.runtime.telemetry.constants import NS, SA, SUBJECT

Json = dict[str, Any]


def identity(prefix: str, value: str) -> str:
    return prefix + ":" + hashlib.sha256(value.encode()).hexdigest()


def normalize(source: str, record: Json, pod: Json, now: datetime) -> Event | None:
    """Return an event only when its source identity matches the live lab Pod."""
    meta = pod["metadata"]
    uid, name = meta["uid"], meta["name"]
    common = {"namespace": NS, "pod_uid": uid}

    if source == "tetragon":
        payload = record.get("process_exec") or {}
        process = payload.get("process") or {}
        subject = process.get("pod") or {}

        if subject.get("uid") != uid or subject.get("namespace") != NS:
            return None

        parent = payload.get("parent") or {}
        event = ProcessEvent(
            **common,
            id=identity("tetragon", process["exec_id"]),
            time=record["time"],
            binary=process["binary"],
            exec_id=process["exec_id"],
            parent_exec_id=process.get("parent_exec_id") or parent.get("exec_id") or "",
            parent_binary=parent.get("binary") or "",
        )

    elif source == "hubble":
        flow = record.get("flow") or {}
        subject = flow.get("source") or {}
        ip = flow.get("IP") or flow.get("ip") or {}

        if (
            subject.get("namespace") != NS
            or subject.get("pod_name") != name
            or ip.get("source") != pod["status"].get("podIP")
            or f"k8s:{SUBJECT}={meta['labels'][SUBJECT]}" not in subject.get("labels", [])
        ):
            return None

        if (
            flow.get("traffic_direction") != "EGRESS"
            or flow.get("verdict") not in {"FORWARDED", "DROPPED"}
            or not ip.get("destination")
        ):
            return None

        event = FlowEvent(
            **common,
            id=identity("hubble", flow.get("uuid") or json.dumps(flow, sort_keys=True)),
            time=flow.get("time") or record["time"],
            destination=ip["destination"],
            direction="EGRESS",
            verdict=flow["verdict"],
        )

    elif source == "audit":
        user = record.get("user") or {}
        extra = user.get("extra") or {}
        obj = record.get("objectRef") or {}

        if (
            record.get("stage") != "ResponseComplete"
            or record.get("impersonatedUser")
            or user.get("username") != SA
            or obj.get("namespace") != NS
            or obj.get("resource") != "secrets"
            or extra.get("authentication.kubernetes.io/pod-uid") != [uid]
            or extra.get("authentication.kubernetes.io/pod-name") != [name]
        ):
            return None

        event = AuditEvent(
            **common,
            id=identity("audit", record["auditID"]),
            time=record["stageTimestamp"],
            actor=SA,
            verb=record["verb"],
            resource="secrets",
            name=obj.get("name") or "",
            code=record["responseStatus"]["code"],
        )

    else:
        raise ValueError("Unknown source")

    created = datetime.fromisoformat(meta["creationTimestamp"])

    if event.time < max(created, now - timedelta(seconds=70)):
        return None

    if event.time > now + timedelta(seconds=5):
        raise ValueError("Future event timestamp")

    return event
