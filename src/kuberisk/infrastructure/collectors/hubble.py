import json

from kuberisk.application.live_experiment import Capture
from kuberisk.domain.models import FlowEvent

from .base import (
    JsonlCollector,
    JsonObject,
    event_id,
    in_period,
)


class HubbleCollector(JsonlCollector):
    """Коллектор исходящих сетевых потоков Hubble."""

    filename = "hubble.jsonl"

    def normalize(
        self,
        record: JsonObject,
        capture: Capture,
    ) -> FlowEvent | None:
        """Нормализует сетевой поток указанного Pod.

        Args:
            record: Событие Hubble Observer API.
            capture: Метаданные эксперимента.

        Returns:
            Нормализованный исходящий поток.

        Raises:
            ValueError: Обнаружена потеря событий или нарушение
                идентификации Pod.
        """
        if record.get("lost_events") or record.get("lostEvents"):
            raise ValueError("Hubble сообщил о потере событий")

        status = record.get("node_status") or record.get("nodeStatus") or {}

        if status.get("state") in {
            "NODE_UNAVAILABLE",
            "NODE_ERROR",
            "NODE_GONE",
        }:
            raise ValueError("Hubble сообщил о недоступности источника")

        flow = record.get("flow")

        if not flow:
            return None

        source = flow.get("source") or {}

        pod_name = source.get("pod_name") or source.get("podName")

        if source.get("namespace") != capture.namespace or pod_name != capture.pod_name:
            return None

        ip = flow.get("IP") or flow.get("ip") or {}

        if ip.get("source") != str(capture.pod_ip):
            return None

        timestamp = flow.get("time") or record["time"]

        if not in_period(timestamp, capture):
            return None

        source_uid = source.get("pod_uid") or source.get("podUid") or source.get("podUID")

        if source_uid and source_uid != capture.pod_uid:
            raise ValueError("UID источника Hubble не совпадает")

        direction = flow.get("traffic_direction") or flow.get("trafficDirection")

        verdict = flow.get("verdict")

        if direction != "EGRESS":
            return None

        if verdict not in {"FORWARDED", "DROPPED"}:
            return None

        if not ip.get("destination"):
            return None

        identity = flow.get("uuid") or json.dumps(
            flow,
            ensure_ascii=False,
            sort_keys=True,
        )

        return FlowEvent(
            id=event_id("hubble", identity),
            time=timestamp,
            namespace=capture.namespace,
            pod_uid=capture.pod_uid,
            destination=ip["destination"],
            direction="EGRESS",
            verdict=verdict,
        )
