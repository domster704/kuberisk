from kuberisk.application.live_experiment import Capture
from kuberisk.domain.models import ProcessEvent

from .base import (
    JsonlCollector,
    JsonObject,
    event_id,
    in_period,
)


class TetragonCollector(JsonlCollector):
    """Коллектор событий запуска процессов Tetragon."""

    filename = "tetragon.jsonl"

    def normalize(
        self,
        record: JsonObject,
        capture: Capture,
    ) -> ProcessEvent | None:
        """Нормализует событие process_exec.

        Args:
            record: Событие экспортера Tetragon.
            capture: Метаданные эксперимента.

        Returns:
            Событие запуска процесса указанного Pod.
        """
        payload = record.get("process_exec")

        if not payload:
            return None

        process = payload["process"]
        pod = process.get("pod") or {}

        if pod.get("namespace") != capture.namespace or pod.get("uid") != capture.pod_uid:
            return None

        timestamp = record["time"]

        if not in_period(timestamp, capture):
            return None

        parent = payload.get("parent") or {}

        return ProcessEvent(
            id=event_id(
                "tetragon",
                process["exec_id"],
            ),
            time=timestamp,
            namespace=pod["namespace"],
            pod_uid=pod["uid"],
            binary=process["binary"],
            exec_id=process["exec_id"],
            parent_exec_id=(process.get("parent_exec_id") or parent.get("exec_id") or ""),
            parent_binary=parent.get("binary") or "",
        )
