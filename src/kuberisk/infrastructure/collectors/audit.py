from kuberisk.application.live_experiment import Capture
from kuberisk.domain.models import AuditEvent

from .base import (
    JsonlCollector,
    JsonObject,
    in_period,
)


class AuditCollector(JsonlCollector):
    """Коллектор событий Kubernetes API Audit."""

    filename = "audit.jsonl"

    def normalize(
        self,
        record: JsonObject,
        capture: Capture,
    ) -> AuditEvent | None:
        """Нормализует операцию Kubernetes API.

        Args:
            record: Событие audit.k8s.io/v1.
            capture: Метаданные эксперимента.

        Returns:
            Событие обращения экспериментального Pod к API.

        Raises:
            ValueError: Невозможно достоверно определить Pod.
        """
        if record.get("stage") != "ResponseComplete":
            return None

        user = record.get("user") or {}
        resource = record.get("objectRef") or {}

        if (
            user.get("username") != capture.actor
            or resource.get("namespace") != capture.namespace
            or resource.get("resource") != "secrets"
        ):
            return None

        timestamp = record["stageTimestamp"]

        if not in_period(timestamp, capture):
            return None

        if record.get("impersonatedUser"):
            raise ValueError("Impersonation не поддерживается этим экспериментом")

        extra = user.get("extra") or {}

        pod_uids = extra.get("authentication.kubernetes.io/pod-uid")

        if not pod_uids:
            raise ValueError("В событии Audit отсутствует UID Pod, инициировавшего запрос")

        if not isinstance(pod_uids, list) or len(pod_uids) != 1:
            raise ValueError("Неоднозначная идентификация Pod")

        if pod_uids[0] != capture.pod_uid:
            return None

        pod_names = extra.get("authentication.kubernetes.io/pod-name")

        if pod_names and pod_names != [capture.pod_name]:
            raise ValueError("Имя Pod в Audit не соответствует метаданным")

        return AuditEvent(
            id=f"audit:{record['auditID']}",
            time=timestamp,
            namespace=capture.namespace,
            pod_uid=capture.pod_uid,
            actor=user["username"],
            verb=record["verb"],
            resource=resource["resource"],
            name=resource.get("name") or "",
            code=record["responseStatus"]["code"],
        )
