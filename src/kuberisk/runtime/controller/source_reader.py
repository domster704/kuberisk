import asyncio
from datetime import UTC, datetime

from kuberisk.runtime.controller.helpers import is_ready
from kuberisk.runtime.controller.models import SourceBatch
from kuberisk.runtime.kube import Kube
from kuberisk.runtime.telemetry import rows


class SourceReader:
    """Collect recent log records from all replicas of one source."""

    def __init__(self, kube: Kube) -> None:
        self.kube = kube

    async def collect(
        self,
        kind: str,
        namespace: str,
        selector: str,
        container: str,
        expected: int,
    ) -> SourceBatch:
        pods = await self.kube.list(
            f"/api/v1/namespaces/{namespace}/pods",
            labelSelector=selector,
        )
        ready = [pod for pod in pods if is_ready(pod)]
        batch = SourceBatch()

        if len(pods) != expected:
            batch.issues.append(f"{kind}:pods={len(pods)}, expected={expected}")
        if len(ready) != expected:
            batch.issues.append(f"{kind}:ready={len(ready)}, expected={expected}")

        for pod in pods:
            if not is_ready(pod) and kind == "audit":
                batch.audit_agents[pod["metadata"]["name"]] = (False, "pod_not_ready")

        logs = await asyncio.gather(
            *(self.kube.logs(namespace, pod["metadata"]["name"], container) for pod in ready),
            return_exceptions=True,
        )
        now = datetime.now(UTC)

        for pod, content in zip(ready, logs, strict=True):
            name = pod["metadata"]["name"]

            if isinstance(content, Exception):
                detail = f"logs_unavailable:{type(content).__name__}"
                batch.issues.append(f"{name}:{detail}")

                if kind == "audit":
                    batch.audit_agents[name] = (False, detail)

                continue

            parsed = rows(kind, content, now)
            batch.records.extend((kind, record) for record in parsed.records)
            batch.issues.extend(f"{name}:{issue}" for issue in parsed.issues)

            if kind == "audit":
                healthy = not parsed.issues
                detail = ";".join(parsed.issues) if parsed.issues else "ok"
                batch.audit_agents[name] = (healthy, detail)
            elif kind == "hubble":
                batch.loss_markers.extend(parsed.loss_markers)

        batch.healthy = len(pods) == expected and len(ready) == expected and not batch.issues

        if kind == "audit":
            batch.healthy = (
                batch.healthy
                and len(batch.audit_agents) == expected
                and all(healthy for healthy, _ in batch.audit_agents.values())
            )

        return batch
