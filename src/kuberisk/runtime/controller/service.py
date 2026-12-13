from __future__ import annotations

import asyncio
import json
import time
from collections import Counter
from datetime import UTC, datetime, timedelta
from pathlib import Path

from kuberisk.config import LLMSettings
from kuberisk.domain.models import AuditEvent, Event, FlowEvent, ProcessEvent
from kuberisk.domain.rules import Window, strongest_window
from kuberisk.infrastructure.deterministic_analyzer import DeterministicScopeAnalyzer
from kuberisk.infrastructure.llm import SemanticScopeAnalyzer, create_http_session
from kuberisk.runtime.controller.constants import EXPIRES, MANAGED, PODS, POLICIES, SYSTEM
from kuberisk.runtime.controller.health import HealthMonitor
from kuberisk.runtime.controller.helpers import (
    emit,
    incident_name,
    make_profile,
    monitored,
)
from kuberisk.runtime.controller.models import Json, SourceBatch
from kuberisk.runtime.controller.processor import IncidentProcessor
from kuberisk.runtime.controller.source_reader import SourceReader
from kuberisk.runtime.kube import Kube
from kuberisk.runtime.telemetry import PROFILE, normalize


class Controller:
    """Single-replica controller with bounded buffers and independent workers."""

    def __init__(self, kube: Kube, config: Json, llm: SemanticScopeAnalyzer) -> None:
        self.kube = kube
        self.config = config
        self.llm = llm
        self.baseline = DeterministicScopeAnalyzer()
        self.events: dict[str, dict[str, Event]] = {}
        self.pending: dict[str, float] = {}
        self.done: dict[str, str] = {}
        self.queued: set[str] = set()
        self.queue: asyncio.Queue[tuple[Json, Window, str]] = asyncio.Queue(maxsize=64)
        self.last_cleanup = 0.0
        self.overloaded_until = 0.0
        self.counts: Counter[str] = Counter()

        self.health = HealthMonitor(self.counts)
        self.sources = SourceReader(kube)
        self.processor = IncidentProcessor(
            kube,
            config,
            llm,
            self.baseline,
            self.ready,
            self.counts,
        )

        ttl = config["response"]["ttlSeconds"]

        if not isinstance(ttl, int) or not 15 <= ttl <= 300:
            raise ValueError("TTL must be in 15..300 seconds")

    @property
    def source_status(self) -> dict[str, dict[str, object]]:
        return self.health.source_status

    @property
    def audit_agents(self) -> dict[str, dict[str, object]]:
        return self.health.audit_agents

    @property
    def last_hubble_loss(self) -> float:
        return self.health.last_hubble_loss

    def set_source_health(self, name: str, healthy: bool, detail: str) -> None:
        self.health.set_source_health(name, healthy, detail)

    def update_audit_agents(self, agents: dict[str, tuple[bool, str]]) -> None:
        self.health.update_audit_agents(agents)

    def register_hubble_losses(self, batch: SourceBatch) -> None:
        self.health.register_hubble_losses(batch)

    def reject_record(self, source: str, record: Json, exc: Exception) -> None:
        self.health.reject_record(source, record, exc)

    def ready(self) -> bool:
        return self.health.ready(self.last_cleanup, self.overloaded_until)

    async def source(
        self,
        kind: str,
        namespace: str,
        selector: str,
        container: str,
        expected: int,
    ) -> SourceBatch:
        return await self.sources.collect(kind, namespace, selector, container, expected)

    async def poll(self) -> None:
        """Continuously collect telemetry; a source failure does not stop other sources."""
        while True:
            try:
                config = self.config["sources"]
                results = await asyncio.gather(
                    self.source(
                        "tetragon",
                        "kube-system",
                        "app.kubernetes.io/name=tetragon",
                        "export-stdout",
                        config["tetragon"],
                    ),
                    self.source(
                        "hubble",
                        SYSTEM,
                        "app.kubernetes.io/name=kuberisk-hubble",
                        "hubble",
                        1,
                    ),
                    self.source(
                        "audit",
                        SYSTEM,
                        "app.kubernetes.io/name=kuberisk-audit",
                        "audit",
                        config["audit"],
                    ),
                    self.kube.list(PODS),
                    return_exceptions=True,
                )

                batches: dict[str, SourceBatch] = {}

                for kind, result in zip(("tetragon", "hubble", "audit"), results[:3], strict=True):
                    if isinstance(result, Exception):
                        self.set_source_health(
                            kind,
                            False,
                            f"{type(result).__name__}:{str(result)[:200]}",
                        )
                        continue

                    batch = result
                    batches[kind] = batch

                    if kind == "audit":
                        self.update_audit_agents(batch.audit_agents)

                    if kind == "hubble":
                        self.register_hubble_losses(batch)
                        recent_loss = (
                            self.last_hubble_loss > 0
                            and time.monotonic() - self.last_hubble_loss < 15
                        )
                        healthy = batch.healthy and not recent_loss
                        detail = (
                            "recent_hubble_event_loss"
                            if recent_loss and batch.healthy
                            else batch.detail
                        )
                    else:
                        healthy, detail = batch.healthy, batch.detail

                    self.set_source_health(kind, healthy, detail)

                pod_result = results[3]

                if isinstance(pod_result, Exception):
                    detail = f"{type(pod_result).__name__}:{str(pod_result)[:200]}"
                    self.set_source_health("targets", False, detail)
                    self.set_source_health("controller", False, "unable_to_list_lab_pods")
                    await asyncio.sleep(3)
                    continue

                self.set_source_health("targets", True, "ok")
                pods = [pod for pod in pod_result if monitored(pod, self.config)]
                live = {pod["metadata"]["uid"] for pod in pods}
                now = datetime.now(UTC)

                self.events = {uid: values for uid, values in self.events.items() if uid in live}
                self.done = {name: uid for name, uid in self.done.items() if uid in live}

                for pod in pods:
                    uid = pod["metadata"]["uid"]
                    values = self.events.setdefault(uid, {})

                    # Process all valid records even if another source reported an issue.
                    for batch in batches.values():
                        for source_name, record in batch.records:
                            try:
                                event = normalize(source_name, record, pod, now)
                            except Exception as exc:
                                self.reject_record(source_name, record, exc)
                                continue

                            if event is not None and event.id not in values:
                                values[event.id] = event
                                self.counts[f"events_{event.kind}"] += 1
                                emit(
                                    "observed",
                                    pod=pod["metadata"]["name"],
                                    kind=event.kind,
                                    id=event.id,
                                    binary=(
                                        event.binary if isinstance(event, ProcessEvent) else None
                                    ),
                                    code=event.code if isinstance(event, AuditEvent) else None,
                                    verdict=event.verdict if isinstance(event, FlowEvent) else None,
                                    destination=(
                                        str(event.destination)
                                        if isinstance(event, FlowEvent)
                                        else None
                                    ),
                                )

                    self.events[uid] = {
                        key: event
                        for key, event in values.items()
                        if event.time >= now - timedelta(seconds=70)
                    }

                    if len(self.events[uid]) > 1024:
                        self.events[uid].clear()
                        raise RuntimeError("Per-pod buffer overflow")

                current = set()

                for pod in pods:
                    uid = pod["metadata"]["uid"]
                    profile = make_profile(
                        pod,
                        self.config["profiles"][pod["metadata"]["labels"][PROFILE]],
                    )
                    window = strongest_window(tuple(self.events[uid].values()), profile)

                    if not window.candidate:
                        continue

                    name = incident_name(uid, window)
                    current.add(name)

                    if name in self.done or name in self.queued:
                        continue

                    first = self.pending.setdefault(name, time.monotonic())

                    features = set(window.hits)
                    complete = features == {"X4"} or {"X1", "X2", "X3"} <= features

                    if not complete and time.monotonic() - first < 2:
                        continue

                    if self.queue.full():
                        self.overloaded_until = max(
                            self.overloaded_until,
                            time.monotonic() + 15,
                        )
                        self.counts["queue_full"] += 1
                        continue

                    self.queued.add(name)
                    self.queue.put_nowait((pod, window, name))

                self.pending = {
                    name: first for name, first in self.pending.items() if name in current
                }
                self.set_source_health("controller", True, "ok")

            except Exception as exc:
                self.set_source_health(
                    "controller",
                    False,
                    f"{type(exc).__name__}:{str(exc)[:200]}",
                )

            await asyncio.sleep(0.5)

    async def target(self, pod: Json) -> tuple[Json, Json] | None:
        return await self.processor.target(pod)

    async def process(self, pod: Json, window: Window, name: str) -> None:
        await self.processor.process(pod, window, name)

    async def worker(self) -> None:
        """Run LLM analysis independently from collection and policy cleanup."""
        while True:
            pod, window, name = await self.queue.get()

            try:
                await self.process(pod, window, name)
                self.done[name] = pod["metadata"]["uid"]
            except Exception as exc:
                self.counts["analysis_errors"] += 1
                emit(
                    "analysis_error",
                    name=name,
                    error=type(exc).__name__,
                    detail=str(exc)[:300],
                )
            finally:
                self.queued.discard(name)
                self.queue.task_done()

    async def reap_once(self) -> None:
        """Delete only KubeRisk-managed policies whose TTL has expired."""
        policies = await self.kube.list(POLICIES, labelSelector=f"{MANAGED}=true")

        for policy in policies:
            metadata = policy["metadata"]

            if metadata.get("labels", {}).get(MANAGED) != "true":
                continue

            try:
                expired = datetime.fromisoformat(metadata["annotations"][EXPIRES]) <= datetime.now(
                    UTC
                )
            except (KeyError, ValueError, TypeError):
                expired = True

            if expired or not self.config["response"]["enabled"]:
                await self.kube.delete(f"{POLICIES}/{metadata['name']}", metadata["uid"])
                remaining = await self.kube.get(f"{POLICIES}/{metadata['name']}")

                if remaining is None or remaining["metadata"]["uid"] != metadata["uid"]:
                    self.counts["policies_removed"] += 1
                    emit("policy_removed", name=metadata["name"])

        self.last_cleanup = time.monotonic()
        self.set_source_health("cleanup", True, "ok")

    async def janitor(self) -> None:
        """Expire response policies independently of LLM latency."""
        while True:
            try:
                await self.reap_once()
            except Exception as exc:
                self.last_cleanup = 0.0
                self.set_source_health(
                    "cleanup",
                    False,
                    f"{type(exc).__name__}:{str(exc)[:200]}",
                )

            await asyncio.sleep(2)

    async def http(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
    ) -> None:
        """Serve health probes and Prometheus text metrics."""
        try:
            request = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), timeout=2)
            path = request.split(b" ", 2)[1]
            status = "200 OK"
            content = "ok\n"

            if path == b"/readyz" and not self.ready():
                status, content = "503 Service Unavailable", "not ready\n"
            elif path == b"/metrics":
                metrics = {
                    "ready": int(self.ready()),
                    "queue_depth": self.queue.qsize(),
                    **self.counts,
                    **self.health.metrics(),
                }
                content = "".join(f"kuberisk_{name} {value}\n" for name, value in metrics.items())
            elif path not in {b"/healthz", b"/readyz"}:
                status, content = "404 Not Found", "not found\n"

            payload = content.encode()
            writer.write(
                f"HTTP/1.1 {status}\r\n"
                f"Content-Type: text/plain\r\n"
                f"Content-Length: {len(payload)}\r\n"
                "Connection: close\r\n\r\n".encode()
                + payload
            )
            await writer.drain()
        except (
            TimeoutError,
            asyncio.IncompleteReadError,
            asyncio.LimitOverrunError,
            IndexError,
            OSError,
        ):
            pass
        finally:
            writer.close()
            await writer.wait_closed()

    async def run(self) -> None:
        server = await asyncio.start_server(self.http, "0.0.0.0", 8080, limit=8192)

        async with server, asyncio.TaskGroup() as group:
            group.create_task(server.serve_forever())
            group.create_task(self.poll())
            group.create_task(self.worker())
            group.create_task(self.janitor())


async def main() -> None:
    config = json.loads(Path("/config/runtime.json").read_text(encoding="utf-8"))
    llm_config = LLMSettings.from_env()

    async with Kube() as kube:
        async with create_http_session(llm_config) as client:
            analyzer = SemanticScopeAnalyzer(client, llm_config)
            await Controller(kube, config, analyzer).run()


if __name__ == "__main__":
    asyncio.run(main())
