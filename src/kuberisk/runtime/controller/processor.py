from collections import Counter
from collections.abc import Callable
from datetime import UTC, datetime, timedelta

from kuberisk.domain.rules import Window
from kuberisk.infrastructure.deterministic_analyzer import DeterministicScopeAnalyzer
from kuberisk.infrastructure.llm import SemanticScopeAnalyzer
from kuberisk.runtime.controller.analysis import analyze
from kuberisk.runtime.controller.constants import INCIDENTS, MANAGED, PODS, POLICIES
from kuberisk.runtime.controller.helpers import (
    containment_gate,
    emit,
    is_ready,
    make_profile,
    monitored,
    policy_body,
)
from kuberisk.runtime.controller.models import Json
from kuberisk.runtime.kube import Kube
from kuberisk.runtime.telemetry.constants import NS, PROFILE, RECEIVER, SUBJECT


class IncidentProcessor:
    """Publish incidents first; apply only narrowly guarded lab policies."""

    def __init__(
        self,
        kube: Kube,
        config: Json,
        llm: SemanticScopeAnalyzer,
        baseline: DeterministicScopeAnalyzer,
        ready: Callable[[], bool],
        counts: Counter[str],
    ) -> None:
        self.kube = kube
        self.config = config
        self.llm = llm
        self.baseline = baseline
        self.is_ready = ready
        self.counts = counts

    async def target(self, pod: Json) -> tuple[Json, Json] | None:
        """Recheck Pod UID, selector uniqueness and current receiver address."""
        metadata = pod["metadata"]
        current = await self.kube.get(f"{PODS}/{metadata['name']}")

        if (
            not current
            or not monitored(current, self.config)
            or current["metadata"]["uid"] != metadata["uid"]
            or current["metadata"]["labels"].get(SUBJECT) != metadata["labels"][SUBJECT]
            or current["metadata"]["labels"].get(PROFILE) != metadata["labels"][PROFILE]
        ):
            return None

        selected = await self.kube.list(
            PODS,
            labelSelector=f"{SUBJECT}={metadata['labels'][SUBJECT]}",
        )
        receivers = await self.kube.list(PODS, labelSelector=f"{RECEIVER}=lab")

        if (
            len(selected) != 1
            or selected[0]["metadata"]["uid"] != metadata["uid"]
            or len(receivers) != 1
            or receivers[0]["metadata"]["name"] != "kuberisk-receiver"
            or receivers[0]["metadata"].get("labels", {}).get("app.kubernetes.io/component")
            != "receiver"
            or receivers[0]["metadata"].get("labels", {}).get("app.kubernetes.io/part-of")
            != "kuberisk-lab"
            or not is_ready(receivers[0])
            or not receivers[0]["status"].get("podIP")
        ):
            return None

        return current, receivers[0]

    async def process(self, pod: Json, window: Window, name: str) -> None:
        """Create the SecurityIncident before attempting any network response."""
        if await self.kube.get(f"{INCIDENTS}/{name}") is not None:
            return

        metadata = pod["metadata"]
        config = self.config["profiles"][metadata["labels"][PROFILE]]
        profile = make_profile(pod, config)
        result = await analyze(
            window,
            profile,
            config,
            datetime.fromisoformat(metadata["creationTimestamp"]),
            self.baseline,
            self.llm,
        )
        decision = result["methods"]["C"]
        response = {"state": "not_eligible", "action": "notify", "reason": "guard"}
        body = {
            "apiVersion": "security.kuberisk.io/v1alpha1",
            "kind": "SecurityIncident",
            "metadata": {
                "name": name,
                "namespace": NS,
                "labels": {MANAGED: "true"},
            },
            "spec": {
                **result,
                "pod": {
                    "name": metadata["name"],
                    "uid": metadata["uid"],
                    "profile": metadata["labels"][PROFILE],
                },
                "risk": decision["risk"],
                "attack": decision["attack"],
                "features": sorted(window.hits),
                "score": window.score,
                "response": {"state": "pending"},
                "firstEventAt": min(event.time for event in window.events).isoformat(),
                "lastEventAt": max(event.time for event in window.events).isoformat(),
                "evidence": [
                    event.model_dump(mode="json")
                    for event in window.events
                    if event.id in window.evidence
                ],
            },
        }

        if not await self.kube.create(INCIDENTS, body):
            return

        self.counts["incidents"] += 1

        try:
            target = await self.target(pod) if config.get("allowContainment") is True else None
            first_evidence = min(
                event.time for event in window.events if event.id in window.evidence
            )
            fresh = datetime.now(UTC) - first_evidence < timedelta(seconds=60)

            if target and containment_gate(
                window,
                decision,
                result["scopes"]["C"],
                result["llmStatus"],
                config,
                self.is_ready() and fresh,
                target[1]["status"]["podIP"],
            ):
                if not self.config["response"]["enabled"]:
                    response = {"state": "dry_run", "action": "deny_lab_receiver"}
                else:
                    expires = datetime.now(UTC) + timedelta(
                        seconds=self.config["response"]["ttlSeconds"]
                    )
                    if await self.kube.create(
                        POLICIES,
                        policy_body(*target, name, expires),
                    ):
                        response = {
                            "state": "policy_created",
                            "action": "deny_lab_receiver",
                            "policyName": name,
                            "expiresAt": expires.isoformat(),
                        }
                        self.counts["policies_created"] += 1
                    else:
                        response = {"state": "conflict", "action": "notify"}
            elif result["llmStatus"] != "ok":
                response["reason"] = "llm_not_validated"

        except Exception as exc:
            response = {
                "state": "error",
                "action": "notify",
                "reason": type(exc).__name__,
            }

        await self.kube.patch(
            f"{INCIDENTS}/{name}",
            {"spec": {"response": response}},
        )
        emit(
            "incident",
            name=name,
            pod=metadata["name"],
            risk=decision["risk"],
            attack=decision["attack"],
            response=response,
        )
