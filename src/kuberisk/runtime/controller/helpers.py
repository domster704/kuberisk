import hashlib
import json
from datetime import UTC, datetime
from uuid import UUID

from kuberisk.domain.models import FlowEvent, Profile
from kuberisk.domain.rules import Window
from kuberisk.runtime.controller.constants import NS
from kuberisk.runtime.controller.models import Json
from kuberisk.runtime.telemetry.constants import PROFILE, RECEIVER, SA, SUBJECT


def emit(event: str, **fields: object) -> None:
    """Write structured diagnostics without raw credentials or payloads."""
    print(
        json.dumps(
            {"event": event, "time": datetime.now(UTC).isoformat(), **fields},
            ensure_ascii=False,
        ),
        flush=True,
    )


def is_ready(pod: Json) -> bool:
    return not pod["metadata"].get("deletionTimestamp") and any(
        condition["type"] == "Ready" and condition["status"] == "True"
        for condition in pod.get("status", {}).get("conditions", [])
    )


def monitored(pod: Json, config: Json) -> bool:
    """Restrict monitoring to explicitly labelled laboratory Pods."""
    metadata = pod["metadata"]
    labels = metadata.get("labels", {})

    try:
        subject = labels[SUBJECT]

        if str(UUID(subject)) != subject:
            return False
    except (KeyError, ValueError, TypeError):
        return False

    return (
        metadata.get("namespace") == NS
        and metadata["name"].startswith("kr-")
        and labels.get(PROFILE) in config["profiles"]
        and pod["spec"].get("serviceAccountName") == "kuberisk-probe"
        and not pod["spec"].get("hostNetwork", False)
        and pod.get("status", {}).get("phase") == "Running"
        and bool(pod["status"].get("podIP"))
        and not metadata.get("deletionTimestamp")
    )


def make_profile(pod: Json, config: Json) -> Profile:
    """Bind a trusted profile to the current Pod UID."""
    return Profile(
        namespace=NS,
        pod_uid=pod["metadata"]["uid"],
        impact=config["impact"],
        app_binaries=tuple(config["appBinaries"]),
        allowed_networks=tuple(config["allowedNetworks"]),
        allowed_secrets=tuple(config.get("allowedSecrets", [])),
        actor=SA,
    )


def incident_name(uid: str, window: Window) -> str:
    signature = uid + ":" + ",".join(sorted(window.hits))
    return "kr-" + hashlib.sha256(signature.encode()).hexdigest()[:40]


def containment_gate(
    window: Window,
    decision: Json,
    scopes: dict[str, str],
    status: str,
    config: Json,
    healthy: bool,
    receiver_ip: str,
) -> bool:
    """Allow only the narrowly scoped response when all independent guards pass."""
    return (
        healthy
        and config.get("allowContainment") is True
        and status == "ok"
        and decision["attack"] is True
        and decision["risk"] >= 10
        and {"X1", "X2", "X3"} <= window.hits.keys()
        and scopes.get("network") == "not_allowed"
        and all(value != "uncertain" for value in scopes.values())
        and any(
            isinstance(event, FlowEvent)
            and event.id in window.hits["X3"]
            and str(event.destination) == receiver_ip
            and event.verdict == "FORWARDED"
            for event in window.events
        )
    )


def policy_body(pod: Json, receiver: Json, name: str, expires: datetime) -> Json:
    """Build a narrow Cilium policy for one Pod subject and one lab receiver."""
    metadata = pod["metadata"]

    return {
        "apiVersion": "cilium.io/v2",
        "kind": "CiliumNetworkPolicy",
        "metadata": {
            "name": name,
            "namespace": NS,
            "labels": {"security.kuberisk.io/managed": "true"},
            "annotations": {"security.kuberisk.io/expires-at": expires.isoformat()},
            "ownerReferences": [
                {
                    "apiVersion": "v1",
                    "kind": "Pod",
                    "name": metadata["name"],
                    "uid": metadata["uid"],
                    "controller": False,
                    "blockOwnerDeletion": False,
                }
            ],
        },
        "spec": {
            "endpointSelector": {"matchLabels": {SUBJECT: metadata["labels"][SUBJECT]}},
            "enableDefaultDeny": {"ingress": False, "egress": False},
            "egressDeny": [
                {
                    "toEndpoints": [
                        {
                            "matchLabels": {
                                "k8s:io.kubernetes.pod.namespace": NS,
                                RECEIVER: receiver["metadata"]["labels"][RECEIVER],
                            }
                        }
                    ],
                    "toPorts": [{"ports": [{"port": "8080", "protocol": "TCP"}]}],
                }
            ],
        },
    }
