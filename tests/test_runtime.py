"""Проверки критичных инвариантов постоянного контроллера."""

from datetime import UTC, datetime, timedelta
from uuid import uuid4

import pytest

from kuberisk.application.ports import AnalysisUnavailable
from kuberisk.domain.authorization import Finding, ScopeReport
from kuberisk.domain.models import FlowEvent, ProcessEvent
from kuberisk.domain.rules import strongest_window
from kuberisk.infrastructure.deterministic_analyzer import DeterministicScopeAnalyzer
from kuberisk.runtime.audit_agent import project
from kuberisk.runtime.controller import (
    analyze,
    containment_gate,
    incident_name,
    make_profile,
    monitored,
    policy_body,
)
from kuberisk.runtime.telemetry import PROFILE, RECEIVER, SA, SUBJECT, normalize, rows

NOW = datetime(2026, 12, 9, 20, 0, tzinfo=UTC)
CFG = {
    "documentId": "lab-test-v1",
    "document": "В объём работ входит запуск командного интерпретатора. Сетевые операции за рамками заявки.",
    "impact": 3,
    "appBinaries": ["/usr/local/bin/python3.13"],
    "allowedNetworks": ["192.168.69.161/32"],
    "allowedSecrets": [],
    "allowContainment": True,
}


@pytest.fixture
def pod():
    return {
        "metadata": {
            "name": "kr-network-denied-test",
            "namespace": "security-lab",
            "uid": str(uuid4()),
            "creationTimestamp": (NOW - timedelta(seconds=10)).isoformat(),
            "labels": {PROFILE: "network-denied", SUBJECT: str(uuid4())},
        },
        "spec": {"serviceAccountName": "kuberisk-probe"},
        "status": {"phase": "Running", "podIP": "10.42.3.15"},
    }


@pytest.fixture
def window(pod):
    profile = make_profile(pod, CFG)
    common = {"namespace": "security-lab", "pod_uid": profile.pod_uid, "time": NOW}
    events = (
        ProcessEvent(
            **common,
            id="shell",
            binary="/bin/sh",
            exec_id="shell-1",
            parent_exec_id="python-1",
            parent_binary="/usr/local/bin/python3.13",
        ),
        ProcessEvent(
            **common,
            id="curl",
            binary="/usr/bin/curl",
            exec_id="curl-1",
            parent_exec_id="shell-1",
            parent_binary="/bin/sh",
        ),
        FlowEvent(
            **common, id="flow", destination="10.42.4.20", direction="EGRESS", verdict="FORWARDED"
        ),
    )
    return strongest_window(events, profile)


def test_scope_of_monitoring(pod):
    assert monitored(pod, {"profiles": {"network-denied": CFG}})
    pod["metadata"]["namespace"] = "kube-system"
    assert not monitored(pod, {"profiles": {"network-denied": CFG}})


def test_tetragon_normalize(pod):
    record = {
        "time": NOW.isoformat(),
        "process_exec": {
            "process": {
                "binary": "/bin/sh",
                "exec_id": "shell",
                "pod": {"namespace": "security-lab", "uid": pod["metadata"]["uid"]},
            },
            "parent": {"binary": "/usr/local/bin/python3.13", "exec_id": "python"},
        },
    }
    event = normalize("tetragon", record, pod, NOW)
    assert event and event.parent_exec_id == "python"
    record["process_exec"]["process"]["pod"]["uid"] = str(uuid4())
    assert normalize("tetragon", record, pod, NOW) is None


def test_hubble_identity(pod):
    record = {
        "flow": {
            "time": NOW.isoformat(),
            "uuid": "test",
            "IP": {"source": pod["status"]["podIP"], "destination": "10.42.4.20"},
            "source": {
                "namespace": "security-lab",
                "pod_name": pod["metadata"]["name"],
                "labels": [f"k8s:{SUBJECT}={pod['metadata']['labels'][SUBJECT]}"],
            },
            "traffic_direction": "EGRESS",
            "verdict": "FORWARDED",
        }
    }
    assert normalize("hubble", record, pod, NOW) is not None
    record["flow"]["source"]["labels"] = []
    assert normalize("hubble", record, pod, NOW) is None


def test_audit_and_sanitization(pod):
    record = {
        "auditID": "test",
        "stage": "ResponseComplete",
        "stageTimestamp": NOW.isoformat(),
        "verb": "get",
        "objectRef": {
            "resource": "secrets",
            "namespace": "security-lab",
            "name": "kuberisk-fixture",
        },
        "user": {
            "username": SA,
            "extra": {
                "authentication.kubernetes.io/pod-name": [pod["metadata"]["name"]],
                "authentication.kubernetes.io/pod-uid": [pod["metadata"]["uid"]],
            },
        },
        "responseStatus": {"code": 200},
        "responseObject": {"data": {"value": "never-export"}},
    }
    projected = project(record)
    assert projected is not None and "responseObject" not in projected
    assert normalize("audit", projected, pod, NOW).code == 200
    projected["user"]["extra"] = {}
    assert normalize("audit", projected, pod, NOW) is None


def test_loss_and_heartbeat():
    hubble = rows("hubble", '{"lost_events":{"num_events_lost":1}}', NOW)
    assert hubble.lost_events == 1
    assert len(hubble.loss_markers) == 1
    assert not hubble.records

    missing_heartbeat = rows("audit", "", NOW)
    assert "heartbeat_missing" in missing_heartbeat.issues

    audit = rows("audit", '{"audit_heartbeat":"2026-12-09T20:00:00Z"}', NOW)
    assert audit.heartbeat == NOW
    assert not audit.issues


@pytest.mark.parametrize(
    "status,health,allow,scope,attack,ip,expected",
    [
        ("ok", True, True, "not_allowed", True, "10.42.4.20", True),
        ("rejected", True, True, "not_allowed", True, "10.42.4.20", False),
        ("unavailable", True, True, "not_allowed", True, "10.42.4.20", False),
        ("ok", False, True, "not_allowed", True, "10.42.4.20", False),
        ("ok", True, False, "not_allowed", True, "10.42.4.20", False),
        ("ok", True, True, "allowed", True, "10.42.4.20", False),
        ("ok", True, True, "uncertain", True, "10.42.4.20", False),
        ("ok", True, True, "not_allowed", False, "10.42.4.20", False),
        ("ok", True, True, "not_allowed", True, "10.42.4.21", False),
    ],
)
def test_gate(window, status, health, allow, scope, attack, ip, expected):
    assert (
        containment_gate(
            window,
            {"attack": attack, "risk": 15},
            {"network": scope, "shell": "allowed"},
            status,
            CFG | {"allowContainment": allow},
            health,
            ip,
        )
        is expected
    )


def test_policy(window, pod):
    name = incident_name(pod["metadata"]["uid"], window)
    receiver = {"metadata": {"labels": {RECEIVER: "lab"}}}
    body = policy_body(pod, receiver, name, NOW + timedelta(seconds=60))
    assert body["metadata"]["namespace"] == "security-lab"
    assert body["metadata"]["ownerReferences"][0]["uid"] == pod["metadata"]["uid"]
    assert body["spec"]["endpointSelector"]["matchLabels"] == {
        SUBJECT: pod["metadata"]["labels"][SUBJECT]
    }
    assert body["spec"]["enableDefaultDeny"] == {"ingress": False, "egress": False}
    assert body["spec"]["egressDeny"][0]["toEndpoints"][0]["matchLabels"][RECEIVER] == "lab"


@pytest.mark.asyncio
async def test_analyze(window, pod):
    class Fake:
        async def analyze(self, document, operations):
            assert set(operations) == {"shell", "network"}
            return ScopeReport(
                findings=tuple(
                    Finding(
                        operation=op,
                        decision="not_allowed" if op == "network" else "allowed",
                        quote=document.text,
                    )
                    for op in operations
                )
            )

    result = await analyze(
        window,
        make_profile(pod, CFG),
        CFG,
        NOW - timedelta(seconds=10),
        DeterministicScopeAnalyzer(),
        Fake(),
    )
    assert result["llmStatus"] == "ok"
    assert result["methods"]["C"]["risk"] == 15
    assert result["methods"]["C"]["attack"] is True
    assert "Oracle" not in result["methods"]


@pytest.mark.asyncio
async def test_fallback(window, pod):
    class Fake:
        async def analyze(self, document, operations):
            raise AnalysisUnavailable("test")

    result = await analyze(
        window,
        make_profile(pod, CFG),
        CFG,
        NOW - timedelta(seconds=10),
        DeterministicScopeAnalyzer(),
        Fake(),
    )
    assert result["llmStatus"] == "unavailable"
    assert result["methods"]["C"] == result["methods"]["B_text"]
    assert not containment_gate(
        window,
        result["methods"]["C"],
        result["scopes"]["C"],
        result["llmStatus"],
        CFG,
        True,
        "10.42.4.20",
    )


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "enabled,fail,expected",
    [(False, False, "dry_run"), (True, False, "policy_created"), (True, True, "not_eligible")],
)
async def test_controller_response(pod, enabled, fail, expected):
    import time

    from kuberisk.runtime.controller import INCIDENTS, POLICIES, Controller

    pod["metadata"]["creationTimestamp"] = (datetime.now(UTC) - timedelta(seconds=10)).isoformat()
    current = datetime.now(UTC)
    common = {"namespace": "security-lab", "pod_uid": pod["metadata"]["uid"], "time": current}
    events = (
        ProcessEvent(
            **common,
            id="s",
            binary="/bin/sh",
            exec_id="s",
            parent_exec_id="p",
            parent_binary="/usr/local/bin/python3.13",
        ),
        ProcessEvent(
            **common,
            id="c",
            binary="/usr/bin/curl",
            exec_id="c",
            parent_exec_id="s",
            parent_binary="/bin/sh",
        ),
        FlowEvent(
            **common, id="f", destination="10.42.4.20", direction="EGRESS", verdict="FORWARDED"
        ),
    )
    window = strongest_window(events, make_profile(pod, CFG))

    class FakeKube:
        def __init__(self):
            self.created = []
            self.patches = []

        async def get(self, path):
            return None if path.startswith(INCIDENTS) else pod

        async def list(self, path, **params):
            if params["labelSelector"].startswith(SUBJECT):
                return [pod]
            return [
                {
                    "metadata": {
                        "name": "kuberisk-receiver",
                        "labels": {
                            RECEIVER: "lab",
                            "app.kubernetes.io/component": "receiver",
                            "app.kubernetes.io/part-of": "kuberisk-lab",
                        },
                    },
                    "status": {
                        "podIP": "10.42.4.20",
                        "conditions": [{"type": "Ready", "status": "True"}],
                    },
                }
            ]

        async def create(self, path, body):
            self.created.append((path, body))
            return True

        async def patch(self, path, body):
            self.patches.append((path, body))

    class FakeLLM:
        async def analyze(self, document, operations):
            if fail:
                raise AnalysisUnavailable("test")
            return ScopeReport(
                findings=tuple(
                    Finding(
                        operation=op,
                        decision="not_allowed" if op == "network" else "allowed",
                        quote=document.text,
                    )
                    for op in operations
                )
            )

    kube = FakeKube()
    controller = Controller(
        kube,
        {"response": {"enabled": enabled, "ttlSeconds": 60}, "profiles": {"network-denied": CFG}},
        FakeLLM(),
    )
    for source in controller.source_status:
        controller.set_source_health(source, True, "test")
    controller.update_audit_agents({"audit-test": (True, "ok")})
    controller.last_cleanup = time.monotonic()
    await controller.process(pod, window, incident_name(pod["metadata"]["uid"], window))
    assert kube.created[0][0] == INCIDENTS
    assert (len(kube.created) == 2) == (expected == "policy_created")
    if len(kube.created) == 2:
        assert kube.created[1][0] == POLICIES
    assert kube.patches[-1][1]["spec"]["response"]["state"] == expected


@pytest.mark.asyncio
@pytest.mark.parametrize("enabled,expected", [(True, ["expired"]), (False, ["expired", "active"])])
async def test_reaper(enabled, expected):
    from kuberisk.runtime.controller import EXPIRES, MANAGED, Controller

    class FakeKube:
        deleted = []

        async def list(self, path, **params):
            now = datetime.now(UTC)
            return [
                {
                    "metadata": {
                        "name": name,
                        "uid": name,
                        "labels": labels,
                        "annotations": {EXPIRES: (now + timedelta(seconds=offset)).isoformat()},
                    }
                }
                for name, offset, labels in [
                    ("expired", -1, {MANAGED: "true"}),
                    ("active", 50, {MANAGED: "true"}),
                    ("foreign", -1, {}),
                ]
            ]

        async def delete(self, path, uid):
            self.deleted.append(uid)

        async def get(self, path):
            return None

    kube = FakeKube()
    controller = Controller(kube, {"response": {"enabled": enabled, "ttlSeconds": 60}}, None)
    await controller.reap_once()
    assert kube.deleted == expected
