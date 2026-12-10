import hashlib
import time
from dataclasses import asdict
from datetime import datetime, timedelta
from typing import Any

from kuberisk.application.ports import AnalysisUnavailable
from kuberisk.domain.authorization import (
    PolicyDocument,
    observed_operations,
    semantic_delta,
    validate_report,
)
from kuberisk.domain.models import Profile
from kuberisk.domain.risk import context_delta, decide
from kuberisk.domain.rules import Window
from kuberisk.infrastructure.deterministic_analyzer import DeterministicScopeAnalyzer
from kuberisk.infrastructure.llm import SemanticScopeAnalyzer
from kuberisk.runtime.controller.constants import NS

Json = dict[str, Any]


async def analyze(
    window: Window,
    profile: Profile,
    config: Json,
    created: datetime,
    baseline: DeterministicScopeAnalyzer,
    llm: SemanticScopeAnalyzer,
) -> Json:
    """Interpret the approved document without exposing experiment labels."""
    operations = observed_operations(window)
    requested = tuple(sorted(set(operations.values())))
    document = PolicyDocument(
        id=config["documentId"],
        namespace=NS,
        pod_uid=profile.pod_uid,
        audit_actor=profile.actor,
        verified=True,
        valid_from=created,
        valid_until=created + timedelta(hours=24),
        text=config["document"],
    )

    baseline_scopes = dict.fromkeys(requested, "uncertain")
    selected_scopes = dict.fromkeys(requested, "uncertain")
    llm_report = None
    llm_status = "not_applicable"
    llm_ms = 0.0
    evidence = {event.id: event for event in window.events}

    if requested and all(document.applies_to(evidence[key]) for key in operations):
        report = await baseline.analyze(document, requested)
        baseline_scopes = validate_report(report, document, requested)
        selected_scopes = baseline_scopes
        started = time.perf_counter()

        try:
            report = await llm.analyze(document, requested)
            selected_scopes = validate_report(report, document, requested)
            llm_report = report.model_dump(mode="json")
            llm_status = "ok"
        except AnalysisUnavailable:
            llm_status = "unavailable"
        except ValueError:
            llm_status = "rejected"

        llm_ms = (time.perf_counter() - started) * 1000

    deltas = {
        "B": 0,
        "B_context": context_delta(window, profile),
        "B_text": semantic_delta(baseline_scopes),
        "C": semantic_delta(selected_scopes),
    }
    decisions = {method: asdict(decide(window, profile, delta)) for method, delta in deltas.items()}

    return {
        "methods": decisions,
        "deltas": deltas,
        "scopes": {"B_text": baseline_scopes, "C": selected_scopes},
        "llmStatus": llm_status,
        "llmMs": llm_ms,
        "llmReport": llm_report,
        "documentId": document.id,
        "documentSha256": hashlib.sha256(document.text.encode()).hexdigest(),
    }
