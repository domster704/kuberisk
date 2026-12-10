from datetime import timedelta

from kuberisk.application.context import (
    ContextCase,
    ContextResult,
    ScopeAnalyzer,
    evaluate_context,
)
from kuberisk.domain.authorization import PolicyDocument
from kuberisk.domain.models import Case, Event

from .models import SCENARIOS, Capture
from .telemetry import build_profile, verify_telemetry


async def evaluate_live(
    capture: Capture,
    events: tuple[Event, ...],
    baseline: ScopeAnalyzer,
    llm: ScopeAnalyzer | None = None,
) -> ContextResult:
    """Выполняет анализ реально наблюдавшихся событий.

    Args:
        capture: Метаданные эксперимента.
        events: Нормализованная телеметрия.
        baseline: Детерминированный анализатор.
        llm: Семантический анализатор.

    Returns:
        Результат сравнительного эксперимента.
    """
    verify_telemetry(capture, events)

    scenario = SCENARIOS[capture.scenario]

    profile = build_profile(capture)

    document = PolicyDocument(
        id=f"lab-{capture.scenario}",
        namespace=capture.namespace,
        pod_uid=capture.pod_uid,
        audit_actor=capture.actor,
        verified=True,
        valid_from=capture.started_at - timedelta(seconds=1),
        valid_until=capture.finished_at + timedelta(seconds=1),
        text=scenario.document,
    )

    case = ContextCase(
        sample=Case(
            id=capture.pod_uid,
            attack=scenario.attack is True,
            profile=profile,
            events=events,
        ),
        family=capture.scenario,
        documents=(document,),
        expected=scenario.expected,
        scorable=scenario.attack is not None,
    )

    return await evaluate_context(
        case,
        baseline,
        llm,
    )
