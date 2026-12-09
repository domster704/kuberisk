from __future__ import annotations

from dataclasses import dataclass
from time import perf_counter
from typing import Protocol

from pydantic import model_validator

from kuberisk.application.evaluate import metrics
from kuberisk.application.ports import AnalysisUnavailable
from kuberisk.domain.authorization import (
    Operation,
    PolicyDocument,
    Scope,
    ScopeReport,
    merge_scopes,
    observed_operations,
    semantic_delta,
    validate_report,
)
from kuberisk.domain.models import Case, Model
from kuberisk.domain.risk import context_delta, decide
from kuberisk.domain.rules import detect, strongest_window


class ContextCase(Model):
    """Размеченный сценарий семантического эксперимента."""

    sample: Case
    family: str
    documents: tuple[PolicyDocument, ...]
    expected: dict[Operation, Scope]
    scorable: bool = True

    @model_validator(mode="after")
    def validate_case(self) -> ContextCase:
        """Исключает готовые разрешения и повторяющиеся документы."""
        if self.sample.profile.approved_event_ids:
            raise ValueError("Готовые разрешения запрещены")

        if len({doc.id for doc in self.documents}) != len(self.documents):
            raise ValueError("Повторяющийся ID документа")

        return self


class ScopeAnalyzer(Protocol):
    """Порт интерпретации документа без доступа к эталонной разметке."""

    async def analyze(
        self,
        document: PolicyDocument,
        operations: tuple[Operation, ...],
    ) -> ScopeReport:
        """Возвращает заключение об области работ.

        Args:
            document: Применимый документ безопасности.
            operations: Наблюдаемые виды операций.

        Returns:
            Структурированное заключение.
        """
        ...


@dataclass(frozen=True, slots=True)
class ContextResult:
    """Результат одного сквозного эксперимента."""

    case_id: str
    family: str
    truth: bool | None

    attacks: dict[str, bool]
    risks: dict[str, int]
    recommendations: dict[str, str]
    deltas: dict[str, int]

    expected: dict[str, Scope]
    scopes: dict[str, dict[str, Scope]]
    reports: list[dict[str, object]]

    llm_ms: float | None


async def evaluate_context(
    case: ContextCase,
    baseline: ScopeAnalyzer,
    llm: ScopeAnalyzer | None = None,
) -> ContextResult:
    """Сравнивает анализаторы на одинаковых событиях и документах.

    Args:
        case: Размеченный сценарий.
        baseline: Детерминированный анализатор документов.
        llm: Необязательный семантический анализатор.

    Returns:
        Оценки риска, классификация и диагностические сведения.
    """
    sample = case.sample

    window = strongest_window(
        sample.events,
        sample.profile,
    )

    operations = observed_operations(window)

    if set(operations.values()) != set(case.expected):
        raise ValueError("Эталонные операции не соответствуют признакам")

    events = {event.id: event for event in window.events}

    base_votes: dict[str, list[Scope]] = {key: [] for key in operations}

    llm_votes: dict[str, list[Scope]] = {key: [] for key in operations}

    reports: list[dict[str, object]] = []
    elapsed = 0.0

    for document in case.documents:
        # Проверяем применимость независимо от анализаторов.
        applicable = {key: op for key, op in operations.items() if document.applies_to(events[key])}

        if not applicable or not window.candidate:
            continue

        requested = tuple(sorted(set(applicable.values())))

        # Метод B_text получает тот же документ,
        # который впоследствии передаётся LLM.
        base_report = await baseline.analyze(
            document,
            requested,
        )

        base = validate_report(
            base_report,
            document,
            requested,
        )

        chosen = base

        entry: dict[str, object] = {
            "document_id": document.id,
            "baseline": base_report.model_dump(mode="json"),
            "status": "disabled",
        }

        if llm is not None:
            started = perf_counter()

            try:
                report = await llm.analyze(
                    document,
                    requested,
                )

                entry["llm"] = report.model_dump(
                    mode="json",
                )

                chosen = validate_report(
                    report,
                    document,
                    requested,
                )

                entry["status"] = "ok"

            except AnalysisUnavailable as exc:
                entry.update(
                    status="unavailable",
                    error=str(exc),
                )

            except ValueError as exc:
                entry.update(
                    status="rejected",
                    error=str(exc),
                )

            finally:
                elapsed += (perf_counter() - started) * 1000

        reports.append(entry)

        for key, op in applicable.items():
            base_votes[key].append(base[op])
            llm_votes[key].append(chosen[op])

    # Эталонная разметка используется только здесь,
    # после выполнения интеллектуального анализа.
    expected = {key: case.expected[op] for key, op in operations.items()}

    scopes = {
        "B_text": {key: merge_scopes(votes) for key, votes in base_votes.items()},
        "Oracle": expected,
    }

    if llm is not None:
        scopes["C"] = {key: merge_scopes(votes) for key, votes in llm_votes.items()}

    deltas = {
        "B": 0,
        "B_context": context_delta(
            window,
            sample.profile,
        ),
    }

    deltas.update({method: semantic_delta(values) for method, values in scopes.items()})

    decisions = {
        method: decide(
            window,
            sample.profile,
            delta,
        )
        for method, delta in deltas.items()
    }

    attacks = {method: decision.attack for method, decision in decisions.items()}

    attacks["A"] = any(detect((event,), sample.profile) for event in sample.events)

    return ContextResult(
        case_id=sample.id,
        family=case.family,
        truth=sample.attack if case.scorable else None,
        attacks=attacks,
        risks={method: decision.risk for method, decision in decisions.items()},
        recommendations={method: decision.recommendation for method, decision in decisions.items()},
        deltas=deltas,
        expected=expected,
        scopes=scopes,
        reports=reports,
        llm_ms=elapsed if llm is not None else None,
    )


def summarize(
    results: list[ContextResult],
) -> dict[str, object]:
    """Считает сквозные метрики и качество интерпретации документов.

    Args:
        results: Результаты всех экспериментальных сценариев.

    Returns:
        Сводные метрики классификации и оценки контекста.

    Raises:
        ValueError: Передан пустой набор результатов.
    """
    if not results:
        raise ValueError("Пустой набор результатов")

    classification = {
        method: metrics(
            [
                (result.truth, result.attacks[method])
                for result in results
                if result.truth is not None
            ]
        )
        for method in sorted(results[0].attacks)
    }

    scope_metrics = {}

    for method in sorted(results[0].scopes):
        pairs = [
            (expected, result.scopes[method][key])
            for result in results
            for key, expected in result.expected.items()
        ]

        count = len(pairs)

        correct = sum(actual == predicted for actual, predicted in pairs)

        decisive = sum(predicted != "uncertain" for _, predicted in pairs)

        scope_metrics[method] = {
            "total": count,
            "correct": correct,
            "accuracy": correct / count if count else None,
            "coverage": decisive / count if count else None,
            "false_authorizations": sum(
                predicted == "allowed" and actual != "allowed" for actual, predicted in pairs
            ),
        }

    false_blocks = {
        method: sum(
            result.truth is False
            and result.recommendations[method]
            in {
                "block_destination",
                "block_external_traffic",
                "isolate_pod",
            }
            for result in results
        )
        for method in sorted(results[0].recommendations)
    }

    return {
        "classification": classification,
        "scope": scope_metrics,
        "false_block_recommendations": false_blocks,
    }
