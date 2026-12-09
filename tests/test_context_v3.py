import json
from datetime import timedelta

import httpx
import pytest
from pydantic import ValidationError

from kuberisk.application.context_analysis import (
    ContextCase,
    evaluate_context,
    summarize,
)
from kuberisk.application.ports import AnalysisUnavailable
from kuberisk.domain.authorization import (
    Finding,
    Operation,
    PolicyDocument,
    Scope,
    ScopeReport,
    merge_scopes,
    semantic_delta,
    validate_report,
)
from kuberisk.infrastructure.context_dataset import generate_context
from kuberisk.infrastructure.deterministic_analyzer import (
    DeterministicScopeAnalyzer,
)
from kuberisk.infrastructure.llm import LLMConfig
from kuberisk.infrastructure.semantic_analyzer import (
    SemanticScopeAnalyzer,
)


def fixture_case() -> ContextCase:
    """Возвращает сценарий с однозначным запретом чтения Secret."""
    return next(
        case
        for case in generate_context("dev", 1)
        if case.family == "explicit_secret" and case.sample.attack
    )


def test_dataset() -> None:
    """Проверяет размеры, воспроизводимость и разделение семейств."""
    dev = generate_context("dev")
    test = generate_context("test")

    assert len(dev) == 60
    assert len(test) == 140

    assert dev == generate_context("dev")

    assert {case.family for case in dev}.isdisjoint(case.family for case in test)

    assert len({case.sample.id for case in dev + test}) == 200

    assert all(not case.sample.profile.approved_event_ids for case in dev + test)


@pytest.mark.parametrize(
    "scopes,expected",
    [
        ([], "uncertain"),
        (["allowed"], "allowed"),
        (["allowed", "uncertain"], "uncertain"),
        (["allowed", "not_allowed"], "not_allowed"),
    ],
)
def test_merge(
    scopes: list[Scope],
    expected: Scope,
) -> None:
    """Проверяет консервативное объединение документов."""
    assert merge_scopes(scopes) == expected


@pytest.mark.parametrize(
    "scopes,expected",
    [
        ({}, 0),
        ({"e": "allowed"}, -1),
        (
            {
                "e": "not_allowed",
                "f": "uncertain",
            },
            1,
        ),
        (
            {
                "e": "allowed",
                "f": "uncertain",
            },
            0,
        ),
    ],
)
def test_delta(
    scopes: dict[str, Scope],
    expected: int,
) -> None:
    """Проверяет ограничения корректировки риска."""
    assert semantic_delta(scopes) == expected


def test_applicability() -> None:
    """Проверяет применимость документа к Pod, субъекту и времени."""
    case = fixture_case()

    document = case.documents[0]
    event = case.sample.events[0]

    assert document.applies_to(event)

    for update in (
        {"verified": False},
        {"pod_uid": "wrong"},
        {"namespace": "wrong"},
        {"audit_actor": "wrong"},
        {"valid_until": event.time},
    ):
        modified = document.model_copy(
            update=update,
        )

        assert not modified.applies_to(event)

    assert not document.applies_to(
        event.model_copy(
            update={
                "time": (document.valid_from - timedelta(seconds=1)),
            }
        )
    )


def test_invalid_interval() -> None:
    """Запрещает некорректный период действия документа."""
    document = fixture_case().documents[0]

    with pytest.raises(ValidationError):
        PolicyDocument.model_validate(
            document.model_dump()
            | {
                "valid_until": document.valid_from,
            }
        )


def test_quote() -> None:
    """Отклоняет неподтверждённую цитату и дублирование операций."""
    document = fixture_case().documents[0]

    finding = Finding(
        operation="secret",
        decision="not_allowed",
        quote="Несуществующая цитата",
    )

    with pytest.raises(
        ValueError,
        match="unknown_quote",
    ):
        validate_report(
            ScopeReport(findings=(finding,)),
            document,
            ("secret",),
        )

    with pytest.raises(
        ValueError,
        match="invalid_operation_set",
    ):
        validate_report(
            ScopeReport(
                findings=(finding, finding),
            ),
            document,
            ("secret",),
        )


@pytest.mark.asyncio
async def test_baseline_and_oracle() -> None:
    """Проверяет сквозную оценку риска на всём наборе."""
    results = [
        await evaluate_context(
            case,
            DeterministicScopeAnalyzer(),
        )
        for case in generate_context("test", 1)
    ]

    summary = summarize(results)

    assert len(results) == 28

    assert summary["classification"]["Oracle"]["f1"] == 1

    assert summary["scope"]["B_text"]["false_authorizations"] == 0

    assert all(result.risks["B_text"] in range(1, 26) for result in results)


@pytest.mark.asyncio
async def test_no_call_for_expired() -> None:
    """Исключает передачу просроченного документа в LLM."""
    case = next(
        case
        for case in generate_context("test", 1)
        if case.family == "expired_document" and not case.scorable
    )

    class NeverCalled:
        """Анализатор, который не должен быть вызван."""

        async def analyze(
            self,
            document: PolicyDocument,
            operations: tuple[Operation, ...],
        ) -> ScopeReport:
            """Запрещает вызов LLM."""
            raise AssertionError("LLM не должна вызываться")

    result = await evaluate_context(
        case,
        DeterministicScopeAnalyzer(),
        NeverCalled(),
    )

    assert not result.reports
    assert result.truth is None

    assert set(result.scopes["C"].values()) == {"uncertain"}


@pytest.mark.asyncio
async def test_fallback() -> None:
    """Сохраняет базовый результат при отказе внешнего анализатора."""

    class Unavailable:
        """Недоступный интеллектуальный анализатор."""

        async def analyze(
            self,
            document: PolicyDocument,
            operations: tuple[Operation, ...],
        ) -> ScopeReport:
            """Имитирует недоступность API."""
            raise AnalysisUnavailable("test")

    result = await evaluate_context(
        fixture_case(),
        DeterministicScopeAnalyzer(),
        Unavailable(),
    )

    assert result.risks["C"] == result.risks["B_text"]
    assert result.scopes["C"] == result.scopes["B_text"]

    assert result.reports[0]["status"] == "unavailable"


@pytest.mark.asyncio
async def test_http_and_risk_change() -> None:
    """Проверяет JSON Schema, отсутствие меток и влияние ответа на риск."""
    case = next(
        case
        for case in generate_context("test", 1)
        if case.family == "operations_paraphrase" and not case.sample.attack
    )

    document = case.documents[0]

    def handler(
        request: httpx.Request,
    ) -> httpx.Response:
        """Имитирует корректный ответ интеллектуального анализатора."""
        body = json.loads(request.content)

        context = json.loads(body["messages"][1]["content"])

        assert set(context) == {
            "document",
            "operations",
        }

        assert context["document"] == document.text

        assert body["response_format"]["type"] == "json_schema"

        assert case.sample.id not in request.content.decode()

        assert request.headers["Authorization"] == "Bearer test-key"

        assert "tools" not in body

        report = ScopeReport(
            findings=tuple(
                Finding(
                    operation=operation,
                    decision="allowed",
                    quote=document.text,
                )
                for operation in context["operations"]
            )
        )

        return httpx.Response(
            200,
            json={
                "choices": [
                    {
                        "finish_reason": "stop",
                        "message": {
                            "content": report.model_dump_json(),
                        },
                    },
                ],
            },
        )

    async with httpx.AsyncClient(
        transport=httpx.MockTransport(handler),
    ) as client:
        analyzer = SemanticScopeAnalyzer(
            client,
            LLMConfig(
                "http://test/v1",
                "test-key",
                "model",
                response_format="json_schema",
            ),
        )

        result = await evaluate_context(
            case,
            DeterministicScopeAnalyzer(),
            analyzer,
        )

    assert result.reports[0]["status"] == "ok"

    assert result.deltas["C"] == -1
    assert not result.attacks["C"]

    assert result.risks["C"] < result.risks["B_text"]
