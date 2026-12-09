import json
from datetime import timedelta

import httpx
import pytest
from pydantic import ValidationError

from kuberisk.application.evaluate import evaluate, metrics
from kuberisk.application.ports import AnalysisUnavailable
from kuberisk.domain.models import Case, Profile, Verdict
from kuberisk.domain.risk import (
    action,
    context_delta,
    decide,
    likelihood,
    validated_delta,
)
from kuberisk.domain.rules import Window, strongest_window
from kuberisk.infrastructure.dataset import generate
from kuberisk.infrastructure.llm import LLMConfig, OpenAIAnalyzer


def candidate_case() -> Case:
    """Возвращает сценарий с X4 без других признаков."""
    return next(
        case
        for case in generate()
        if case.attack and len(case.events) == 1 and case.events[0].kind == "audit"
    )


@pytest.mark.parametrize(
    "score,expected",
    list(enumerate([1, 2, 2, 3, 3, 4, 4, 5, 5])),
)
def test_likelihood(
    score: int,
    expected: int,
) -> None:
    """Проверяет все возможные значения суммы весов."""
    assert likelihood(score) == expected


@pytest.mark.parametrize(
    "risk,expected",
    [
        (4, "record"),
        (5, "notify"),
        (9, "notify"),
        (10, "block_destination"),
        (14, "block_destination"),
        (15, "block_external_traffic"),
        (19, "block_external_traffic"),
        (20, "isolate_pod"),
        (25, "isolate_pod"),
    ],
)
def test_action(
    risk: int,
    expected: str,
) -> None:
    """Проверяет границы уровней риска."""
    assert action(risk) == expected


def test_dataset() -> None:
    """Проверяет воспроизводимость и баланс классов."""
    cases = generate()

    assert cases == generate()
    assert len(cases) == 16
    assert sum(case.attack for case in cases) == 8

    assert len({event.id for case in cases for event in case.events}) == sum(
        len(case.events) for case in cases
    )


def test_wrong_pod() -> None:
    """Запрещает объединение событий разных Pod."""
    data = candidate_case().model_dump(
        mode="json",
    )

    data["events"][0]["pod_uid"] = "different"

    with pytest.raises(ValidationError):
        Case.model_validate(data)


def test_window_boundary() -> None:
    """Проверяет границу окна корреляции."""
    case = next(
        case
        for case in generate()
        if len(case.events) == 2 and {e.kind for e in case.events} == {"process", "flow"}
    )

    a, b = case.events

    within = (
        a,
        b.model_copy(update={"time": (a.time + timedelta(seconds=60))}),
    )

    outside = (
        a,
        b.model_copy(update={"time": (a.time + timedelta(seconds=61))}),
    )

    assert strongest_window(
        within,
        case.profile,
    ).candidate

    assert not strongest_window(
        outside,
        case.profile,
    ).candidate


def test_unknown_evidence() -> None:
    """Отклоняет несуществующие доказательства LLM."""
    case = candidate_case()

    window = strongest_window(
        case.events,
        case.profile,
    )

    verdict = Verdict(
        classification="likely_attack",
        evidence_ids=("fake",),
        reason="test",
    )

    with pytest.raises(ValueError):
        validated_delta(
            window,
            case.profile,
            verdict,
        )


def test_unverified_benign() -> None:
    """Запрещает необоснованное снижение оценки риска."""
    case = candidate_case()

    window = strongest_window(
        case.events,
        case.profile,
    )

    verdict = Verdict(
        classification="benign",
        evidence_ids=tuple(window.evidence),
        reason="test",
    )

    with pytest.raises(ValueError):
        validated_delta(
            window,
            case.profile,
            verdict,
        )


@pytest.mark.asyncio
async def test_llm() -> None:
    """Проверяет асинхронный клиент и контракт запроса."""
    case = candidate_case()

    window = strongest_window(
        case.events,
        case.profile,
    )

    def handler(
        request: httpx.Request,
    ) -> httpx.Response:
        """Имитирует корректный ответ OpenAI API."""
        body = json.loads(request.content)

        context = json.loads(body["messages"][1]["content"])

        assert set(context) == {
            "profile",
            "events",
            "features",
        }

        assert case.id not in body["messages"][1]["content"]

        assert request.headers["Authorization"] == "Bearer test-key"

        assert request.url.path == "/v1/chat/completions"

        assert "tools" not in body

        verdict = Verdict(
            classification="likely_attack",
            evidence_ids=tuple(window.evidence),
            reason="test",
        )

        return httpx.Response(
            200,
            json={"choices": [{"message": {"content": (verdict.model_dump_json())}}]},
        )

    async with httpx.AsyncClient(
        transport=httpx.MockTransport(handler),
    ) as client:
        config = LLMConfig(
            "http://test/v1",
            "test-key",
            "test-model",
            1,
        )

        result = await evaluate(
            case,
            OpenAIAnalyzer(client, config),
        )

    assert result.llm_status == "ok"

    assert result.intelligent == decide(
        window,
        case.profile,
        1,
    )

    assert not result.baseline.attack
    assert result.intelligent.attack


@pytest.mark.asyncio
async def test_fallback() -> None:
    """Проверяет работоспособность при отказе LLM."""

    class Unavailable:
        """Имитирует недоступный интеллектуальный анализатор."""

        async def analyze(
            self,
            window: Window,
            profile: Profile,
        ) -> Verdict:
            """Имитирует ошибку внешнего анализатора."""
            raise AnalysisUnavailable("test")

    result = await evaluate(
        candidate_case(),
        Unavailable(),
    )

    assert result.llm_status == "unavailable"
    assert result.intelligent == result.contextual


def test_metrics() -> None:
    """Проверяет формулы метрик классификации."""
    result = metrics(
        [
            (True, True),
            (False, False),
            (False, True),
            (True, False),
        ]
    )

    assert result["f1"] == result["accuracy"] == result["fpr"] == 0.5

    assert metrics([(False, False)])["precision"] is None


def test_context_baseline() -> None:
    """Проверяет повышение риска без использования LLM."""
    case = candidate_case()

    assert (
        context_delta(
            strongest_window(
                case.events,
                case.profile,
            ),
            case.profile,
        )
        == 1
    )


@pytest.mark.asyncio
async def test_invalid_llm_json() -> None:
    """Проверяет обработку некорректного ответа LLM."""

    def handler(
        request: httpx.Request,
    ) -> httpx.Response:
        """Возвращает ответ, нарушающий JSON-контракт."""
        return httpx.Response(
            200,
            json={"choices": [{"message": {"content": "not json"}}]},
        )

    async with httpx.AsyncClient(
        transport=httpx.MockTransport(handler),
    ) as client:
        config = LLMConfig(
            "http://test/v1",
            "test-key",
            "test-model",
            1,
        )

        result = await evaluate(
            candidate_case(),
            OpenAIAnalyzer(client, config),
        )

    assert result.llm_status == "rejected"
    assert result.intelligent == result.contextual


@pytest.mark.asyncio
async def test_no_candidate_no_llm() -> None:
    """Проверяет, что LLM вызывается только для кандидатов."""

    class NeverCalled:
        """Анализатор, вызов которого считается ошибкой."""

        async def analyze(
            self,
            window: Window,
            profile: Profile,
        ) -> Verdict:
            """Запрещает выполнение интеллектуального анализа."""
            raise AssertionError("LLM не должна вызываться")

    case = next(
        case
        for case in generate()
        if not strongest_window(
            case.events,
            case.profile,
        ).candidate
    )

    result = await evaluate(
        case,
        NeverCalled(),
    )

    assert result.llm_status == "not_candidate"


def test_secret_not_in_repr() -> None:
    """Проверяет отсутствие ключа в repr конфигурации."""
    config = LLMConfig(
        "http://test/v1",
        "test-key",
        "model",
        1,
    )

    assert "test-key" not in repr(config)
