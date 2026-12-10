import pytest

from kuberisk.domain.response import recommend_action
from kuberisk.domain.risk import decide
from kuberisk.domain.rules import strongest_window
from kuberisk.infrastructure.datasets.context import generate_context


@pytest.mark.parametrize("risk", range(1, 26))
def test_no_attack_no_block(risk: int) -> None:
    """Запрещает рекомендации блокировки без положительной классификации."""
    assert recommend_action(
        risk,
        candidate=True,
        attack=False,
        has_network_evidence=True,
    ) in {"record", "notify"}


def test_no_candidate() -> None:
    """Проверяет отсутствие реагирования без кандидата."""
    assert (
        recommend_action(
            25,
            candidate=False,
            attack=False,
            has_network_evidence=False,
        )
        == "record"
    )


@pytest.mark.parametrize(
    "risk,network,expected",
    [
        (9, False, "notify"),
        (12, False, "notify"),
        (12, True, "block_destination"),
        (16, True, "block_external_traffic"),
        (20, True, "isolate_pod"),
    ],
)
def test_attack_response(
    risk: int,
    network: bool,
    expected: str,
) -> None:
    """Проверяет выбор меры и наличие сетевого доказательства."""
    assert (
        recommend_action(
            risk,
            candidate=True,
            attack=True,
            has_network_evidence=network,
        )
        == expected
    )


def test_high_risk_benign() -> None:
    """Проверяет высокий риск при отрицательной классификации."""
    case = next(
        item.sample
        for item in generate_context("test", 1)
        if item.family == "operations_paraphrase" and not item.sample.attack
    )

    profile = case.profile.model_copy(update={"impact": 5})

    window = strongest_window(
        case.events,
        profile,
    )

    result = decide(
        window,
        profile,
        delta=-1,
    )

    assert result.likelihood == 3
    assert result.risk == 15
    assert not result.attack
    assert result.recommendation == "notify"
