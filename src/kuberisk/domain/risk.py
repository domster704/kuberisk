from dataclasses import dataclass

from .models import Profile, Verdict
from .response import action as action
from .response import recommend_action
from .rules import Window


def likelihood(score: int) -> int:
    """Преобразует сумму весов в авторскую порядковую шкалу 1–5.

    Args:
        score: Сумма весов обнаруженных признаков.

    Returns:
        Порядковая оценка возможности реализации угрозы.
    """
    return 1 + sum(score >= threshold for threshold in (1, 3, 5, 7))


@dataclass(frozen=True, slots=True)
class Decision:
    """Результат формализованного расчёта."""

    likelihood: int
    impact: int
    risk: int
    attack: bool
    recommendation: str


def decide(
    window: Window,
    profile: Profile,
    delta: int = 0,
) -> Decision:
    """Рассчитывает риск, классификацию и защитную рекомендацию.

    Args:
        window: Окно корреляции.
        profile: Доверенный профиль приложения.
        delta: Корректировка оценки возможности угрозы.

    Returns:
        Результат оценки риска.

    Raises:
        ValueError: Корректировка выходит за допустимые пределы.
    """
    if delta not in {-1, 0, 1}:
        raise ValueError("Недопустимая корректировка")

    level = max(
        1,
        min(
            5,
            likelihood(window.score) + (delta if window.candidate else 0),
        ),
    )

    risk = level * profile.impact
    attack = window.candidate and level >= 4

    return Decision(
        likelihood=level,
        impact=profile.impact,
        risk=risk,
        attack=attack,
        recommendation=recommend_action(
            risk,
            candidate=window.candidate,
            attack=attack,
            has_network_evidence="X3" in window.hits,
        ),
    )


def context_delta(
    window: Window,
    profile: Profile,
) -> int:
    """Оценивает доверенный контекст без обращения к LLM.

    Args:
        window: Окно корреляции.
        profile: Доверенный профиль приложения.

    Returns:
        Авторская корректировка от -1 до +1.
    """
    if not window.candidate:
        return 0

    approved = set(profile.approved_event_ids)

    # Все обнаруженные признаки объясняются
    # подтверждёнными разрешёнными операциями.
    if window.evidence <= approved:
        return -1

    unapproved = {key for key, ids in window.hits.items() if ids - approved}

    # Нехарактерная операция с Secrets
    # либо несколько неподтверждённых признаков.
    if "X4" in unapproved or len(unapproved) >= 2:
        return 1

    return 0


def validated_delta(
    window: Window,
    profile: Profile,
    verdict: Verdict,
) -> int:
    """Проверяет ссылки LLM и ограничивает изменение оценки.

    Args:
        window: Окно корреляции.
        profile: Доверенный профиль приложения.
        verdict: Структурированное заключение LLM.

    Returns:
        Допустимая корректировка оценки.

    Raises:
        ValueError: Ответ не подтверждается допустимыми доказательствами.
    """
    cited = set(verdict.evidence_ids)
    approved = set(profile.approved_event_ids)

    if not cited <= window.evidence:
        raise ValueError("Неизвестное или нерелевантное доказательство")

    if verdict.classification == "uncertain":
        return context_delta(window, profile)

    if not cited:
        raise ValueError("Отсутствуют доказательства")

    if verdict.classification == "benign":
        if not window.evidence <= approved or not window.evidence <= cited:
            raise ValueError("Штатность всех признаков не подтверждена")

        return -1

    if not cited - approved:
        raise ValueError("Нет неподтверждённых признаков")

    return 1
