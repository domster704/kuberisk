from dataclasses import dataclass
from time import perf_counter

from kuberisk.domain.models import Case
from kuberisk.domain.risk import (
    Decision,
    context_delta,
    decide,
    validated_delta,
)
from kuberisk.domain.rules import detect, strongest_window

from .ports import AnalysisUnavailable, Analyzer


@dataclass(frozen=True, slots=True)
class Result:
    """Результат анализа одного экспериментального сценария."""

    case_id: str
    truth: bool

    naive: bool
    baseline: Decision
    contextual: Decision
    intelligent: Decision | None

    llm_status: str
    llm_ms: float | None

    evidence_ids: tuple[str, ...]

    llm_error: str | None = None
    llm_classification: str | None = None
    llm_evidence_ids: tuple[str, ...] = ()
    llm_delta: int | None = None


async def evaluate(
    case: Case,
    analyzer: Analyzer | None = None,
) -> Result:
    """Выполняет сравнительный анализ экспериментального сценария.

    Метод A использует отдельные признаки угроз.
    Метод B использует корреляцию событий.
    Метод B_context дополнительно учитывает доверенный контекст.
    Метод C использует заключение интеллектуального анализатора.

    Эталонный класс не передаётся интеллектуальному анализатору.

    Args:
        case: Размеченный экспериментальный сценарий.
        analyzer: Необязательный интеллектуальный анализатор.

    Returns:
        Результаты всех доступных методов и диагностика LLM.
    """
    window = strongest_window(
        case.events,
        case.profile,
    )

    naive = any(detect((event,), case.profile) for event in case.events)

    baseline = decide(
        window,
        case.profile,
    )

    contextual = decide(
        window,
        case.profile,
        context_delta(window, case.profile),
    )

    intelligent: Decision | None = None

    status = "disabled"
    elapsed: float | None = None

    error: str | None = None
    classification: str | None = None
    llm_evidence: tuple[str, ...] = ()
    applied_delta: int | None = None

    if analyzer is not None:
        intelligent = contextual
        status = "not_candidate"

        if window.candidate:
            started = perf_counter()

            try:
                verdict = await analyzer.analyze(
                    window,
                    case.profile,
                )

                classification = verdict.classification
                llm_evidence = verdict.evidence_ids

                delta = validated_delta(
                    window,
                    case.profile,
                    verdict,
                )

                intelligent = decide(
                    window,
                    case.profile,
                    delta,
                )

                applied_delta = delta
                status = "ok"

            except AnalysisUnavailable as exc:
                status = "unavailable"
                error = str(exc)

            except ValueError as exc:
                status = "rejected"
                error = str(exc)

            finally:
                elapsed = (perf_counter() - started) * 1000

    return Result(
        case_id=case.id,
        truth=case.attack,
        naive=naive,
        baseline=baseline,
        contextual=contextual,
        intelligent=intelligent,
        llm_status=status,
        llm_ms=elapsed,
        evidence_ids=tuple(sorted(window.evidence)),
        llm_error=error,
        llm_classification=classification,
        llm_evidence_ids=llm_evidence,
        llm_delta=applied_delta,
    )


def metrics(
    pairs: list[tuple[bool, bool]],
) -> dict[str, int | float | None]:
    """Вычисляет метрики бинарной классификации.

    Args:
        pairs: Пары эталонных и предсказанных классов.

    Returns:
        Матрица ошибок и рассчитанные метрики.
    """
    tp = sum(actual and predicted for actual, predicted in pairs)

    tn = sum(not actual and not predicted for actual, predicted in pairs)

    fp = sum(not actual and predicted for actual, predicted in pairs)

    fn = sum(actual and not predicted for actual, predicted in pairs)

    def ratio(a: int, b: int) -> float | None:
        """Выполняет деление с обработкой нулевого знаменателя."""
        return a / b if b else None

    return {
        "tp": tp,
        "tn": tn,
        "fp": fp,
        "fn": fn,
        "accuracy": ratio(tp + tn, len(pairs)),
        "precision": ratio(tp, tp + fp),
        "recall": ratio(tp, tp + fn),
        "f1": ratio(2 * tp, 2 * tp + fp + fn),
        "fpr": ratio(fp, fp + tn),
        "fnr": ratio(fn, fn + tp),
    }
