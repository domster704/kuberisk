def action(risk: int) -> str:
    """Возвращает базовую меру по уровню риска.

    Args:
        risk: Итоговая оценка риска.

    Returns:
        Идентификатор меры из авторской шкалы риска.
    """
    if risk <= 4:
        return "record"

    if risk <= 9:
        return "notify"

    if risk <= 14:
        return "block_destination"

    if risk <= 19:
        return "block_external_traffic"

    return "isolate_pod"


def recommend_action(
    risk: int,
    *,
    candidate: bool,
    attack: bool,
    has_network_evidence: bool,
) -> str:
    """Ограничивает защитную рекомендацию с учётом доказательств.

    Args:
        risk: Итоговая оценка риска.
        candidate: Наличие кандидата на инцидент.
        attack: Положительная классификация угрозы.
        has_network_evidence: Наличие признака X3.

    Returns:
        Рекомендация для рассмотрения оператором, а не команда исполнения.
    """
    if not candidate:
        return "record"

    proposed = action(risk)

    if proposed in {"record", "notify"}:
        return proposed

    if not attack:
        return "notify"

    if proposed == "block_destination" and not has_network_evidence:
        return "notify"

    return proposed
