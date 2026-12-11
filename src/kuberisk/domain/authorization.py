from __future__ import annotations

from typing import Literal

from pydantic import AwareDatetime, Field, model_validator

from kuberisk.domain.models import AuditEvent, Event, Model
from kuberisk.domain.rules import Window

type Operation = Literal["shell", "network", "secret"]
type Scope = Literal["allowed", "not_allowed", "uncertain"]

OPERATIONS: dict[str, Operation] = {
    "X1": "shell",
    "X2": "network",
    "X3": "network",
    "X4": "secret",
}


class PolicyDocument(Model):
    """Документ с метаданными, проверенными вне LLM."""

    id: str = Field(min_length=1, max_length=128)
    namespace: str
    pod_uid: str
    audit_actor: str
    verified: bool
    valid_from: AwareDatetime
    valid_until: AwareDatetime
    text: str = Field(min_length=1, max_length=4000)

    @model_validator(mode="after")
    def validate_period(self) -> PolicyDocument:
        """Проверяет корректность интервала действия документа."""
        if self.valid_until <= self.valid_from:
            raise ValueError("Некорректный период документа")

        return self

    def applies_to(self, event: Event) -> bool:
        """Проверяет применимость документа к наблюдаемому событию.

        Args:
            event: Нормализованное событие безопасности.

        Returns:
            Признак применимости документа к событию.
        """
        return (
            self.verified
            and self.namespace == event.namespace
            and self.pod_uid == event.pod_uid
            and self.valid_from <= event.time < self.valid_until
            and (not isinstance(event, AuditEvent) or event.actor == self.audit_actor)
        )


class Finding(Model):
    """Интерпретация области работ по одной операции."""

    operation: Operation
    decision: Scope
    quote: str = Field(max_length=1000)


class ScopeReport(Model):
    """Структурированное заключение по документу."""

    findings: tuple[Finding, ...] = Field(
        min_length=1,
        max_length=3,
    )


def normalize_whitespace(text: str) -> str:
    """Нормализует пробельные символы."""
    return " ".join(text.split())


def validate_report(
    report: ScopeReport,
    document: PolicyDocument,
    operations: tuple[Operation, ...],
) -> dict[Operation, Scope]:
    """Проверяет полноту ответа и существование цитат.

    Args:
        report: Заключение анализатора.
        document: Исходный документ.
        operations: Запрошенные виды операций.

    Returns:
        Решения по операциям.

    Raises:
        ValueError: Ответ не соответствует контракту.
    """
    decisions = {item.operation: item.decision for item in report.findings}

    if len(decisions) != len(report.findings) or set(decisions) != set(operations):
        raise ValueError("invalid_operation_set")

    normalized_document = normalize_whitespace(document.text)

    for item in report.findings:
        quote = normalize_whitespace(item.quote)

        if item.decision != "uncertain" and not quote:
            raise ValueError("missing_quote")

        if quote and quote not in normalized_document:
            raise ValueError("unknown_quote")

    return decisions


def observed_operations(
    window: Window,
) -> dict[str, Operation]:
    """Сопоставляет идентификаторы доказательств с видами операций.

    Args:
        window: Окно корреляции событий.

    Returns:
        Соответствие идентификаторов событий видам операций.
    """
    return {
        event_id: OPERATIONS[feature] for feature, ids in window.hits.items() for event_id in ids
    }


def merge_scopes(scopes: list[Scope]) -> Scope:
    """Объединяет документы с приоритетом запрета и неопределённости.

    Args:
        scopes: Заключения по применимым документам.

    Returns:
        Итоговая интерпретация области работ.
    """
    if "not_allowed" in scopes:
        return "not_allowed"

    if scopes and all(scope == "allowed" for scope in scopes):
        return "allowed"

    return "uncertain"


def semantic_delta(scopes: dict[str, Scope]) -> int:
    """Преобразует контекст в ограниченную авторскую поправку к L.

    Args:
        scopes: Интерпретации наблюдаемых операций.

    Returns:
        Корректировка оценки угрозы от -1 до +1.
    """
    if "not_allowed" in scopes.values():
        return 1

    if scopes and all(scope == "allowed" for scope in scopes.values()):
        return -1

    return 0
