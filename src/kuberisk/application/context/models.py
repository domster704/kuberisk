from __future__ import annotations

from dataclasses import dataclass
from typing import Protocol

from pydantic import model_validator

from kuberisk.domain.authorization import Operation, PolicyDocument, Scope, ScopeReport
from kuberisk.domain.models import Case, Model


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
