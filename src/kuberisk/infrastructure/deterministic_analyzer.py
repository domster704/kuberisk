import re

from kuberisk.domain.authorization import (
    Finding,
    Operation,
    PolicyDocument,
    ScopeReport,
)

ALIASES: dict[Operation, str] = {
    "shell": (
        r"\bshell\b|\bbash\b|оболочк|"
        r"интерпретатор|командн\w* строк"
    ),
    "network": (
        r"сетев|\bпо сети\b|соединени|"
        r"доступност|\bcurl\b|\bэтому адрес"
    ),
    "secret": (
        r"\bsecrets?\b|секрет|учётн\w* данн|"
        r"учетн\w* данн|хранилищ\w* парол"
    ),
}

DENY = re.compile(
    r"не\s+(?:допуска\w*|разреш\w*|предостав\w*|вход\w*)|"
    r"запрещ\w*|нельзя|исключ\w*|за рамками|"
    r"отдельн\w* согласован\w*"
)

ALLOW = re.compile(
    r"\b(?:разреш\w*|допуска\w*|можно|"
    r"согласован\w*|поручено|включает)\b"
)

CONDITIONAL = re.compile(
    r"лишь после|только после|при условии|"
    r"при наличии|до получения"
)

EXCLUSIVE = re.compile(r"\b(?:разреш\w*|допуска\w*|включает)\s+только\b")


class DeterministicScopeAnalyzer:
    """Базовый текстовый анализатор с явными правилами и словарём."""

    async def analyze(
        self,
        document: PolicyDocument,
        operations: tuple[Operation, ...],
    ) -> ScopeReport:
        """Интерпретирует каждую операцию по текстовым правилам.

        Args:
            document: Применимый документ безопасности.
            operations: Наблюдаемые виды операций.

        Returns:
            Заключение по каждой операции.
        """
        findings = tuple(self._classify(document.text, operation) for operation in operations)

        return ScopeReport(findings=findings)

    @staticmethod
    def _classify(
        text: str,
        operation: Operation,
    ) -> Finding:
        """Возвращает решение и точный фрагмент исходного документа.

        Args:
            text: Текст документа безопасности.
            operation: Анализируемый вид операции.

        Returns:
            Интерпретация области разрешённых работ.
        """
        allowed = ""
        denied = ""

        for original in re.split(r"[.;\n]+", text):
            quote = original.strip()
            clause = quote.casefold()

            mentioned = {op for op, pattern in ALIASES.items() if re.search(pattern, clause)}

            deny = DENY.search(clause)
            allow = ALLOW.search(DENY.sub("", clause))

            # Сложную смешанную или условную формулировку
            # не считаем доказанным разрешением.
            if (deny and allow) or (allow and CONDITIONAL.search(clause)):
                continue

            if operation in mentioned:
                if deny:
                    denied = quote
                elif allow:
                    allowed = quote

            elif allow and mentioned and EXCLUSIVE.search(clause):
                denied = quote

        if denied:
            return Finding(
                operation=operation,
                decision="not_allowed",
                quote=denied,
            )

        if allowed:
            return Finding(
                operation=operation,
                decision="allowed",
                quote=allowed,
            )

        return Finding(
            operation=operation,
            decision="uncertain",
            quote="",
        )
