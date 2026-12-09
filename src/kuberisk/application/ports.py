from typing import Protocol

from kuberisk.domain.models import Profile, Verdict
from kuberisk.domain.rules import Window


class AnalysisUnavailable(Exception):
    """Ошибка внешнего анализатора без конфиденциальных данных."""


class Analyzer(Protocol):
    """Порт интеллектуального анализа.

    Не зависит от конкретного HTTP-клиента,
    поставщика LLM или используемой модели.
    """

    async def analyze(
        self,
        window: Window,
        profile: Profile,
    ) -> Verdict:
        """Возвращает гипотезу, не управляя кластером.

        Args:
            window: Коррелированные события.
            profile: Доверенный профиль приложения.

        Returns:
            Структурированное заключение анализатора.
        """
        ...
