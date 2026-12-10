from pathlib import Path
from typing import Protocol

from kuberisk.domain.models import Event

from .models import Capture


class Collector(Protocol):
    """Порт получения нормализованных событий."""

    async def collect(
        self,
        directory: Path,
        capture: Capture,
    ) -> tuple[Event, ...]:
        """Получает события указанного эксперимента.

        Args:
            directory: Директория сохранённой телеметрии.
            capture: Метаданные эксперимента.

        Returns:
            Нормализованные события.
        """
        ...
