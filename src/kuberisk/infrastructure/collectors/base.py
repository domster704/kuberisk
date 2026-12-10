import asyncio
import hashlib
import json
from abc import ABC, abstractmethod
from datetime import datetime
from pathlib import Path
from typing import Any

from kuberisk.application.live_experiment import Capture
from kuberisk.domain.models import Event

type JsonObject = dict[str, Any]


def event_id(prefix: str, value: str) -> str:
    """Формирует стабильный идентификатор события.

    Args:
        prefix: Идентификатор источника.
        value: Исходный идентификатор или содержимое события.

    Returns:
        Идентификатор нормализованного события.
    """
    digest = hashlib.sha256(value.encode("utf-8")).hexdigest()

    return f"{prefix}:{digest}"


def in_period(value: str, capture: Capture) -> bool:
    """Проверяет принадлежность события интервалу эксперимента."""
    timestamp = datetime.fromisoformat(value)

    if timestamp.tzinfo is None:
        raise ValueError("Отсутствует часовой пояс события")

    return capture.started_at <= timestamp <= capture.finished_at


class JsonlCollector(ABC):
    """Базовый асинхронный коллектор сохранённой телеметрии."""

    filename: str

    async def collect(
        self,
        directory: Path,
        capture: Capture,
    ) -> tuple[Event, ...]:
        """Получает нормализованные события из JSONL.

        Args:
            directory: Директория эксперимента.
            capture: Метаданные эксперимента.

        Returns:
            Нормализованные события источника.
        """
        return await asyncio.to_thread(
            self._read,
            directory / self.filename,
            capture,
        )

    def _read(
        self,
        path: Path,
        capture: Capture,
    ) -> tuple[Event, ...]:
        """Читает и нормализует события источника."""
        result: list[Event] = []

        with path.open(encoding="utf-8") as file:
            for number, line in enumerate(file, start=1):
                if not line.strip():
                    continue

                try:
                    record = json.loads(line)

                    if not isinstance(record, dict):
                        raise ValueError("Ожидается JSON-объект")

                    event = self.normalize(
                        record,
                        capture,
                    )

                    if event is not None:
                        result.append(event)

                except (ValueError, KeyError, TypeError) as exc:
                    raise ValueError(f"{path.name}:{number}: {exc}") from exc

        return tuple(result)

    @abstractmethod
    def normalize(
        self,
        record: JsonObject,
        capture: Capture,
    ) -> Event | None:
        """Преобразует событие источника в доменную модель.

        Args:
            record: Исходное событие.
            capture: Метаданные эксперимента.

        Returns:
            Нормализованное событие либо None.
        """
        ...
