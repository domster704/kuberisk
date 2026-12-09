from dataclasses import dataclass
from datetime import timedelta
from pathlib import PurePosixPath

from .models import AuditEvent, Event, FlowEvent, ProcessEvent, Profile

WEIGHTS = {
    "X1": 2,
    "X2": 1,
    "X3": 2,
    "X4": 3,
}

SHELLS = {
    "sh",
    "bash",
    "dash",
    "ash",
    "zsh",
    "ksh",
}

CLIENTS = {
    "curl",
    "wget",
}


def name(binary: str) -> str:
    """Возвращает имя исполняемого файла."""
    return PurePosixPath(binary).name


def detect(
    events: tuple[Event, ...],
    profile: Profile,
) -> dict[str, set[str]]:
    """Находит признаки X1–X4 и связывает их с доказательствами.

    Args:
        events: События одного Pod в произвольном порядке.
        profile: Доверенный профиль этого Pod.

    Returns:
        Непустые множества ID событий по каждому признаку.
    """
    hits: dict[str, set[str]] = {}
    shells: set[str] = set()

    for event in sorted(events, key=lambda item: item.time):
        feature = None

        if isinstance(event, ProcessEvent):
            binary = name(event.binary)

            # X1 — запуск shell дочерним процессом приложения.
            # MITRE ATT&CK T1059.004.
            if binary in SHELLS and event.parent_binary in profile.app_binaries:
                feature = "X1"
                shells.add(event.exec_id)

            # X2 — запуск сетевого клиента обнаруженным shell.
            # Дополнительный корреляционный признак.
            elif binary in CLIENTS and event.parent_exec_id in shells:
                feature = "X2"

        elif isinstance(event, FlowEvent):
            # X3 — исходящий разрешённый сетью поток,
            # выходящий за пределы ожидаемого профиля приложения.
            if event.direction == "EGRESS" and event.verdict == "FORWARDED":
                if not any(event.destination in network for network in profile.allowed_networks):
                    feature = "X3"

        elif isinstance(event, AuditEvent):
            # X4 — успешная нехарактерная операция с Secrets.
            # MITRE ATT&CK T1552.007.
            if (
                event.resource == "secrets"
                and event.actor == profile.actor
                and event.verb in {"get", "list", "watch"}
                and 200 <= event.code < 300
                and (event.verb != "get" or event.name not in profile.allowed_secrets)
            ):
                feature = "X4"

        if feature is not None:
            hits.setdefault(feature, set()).add(event.id)

    return hits


@dataclass(frozen=True, slots=True)
class Window:
    """События окна корреляции и обнаруженные признаки."""

    events: tuple[Event, ...]
    hits: dict[str, set[str]]

    @property
    def score(self) -> int:
        """Возвращает сумму весов уникальных признаков."""
        return sum(WEIGHTS[key] for key in self.hits)

    @property
    def candidate(self) -> bool:
        """Определяет необходимость анализа инцидента."""
        return "X4" in self.hits or ("X1" in self.hits and bool({"X2", "X3"} & self.hits.keys()))

    @property
    def evidence(self) -> set[str]:
        """Возвращает идентификаторы событий-доказательств."""
        return set().union(*self.hits.values())


def strongest_window(
    events: tuple[Event, ...],
    profile: Profile,
) -> Window:
    """Выбирает наиболее рискованное окно длительностью 60 секунд.

    Приоритет отдаётся окнам, удовлетворяющим критерию кандидата.

    Args:
        events: Нормализованные события одного Pod.
        profile: Доверенный профиль приложения.

    Returns:
        Окно с наибольшим приоритетом.
    """
    ordered = sorted(
        events,
        key=lambda item: item.time,
    )

    best = Window((), {})
    left = 0

    for right, event in enumerate(ordered):
        while event.time - ordered[left].time > timedelta(seconds=60):
            left += 1

        batch = tuple(ordered[left : right + 1])

        window = Window(
            batch,
            detect(batch, profile),
        )

        if (
            window.candidate,
            window.score,
            len(window.events),
        ) > (
            best.candidate,
            best.score,
            len(best.events),
        ):
            best = window

    return best
