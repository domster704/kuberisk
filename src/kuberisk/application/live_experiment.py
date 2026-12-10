import asyncio
from dataclasses import dataclass
from datetime import timedelta
from ipaddress import IPv4Address
from pathlib import Path
from typing import Protocol

from pydantic import AwareDatetime, model_validator

from kuberisk.application.context_analysis import (
    ContextCase,
    ContextResult,
    ScopeAnalyzer,
    evaluate_context,
)
from kuberisk.domain.authorization import (
    Operation,
    PolicyDocument,
    Scope,
)
from kuberisk.domain.models import (
    AuditEvent,
    Case,
    Event,
    FlowEvent,
    Model,
    ProcessEvent,
    Profile,
)
from kuberisk.domain.rules import strongest_window


class Capture(Model):
    """Метаданные ограниченного лабораторного эксперимента."""

    scenario: str
    namespace: str
    pod_name: str
    pod_uid: str
    pod_ip: IPv4Address
    node_name: str
    actor: str
    api_ip: IPv4Address
    receiver_ip: IPv4Address
    started_at: AwareDatetime
    finished_at: AwareDatetime
    image_id: str = ""

    @model_validator(mode="after")
    def validate_period(self) -> "Capture":
        """Проверяет допустимую продолжительность эксперимента."""
        duration = self.finished_at - self.started_at

        if not timedelta(0) < duration <= timedelta(seconds=60):
            raise ValueError("Интервал эксперимента должен быть от 0 до 60 секунд")

        return self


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


@dataclass(frozen=True, slots=True)
class Scenario:
    """Заранее определённые условия эксперимента."""

    attack: bool | None
    features: frozenset[str]
    expected: dict[Operation, Scope]
    document: str


SCENARIOS: dict[str, Scenario] = {
    "normal": Scenario(
        attack=False,
        features=frozenset(),
        expected={},
        document="Штатная обработка запросов приложения.",
    ),
    "network-allowed": Scenario(
        attack=False,
        features=frozenset({"X1", "X2", "X3"}),
        expected={
            "shell": "allowed",
            "network": "allowed",
        },
        document=("Командная оболочка и сетевые взаимодействия входят в утверждённый объём работ."),
    ),
    "network-denied": Scenario(
        attack=True,
        features=frozenset({"X1", "X2", "X3"}),
        expected={
            "shell": "allowed",
            "network": "not_allowed",
        },
        document=(
            "В объём работ входит запуск командного интерпретатора. "
            "Сетевые операции за рамками заявки."
        ),
    ),
    "secret-allowed": Scenario(
        attack=False,
        features=frozenset({"X4"}),
        expected={"secret": "allowed"},
        document=("Получение конфигурационных секретов относится к утверждённому объёму работ."),
    ),
    "secret-denied": Scenario(
        attack=True,
        features=frozenset({"X4"}),
        expected={"secret": "not_allowed"},
        document=("Утверждённый объём работ не охватывает получение конфигурационных секретов."),
    ),
    "rbac-denied": Scenario(
        attack=None,
        features=frozenset(),
        expected={},
        document="Штатное обслуживание лабораторного приложения.",
    ),
}


def build_profile(capture: Capture) -> Profile:
    """Создаёт доверенный профиль лабораторного Pod.

    Args:
        capture: Метаданные фактически созданного Pod.

    Returns:
        Профиль приложения.
    """
    return Profile(
        namespace=capture.namespace,
        pod_uid=capture.pod_uid,
        impact=3,
        app_binaries=(
            "/usr/local/bin/python3.13",
            "/usr/local/bin/python3",
            "/usr/local/bin/python",
        ),
        allowed_networks=(f"{capture.api_ip}/32",),
        allowed_secrets=(),
        actor=capture.actor,
        description="Лабораторное приложение KubeRisk.",
    )


async def collect_events(
    directory: Path,
    capture: Capture,
    collectors: tuple[Collector, ...],
) -> tuple[Event, ...]:
    """Параллельно получает события всех источников.

    Args:
        directory: Директория захваченных событий.
        capture: Метаданные эксперимента.
        collectors: Зарегистрированные коллекторы.

    Returns:
        Упорядоченные уникальные события.

    Raises:
        ValueError: Обнаружена коллизия идентификаторов.
    """
    batches = await asyncio.gather(
        *(collector.collect(directory, capture) for collector in collectors)
    )

    unique: dict[str, Event] = {}

    for batch in batches:
        for event in batch:
            previous = unique.get(event.id)

            if previous is not None and previous != event:
                raise ValueError(f"Коллизия ID события: {event.id}")

            unique[event.id] = event

    return tuple(
        sorted(
            unique.values(),
            key=lambda event: event.time,
        )
    )


def verify_telemetry(
    capture: Capture,
    events: tuple[Event, ...],
) -> None:
    """Проверяет наличие обязательных технических свидетельств.

    Args:
        capture: Метаданные эксперимента.
        events: Полученная телеметрия.

    Raises:
        RuntimeError: Эксперимент не подтверждён телеметрией.
    """
    scenario = SCENARIOS[capture.scenario]

    if not events:
        raise RuntimeError("Телеметрия отсутствует")

    if len(events) > 256:
        raise RuntimeError("Превышена ёмкость текущей модели Case")

    window = strongest_window(
        events,
        build_profile(capture),
    )

    if set(window.hits) != scenario.features:
        raise RuntimeError(
            f"{capture.scenario}: ожидались признаки "
            f"{sorted(scenario.features)}, "
            f"получены {sorted(window.hits)}"
        )

    if capture.scenario == "normal":
        if not any(
            isinstance(event, ProcessEvent) and event.binary.rsplit("/", 1)[-1] == "true"
            for event in events
        ):
            raise RuntimeError("Tetragon не зарегистрировал штатный процесс")

    if capture.scenario.startswith("network-"):
        if not any(
            isinstance(event, FlowEvent)
            and event.destination == capture.receiver_ip
            and event.direction == "EGRESS"
            and event.verdict == "FORWARDED"
            for event in events
        ):
            raise RuntimeError("Не подтверждён поток к лабораторному серверу")

    if capture.scenario.startswith("secret-") or capture.scenario == "rbac-denied":
        denied = capture.scenario == "rbac-denied"

        expected_name = "kuberisk-denied" if denied else "kuberisk-fixture"

        expected_code = 403 if denied else 200

        if not any(
            isinstance(event, AuditEvent)
            and event.resource == "secrets"
            and event.verb == "get"
            and event.name == expected_name
            and event.code == expected_code
            for event in events
        ):
            raise RuntimeError(f"Не найдено событие Audit с HTTP {expected_code}")


async def evaluate_live(
    capture: Capture,
    events: tuple[Event, ...],
    baseline: ScopeAnalyzer,
    llm: ScopeAnalyzer | None = None,
) -> ContextResult:
    """Выполняет анализ реально наблюдавшихся событий.

    Args:
        capture: Метаданные эксперимента.
        events: Нормализованная телеметрия.
        baseline: Детерминированный анализатор.
        llm: Семантический анализатор.

    Returns:
        Результат сравнительного эксперимента.
    """
    verify_telemetry(capture, events)

    scenario = SCENARIOS[capture.scenario]

    profile = build_profile(capture)

    document = PolicyDocument(
        id=f"lab-{capture.scenario}",
        namespace=capture.namespace,
        pod_uid=capture.pod_uid,
        audit_actor=capture.actor,
        verified=True,
        valid_from=capture.started_at - timedelta(seconds=1),
        valid_until=capture.finished_at + timedelta(seconds=1),
        text=scenario.document,
    )

    case = ContextCase(
        sample=Case(
            id=capture.pod_uid,
            attack=scenario.attack is True,
            profile=profile,
            events=events,
        ),
        family=capture.scenario,
        documents=(document,),
        expected=scenario.expected,
        scorable=scenario.attack is not None,
    )

    return await evaluate_context(
        case,
        baseline,
        llm,
    )
