import asyncio
from pathlib import Path

from kuberisk.domain.models import AuditEvent, Event, FlowEvent, ProcessEvent, Profile
from kuberisk.domain.rules import strongest_window

from .models import SCENARIOS, Capture
from .ports import Collector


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
