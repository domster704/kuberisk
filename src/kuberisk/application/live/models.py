from dataclasses import dataclass
from datetime import timedelta
from ipaddress import IPv4Address

from pydantic import AwareDatetime, model_validator

from kuberisk.domain.authorization import Operation, Scope
from kuberisk.domain.models import Model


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
