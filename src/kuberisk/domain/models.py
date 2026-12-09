from __future__ import annotations

from ipaddress import IPv4Address, IPv4Network, IPv6Address, IPv6Network
from typing import Annotated, Literal

from pydantic import AwareDatetime, BaseModel, ConfigDict, Field, model_validator


class Model(BaseModel):
    """Базовая схема данных предметной области."""

    model_config = ConfigDict(
        extra="forbid",
        frozen=True,
    )


class EventBase(Model):
    """Общие атрибуты нормализованного события."""

    id: str = Field(min_length=1, max_length=128)
    time: AwareDatetime
    namespace: str = Field(min_length=1, max_length=253)
    pod_uid: str = Field(min_length=1, max_length=128)


class ProcessEvent(EventBase):
    """Запуск процесса, наблюдаемый Tetragon."""

    kind: Literal["process"] = "process"

    binary: str = Field(max_length=256)
    exec_id: str = Field(min_length=1, max_length=128)
    parent_exec_id: str = Field(max_length=128)
    parent_binary: str = Field(max_length=256)


class FlowEvent(EventBase):
    """Сетевой поток, наблюдаемый Hubble."""

    kind: Literal["flow"] = "flow"

    destination: IPv4Address | IPv6Address
    direction: Literal["EGRESS", "INGRESS"]
    verdict: Literal["FORWARDED", "DROPPED"]


class AuditEvent(EventBase):
    """Метаданные операции Kubernetes API без содержимого ресурсов."""

    kind: Literal["audit"] = "audit"

    actor: str = Field(max_length=256)
    verb: str = Field(max_length=32)
    resource: str = Field(max_length=64)
    name: str = Field(max_length=253)
    code: int = Field(ge=100, le=599)


Event = Annotated[
    ProcessEvent | FlowEvent | AuditEvent,
    Field(discriminator="kind"),
]


class Profile(Model):
    """Доверенный профиль приложения, заданный владельцем стенда."""

    namespace: str = Field(min_length=1, max_length=253)
    pod_uid: str = Field(min_length=1, max_length=128)
    impact: int = Field(ge=1, le=5)

    app_binaries: tuple[str, ...]
    allowed_networks: tuple[IPv4Network | IPv6Network, ...]
    allowed_secrets: tuple[str, ...]

    actor: str = Field(min_length=1, max_length=256)
    approved_event_ids: tuple[str, ...] = ()
    description: str = Field(default="", max_length=1000)


class Case(Model):
    """Один размеченный эксперимент.

    Эталонный класс используется для расчёта метрик
    и не передаётся интеллектуальному анализатору.
    """

    id: str
    attack: bool
    profile: Profile
    events: tuple[Event, ...] = Field(
        min_length=1,
        max_length=256,
    )

    @model_validator(mode="after")
    def validate_events(self) -> Case:
        """Проверяет принадлежность событий и непротиворечивость ID.

        Returns:
            Провалидированный эксперимент.

        Raises:
            ValueError: События содержат повторяющиеся идентификаторы,
                относятся к разным Pod или имеют неизвестные разрешения.
        """
        ids = {event.id for event in self.events}

        if len(ids) != len(self.events):
            raise ValueError("Повторяющиеся ID событий")

        if any(
            (event.namespace, event.pod_uid) != (self.profile.namespace, self.profile.pod_uid)
            for event in self.events
        ):
            raise ValueError("События относятся к разным Pod")

        if not set(self.profile.approved_event_ids) <= ids:
            raise ValueError("Неизвестный ID разрешённой операции")

        return self


class Verdict(Model):
    """Ограниченный контракт ответа LLM."""

    classification: Literal[
        "benign",
        "uncertain",
        "likely_attack",
    ]

    evidence_ids: tuple[str, ...] = Field(max_length=256)
    reason: str = Field(max_length=1000)
