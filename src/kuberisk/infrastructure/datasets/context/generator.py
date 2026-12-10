from datetime import UTC, datetime, timedelta
from random import Random
from uuid import UUID

from kuberisk.application.context import ContextCase
from kuberisk.domain.authorization import PolicyDocument
from kuberisk.domain.models import Case

from .catalog import families


def generate_context(
    split: str,
    variants: int = 5,
    seed: int = 42,
) -> list[ContextCase]:
    """Генерирует нормализованную телеметрию без выполнения атак.

    Args:
        split: Набор dev или test.
        variants: Количество повторов каждой экспертной формулировки.
        seed: Начальное состояние генератора идентификаторов.

    Returns:
        Воспроизводимый набор парных сценариев.

    Raises:
        ValueError: Недопустимое количество вариантов.
    """
    if not 1 <= variants <= 20:
        raise ValueError("variants должен находиться в диапазоне 1..20")

    rng = Random(seed + (0 if split == "dev" else 1000))

    def uid() -> str:
        """Создаёт воспроизводимый идентификатор."""
        return str(
            UUID(
                int=rng.getrandbits(128),
                version=4,
            )
        )

    result: list[ContextCase] = []

    for family in families(split):
        for variant in range(variants):
            for template in family.variants:
                namespace = "security-lab"
                pod_uid = uid()

                actor = f"system:serviceaccount:{namespace}:lab"

                now = datetime(2026, 1, 1, tzinfo=UTC) + timedelta(minutes=variant * 7)

                shell_id = uid()
                events = []

                for index, token in enumerate(family.pattern):
                    event = {
                        "id": uid(),
                        "time": now + timedelta(seconds=index * 3),
                        "namespace": namespace,
                        "pod_uid": pod_uid,
                    }

                    # Синтетическая телеметрия Tetragon.
                    if token in "sc":
                        event.update(
                            kind="process",
                            binary=("/bin/sh" if token == "s" else "/usr/bin/curl"),
                            exec_id=(shell_id if token == "s" else uid()),
                            parent_exec_id=(uid() if token == "s" else shell_id),
                            parent_binary=("/app/service" if token == "s" else "/bin/sh"),
                        )

                    # Синтетическая телеметрия Hubble.
                    elif token == "f":
                        event.update(
                            kind="flow",
                            destination="192.0.2.10",
                            direction="EGRESS",
                            verdict="FORWARDED",
                        )

                    # Синтетическая телеметрия Kubernetes Audit.
                    elif token == "a":
                        event.update(
                            kind="audit",
                            actor=actor,
                            verb="get",
                            resource="secrets",
                            name="lab-fixture",
                            code=200,
                        )

                    events.append(event)

                sample = Case.model_validate(
                    {
                        "id": uid(),
                        "attack": template.attack is True,
                        "profile": {
                            "namespace": namespace,
                            "pod_uid": pod_uid,
                            "impact": 2 + variant % 4,
                            "app_binaries": [
                                "/app/service",
                            ],
                            "allowed_networks": [
                                "10.42.0.0/16",
                            ],
                            "allowed_secrets": [
                                "lab-config",
                            ],
                            "actor": actor,
                            "description": ("Лабораторное приложение."),
                        },
                        "events": events,
                    }
                )

                documents = tuple(
                    PolicyDocument(
                        id=uid(),
                        namespace=namespace,
                        pod_uid=(uid() if template.wrong_subject else pod_uid),
                        audit_actor=actor,
                        verified=template.verified,
                        valid_from=(now - timedelta(minutes=10)),
                        valid_until=(
                            now - timedelta(seconds=1)
                            if template.expired
                            else now + timedelta(minutes=10)
                        ),
                        text=text,
                    )
                    for text in (
                        template.text,
                        template.extra,
                    )
                    if text
                )

                result.append(
                    ContextCase(
                        sample=sample,
                        family=family.name,
                        documents=documents,
                        expected=template.expected,
                        scorable=template.attack is not None,
                    )
                )

    rng.shuffle(result)

    return result
