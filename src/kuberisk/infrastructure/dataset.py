from datetime import UTC, datetime, timedelta
from random import Random
from uuid import UUID

from kuberisk.domain.models import Case


def generate(seed: int = 42) -> list[Case]:
    """Создаёт 16 воспроизводимых синтетических сценариев.

    Не выполняет команды, не обращается к Kubernetes
    и не читает содержимое Secrets.

    Args:
        seed: Начальное состояние генератора случайных чисел.

    Returns:
        Перемешанный список размеченных экспериментов.
    """
    rng = Random(seed)

    def uid() -> str:
        """Создаёт воспроизводимый UUID для тестовых данных."""
        return str(
            UUID(
                int=rng.getrandbits(128),
                version=4,
            )
        )

    # Формат:
    # (эталонный класс, последовательность событий,
    #  подтверждённые разрешённые операции).
    #
    # s — shell
    # c — сетевой клиент
    # f — сетевой поток
    # a — операция Kubernetes API

    scenarios = [
        # Штатная активность.
        (False, "normal", ""),
        (False, "shell", "s"),
        (False, "shell client", "sc"),
        (False, "flow", ""),
        (False, "allowed", ""),
        (False, "shell client flow", "scf"),
        (False, "secret", "a"),
        (False, "denied", ""),
        # Синтетическая имитация подозрительной активности.
        (True, "shell", ""),
        (True, "shell client", ""),
        (True, "flow", ""),
        (True, "secret", ""),
        (True, "shell client flow", ""),
        (True, "shell client secret", ""),
        (True, "shell flow secret", "s"),
        (True, "shell flow", "s"),
    ]

    cases = []

    for attack, sequence, approved in scenarios:
        namespace = "security-lab"
        pod_uid = uid()

        actor = f"system:serviceaccount:{namespace}:lab"

        shell_id = uid()

        events = []
        approvals = []

        for index, token in enumerate(sequence.split()):
            event = {
                "id": uid(),
                "time": (
                    datetime(
                        2026,
                        1,
                        1,
                        tzinfo=UTC,
                    )
                    + timedelta(seconds=index * 3)
                ),
                "namespace": namespace,
                "pod_uid": pod_uid,
            }

            # Синтетические события Tetragon.
            if token in {"normal", "shell", "client"}:
                event |= {
                    "kind": "process",
                    "binary": {
                        "normal": "/app/service",
                        "shell": "/bin/sh",
                        "client": "/usr/bin/curl",
                    }[token],
                    "exec_id": (shell_id if token == "shell" else uid()),
                    "parent_exec_id": (shell_id if token == "client" else uid()),
                    "parent_binary": ("/bin/sh" if token == "client" else "/app/service"),
                }

            # Синтетическое событие Hubble.
            elif token == "flow":
                event |= {
                    "kind": "flow",
                    "destination": "192.0.2.10",
                    "direction": "EGRESS",
                    "verdict": "FORWARDED",
                }

            # Синтетическое событие Kubernetes Audit.
            else:
                event |= {
                    "kind": "audit",
                    "actor": actor,
                    "verb": "get",
                    "resource": "secrets",
                    "name": ("lab-config" if token == "allowed" else "lab-fixture"),
                    "code": (403 if token == "denied" else 200),
                }

            marker = {
                "shell": "s",
                "client": "c",
                "flow": "f",
                "secret": "a",
            }.get(token)

            if marker and marker in approved:
                approvals.append(event["id"])

            events.append(event)

        cases.append(
            Case.model_validate(
                {
                    "id": uid(),
                    "attack": attack,
                    "profile": {
                        "namespace": namespace,
                        "pod_uid": pod_uid,
                        "impact": 3,
                        "app_binaries": ["/app/service"],
                        "allowed_networks": ["10.42.0.0/16"],
                        "allowed_secrets": ["lab-config"],
                        "actor": actor,
                        "approved_event_ids": approvals,
                        "description": ("Лабораторное приложение, выполняющее обработку запросов."),
                    },
                    "events": events,
                }
            )
        )

    rng.shuffle(cases)

    return cases
