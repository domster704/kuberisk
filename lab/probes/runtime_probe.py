"""Долгоживущий лабораторный Pod с одной управляемой операцией."""

import os
import time

from probe import network_operation, normal_operation, secret_operation, wait_for_start


def main() -> None:
    """Выполняет фиксированную операцию и остаётся доступным для проверки сети."""
    wait_for_start()
    match os.environ["LAB_MODE"]:
        case "normal":
            normal_operation()
        case "network":
            network_operation()
        case "secret":
            secret_operation(denied=False)
        case "rbac-denied":
            secret_operation(denied=True)
        case _:
            raise ValueError("Unknown lab mode")
    print("LAB_DONE", flush=True)
    while True:
        time.sleep(60)


if __name__ == "__main__":
    main()
