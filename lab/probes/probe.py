import os
import shutil
import ssl
import subprocess
import time
from pathlib import Path
from urllib.error import HTTPError
from urllib.request import (
    HTTPSHandler,
    ProxyHandler,
    Request,
    build_opener,
)

START_FILE = Path("/tmp/kuberisk-start")

TOKEN_DIR = Path("/var/run/secrets/kubernetes.io/serviceaccount")


def wait_for_start() -> None:
    """Ожидает сигнала от управляющего скрипта."""
    print("LAB_READY", flush=True)

    while not START_FILE.exists():
        time.sleep(0.2)


def normal_operation() -> None:
    """Выполняет обычную операцию без запуска оболочки."""
    subprocess.run(
        ["/bin/true"],
        check=True,
        timeout=5,
    )


def network_operation() -> None:
    """Проверяет доступность лабораторного HTTP-сервера."""
    receiver = os.environ["LAB_RECEIVER_IP"]
    url = f"http://{receiver}:8080/"

    if shutil.which("curl") is None:
        raise RuntimeError("curl отсутствует в образе")

    subprocess.run(
        [
            "/bin/sh",
            "-c",
            ('curl --fail --silent --show-error --max-time 5 "$1" >/dev/null; rc=$?; exit "$rc"'),
            "kuberisk-probe",
            url,
        ],
        check=True,
        timeout=10,
    )

    print("NETWORK_OK", flush=True)


def secret_operation(denied: bool) -> None:
    """Проверяет обращение к заранее созданному фиктивному Secret.

    Args:
        denied: Проверять ресурс, запрещённый политикой RBAC.

    Raises:
        RuntimeError: Код ответа отличается от ожидаемого.
    """
    api_ip = os.environ["LAB_API_IP"]

    secret_name = "kuberisk-denied" if denied else "kuberisk-fixture"

    token = (TOKEN_DIR / "token").read_text(encoding="utf-8").strip()

    context = ssl.create_default_context(cafile=str(TOKEN_DIR / "ca.crt"))

    opener = build_opener(
        ProxyHandler({}),
        HTTPSHandler(context=context),
    )

    request = Request(
        (f"https://{api_ip}:6443/api/v1/namespaces/security-lab/secrets/{secret_name}"),
        headers={
            "Authorization": f"Bearer {token}",
        },
        method="GET",
    )

    try:
        with opener.open(request, timeout=5) as response:
            status = response.status

    except HTTPError as exc:
        status = exc.code
        exc.close()

    expected = 403 if denied else 200

    print(f"API_STATUS={status}", flush=True)

    if status != expected:
        raise RuntimeError(f"Получен HTTP {status}, ожидался {expected}")


def main() -> None:
    """Запускает выбранную лабораторную операцию."""
    mode = os.environ["LAB_MODE"]

    wait_for_start()

    match mode:
        case "normal":
            normal_operation()

        case "network":
            network_operation()

        case "secret":
            secret_operation(denied=False)

        case "rbac-denied":
            secret_operation(denied=True)

        case _:
            raise ValueError(f"Неизвестный режим: {mode}")

    print("LAB_DONE", flush=True)

    # Сохраняем Pod до завершения сбора телеметрии.
    time.sleep(300)


if __name__ == "__main__":
    main()
