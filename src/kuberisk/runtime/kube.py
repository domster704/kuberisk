import json
import ssl
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import aiohttp

SA_DIRECTORY = Path("/var/run/secrets/kubernetes.io/serviceaccount")
API_URL = "https://kubernetes.default.svc"
type Json = dict[str, Any]


@dataclass(frozen=True, slots=True)
class ApiResponse:
    """Buffered API response, safe to use after the connection is released."""

    status_code: int
    content: bytes

    @property
    def text(self) -> str:
        return self.content.decode("utf-8", errors="replace")

    def json(self) -> Json:
        value = json.loads(self.content)

        if not isinstance(value, dict):
            raise ValueError("Kubernetes API returned a non-object JSON value")

        return value


class KubernetesAPIError(RuntimeError):
    """Raised when the Kubernetes API returns an unexpected error status."""


class Kube:
    """Use TLS and reread the ServiceAccount token for every request."""

    def __init__(
        self,
        *,
        base_url: str = API_URL,
        token_file: Path = SA_DIRECTORY / "token",
        ca_file: Path = SA_DIRECTORY / "ca.crt",
        session: aiohttp.ClientSession | None = None,
    ) -> None:
        self.base_url = base_url.rstrip("/")
        self.token_file = Path(token_file)
        self._owns_session = session is None

        if session is None:
            ssl_context = ssl.create_default_context(cafile=str(ca_file))
            connector = aiohttp.TCPConnector(ssl=ssl_context, limit=20)
            session = aiohttp.ClientSession(
                connector=connector,
                timeout=aiohttp.ClientTimeout(total=20),
                trust_env=False,
            )

        self.client = session

    async def __aenter__(self) -> "Kube":
        return self

    async def __aexit__(self, *_: object) -> None:
        if self._owns_session:
            await self.client.close()

    async def request(
        self,
        method: str,
        path: str,
        *,
        missing: bool = False,
        conflict: bool = False,
        **kwargs: Any,
    ) -> ApiResponse | None:
        """Execute a request without caching a rotating ServiceAccount token."""
        headers = dict(kwargs.pop("headers", {}))
        headers["Authorization"] = f"Bearer {self.token_file.read_text().strip()}"

        async with self.client.request(
            method,
            f"{self.base_url}{path}",
            headers=headers,
            **kwargs,
        ) as response:
            body = await response.read()
            status = response.status

        if (missing and status == 404) or (conflict and status == 409):
            return None

        if status >= 400:
            raise KubernetesAPIError(f"Kubernetes API returned HTTP {status} for {method} {path}")

        return ApiResponse(status_code=status, content=body)

    async def get(self, path: str, **params: Any) -> Json | None:
        response = await self.request("GET", path, missing=True, params=params)
        return None if response is None else response.json()

    async def list(self, path: str, **params: Any) -> list[Json]:
        """Read all API pages, following the Kubernetes continue token."""
        items: list[Json] = []

        while True:
            response = await self.get(path, **params, limit=500)

            if response is None:
                raise KubernetesAPIError(f"Kubernetes API resource does not exist: {path}")

            items.extend(response["items"])
            token = response.get("metadata", {}).get("continue")

            if not token:
                return items

            params["continue"] = token

    async def create(self, path: str, body: Json) -> bool:
        return await self.request("POST", path, conflict=True, json=body) is not None

    async def patch(self, path: str, body: Json) -> None:
        await self.request(
            "PATCH",
            path,
            json=body,
            headers={"Content-Type": "application/merge-patch+json"},
        )

    async def delete(self, path: str, uid: str) -> None:
        await self.request(
            "DELETE",
            path,
            missing=True,
            json={
                "apiVersion": "v1",
                "kind": "DeleteOptions",
                "preconditions": {"uid": uid},
            },
        )

    async def logs(self, namespace: str, pod: str, container: str) -> str:
        response = await self.request(
            "GET",
            f"/api/v1/namespaces/{namespace}/pods/{pod}/log",
            params={
                "container": container,
                "sinceSeconds": 90,
                "limitBytes": 8 * 1024 * 1024,
            },
        )

        assert response is not None

        if len(response.content) >= 8 * 1024 * 1024 - 4096:
            raise RuntimeError("Log response reached limit")

        return response.text
