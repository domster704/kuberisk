"""Минимальный асинхронный клиент Kubernetes API."""
import ssl
from pathlib import Path
from typing import Any

import httpx

SA = Path('/var/run/secrets/kubernetes.io/serviceaccount')
type Json = dict[str, Any]


class Kube:
    """Использует TLS и ротируемый токен ServiceAccount."""

    def __init__(self) -> None:
        self.client = httpx.AsyncClient(
            base_url='https://kubernetes.default.svc',
            verify=ssl.create_default_context(cafile=str(SA / 'ca.crt')), timeout=20, trust_env=False,
            limits=httpx.Limits(max_connections=20),
        )

    async def request(self, method: str, path: str, *, missing=False,
                      conflict=False, **kwargs: Any) -> httpx.Response | None:
        """Выполняет запрос без сохранения токена в памяти на весь срок работы."""
        headers = kwargs.pop('headers', {})
        headers['Authorization'] = f'Bearer {(SA / "token").read_text().strip()}'
        result = await self.client.request(method, path, headers=headers, **kwargs)
        if (missing and result.status_code == 404) or (conflict and result.status_code == 409):
            return None
        result.raise_for_status()
        return result

    async def get(self, path: str, **params: Any) -> Json | None:
        response = await self.request('GET', path, missing=True, params=params)
        return None if response is None else response.json()

    async def list(self, path: str, **params: Any) -> list[Json]:
        """Получает весь список, включая страницы API."""
        items = []
        while True:
            response = await self.get(path, **params, limit=500)
            if response is None:
                raise RuntimeError(f'API resource missing: {path}')
            items.extend(response['items'])
            token = response.get('metadata', {}).get('continue')
            if not token:
                return items
            params['continue'] = token

    async def create(self, path: str, body: Json) -> bool:
        return await self.request('POST', path, conflict=True, json=body) is not None

    async def patch(self, path: str, body: Json) -> None:
        await self.request('PATCH', path, json=body,
                           headers={'Content-Type': 'application/merge-patch+json'})

    async def delete(self, path: str, uid: str) -> None:
        await self.request('DELETE', path, missing=True, json={
            'apiVersion': 'v1', 'kind': 'DeleteOptions', 'preconditions': {'uid': uid},
        })

    async def logs(self, namespace: str, pod: str, container: str) -> str:
        response = await self.request('GET', f'/api/v1/namespaces/{namespace}/pods/{pod}/log',
                                      params={'container': container, 'sinceSeconds': 90,
                                              'limitBytes': 8 * 1024 * 1024})
        assert response is not None
        if len(response.content) >= 8 * 1024 * 1024 - 4096:
            raise RuntimeError('Log response reached limit')
        return response.text
