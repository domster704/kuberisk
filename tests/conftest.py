"""Shared test fixtures for isolated HTTP and configuration tests."""

from collections.abc import Awaitable, Callable

import pytest
import pytest_asyncio
from aiohttp import web
from aiohttp.test_utils import TestServer

from kuberisk.config import LLMSettings

Handler = Callable[[web.Request], Awaitable[web.StreamResponse]]


@pytest.fixture
def llm_settings() -> LLMSettings:
    return LLMSettings(
        base_url="http://127.0.0.1:8080/v1",
        api_key="test-key",
        model="test-model",
        timeout=2,
    )


@pytest_asyncio.fixture
async def aiohttp_server():
    """Start disposable aiohttp test servers and close them after each test."""
    servers: list[TestServer] = []

    async def start(
        handler: Handler | None = None,
        path: str = "/v1/chat/completions",
        *,
        routes: list[tuple[str, str, Handler]] | None = None,
    ) -> TestServer:
        app = web.Application()

        if routes:
            for method, route_path, route_handler in routes:
                app.router.add_route(method, route_path, route_handler)
        elif handler is not None:
            app.router.add_post(path, handler)
        else:
            raise ValueError("Provide a handler or routes")

        server = TestServer(app)
        await server.start_server()
        servers.append(server)
        return server

    yield start

    for server in servers:
        await server.close()
