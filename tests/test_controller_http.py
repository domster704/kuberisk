"""Controller health endpoints and Prometheus exposition tests."""

import asyncio

import pytest

from kuberisk.runtime.controller import Controller


class FakeWriter:
    def __init__(self) -> None:
        self.data = bytearray()
        self.closed = False

    def write(self, data: bytes) -> None:
        self.data.extend(data)

    async def drain(self) -> None:
        return None

    def close(self) -> None:
        self.closed = True

    async def wait_closed(self) -> None:
        return None


async def request(controller: Controller, path: str) -> str:
    reader = asyncio.StreamReader()
    reader.feed_data(f"GET {path} HTTP/1.1\r\nHost: localhost\r\n\r\n".encode())
    reader.feed_eof()
    writer = FakeWriter()

    await controller.http(reader, writer)

    assert writer.closed
    return writer.data.decode()


@pytest.mark.asyncio
async def test_health_and_readiness_endpoints() -> None:
    controller = Controller(
        kube=None,
        config={"response": {"enabled": False, "ttlSeconds": 60}},
        llm=None,
    )

    health = await request(controller, "/healthz")
    readiness = await request(controller, "/readyz")
    metrics = await request(controller, "/metrics")

    assert "HTTP/1.1 200 OK" in health
    assert "HTTP/1.1 503 Service Unavailable" in readiness
    assert "kuberisk_ready 0" in metrics
    assert "kuberisk_queue_depth 0" in metrics
    assert "kuberisk_audit_agents_total 0" in metrics


@pytest.mark.asyncio
async def test_unknown_endpoint_returns_404() -> None:
    controller = Controller(
        kube=None,
        config={"response": {"enabled": False, "ttlSeconds": 60}},
        llm=None,
    )

    response = await request(controller, "/unknown")

    assert "HTTP/1.1 404 Not Found" in response
