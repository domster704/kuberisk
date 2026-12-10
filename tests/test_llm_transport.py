"""Failure handling tests for the shared aiohttp inference transport."""

import asyncio

import aiohttp
import pytest
from aiohttp import web

from kuberisk.application.ports import AnalysisUnavailable
from kuberisk.infrastructure.llm.transport import post_chat_completion


@pytest.mark.asyncio
async def test_non_success_status_becomes_unavailable(aiohttp_server, llm_settings) -> None:
    async def handler(_: web.Request) -> web.Response:
        return web.json_response({"error": "temporarily unavailable"}, status=503)

    server = await aiohttp_server(handler)
    settings = llm_settings.model_copy(update={"base_url": str(server.make_url("/v1"))})

    async with aiohttp.ClientSession() as client:
        with pytest.raises(AnalysisUnavailable, match="http_status_503"):
            await post_chat_completion(client, settings, {"model": "test"})


@pytest.mark.asyncio
async def test_request_timeout_becomes_unavailable(aiohttp_server, llm_settings) -> None:
    async def handler(_: web.Request) -> web.Response:
        await asyncio.sleep(0.1)
        return web.json_response({"choices": []})

    server = await aiohttp_server(handler)
    settings = llm_settings.model_copy(
        update={"base_url": str(server.make_url("/v1")), "timeout": 0.01}
    )

    async with aiohttp.ClientSession() as client:
        with pytest.raises(AnalysisUnavailable, match="request_timeout"):
            await post_chat_completion(client, settings, {"model": "test"})
