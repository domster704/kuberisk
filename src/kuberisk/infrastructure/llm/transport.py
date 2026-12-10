import asyncio
import json
from typing import Any

import aiohttp

from kuberisk.application.ports import AnalysisUnavailable
from kuberisk.config import LLMSettings

Json = dict[str, Any]


def create_http_session(settings: LLMSettings) -> aiohttp.ClientSession:
    """Create a bounded, reusable HTTP session for inference requests."""
    timeout = aiohttp.ClientTimeout(total=settings.timeout)
    connector = aiohttp.TCPConnector(limit=20, enable_cleanup_closed=True)

    return aiohttp.ClientSession(
        timeout=timeout,
        connector=connector,
        trust_env=False,
    )


async def post_chat_completion(
    client: aiohttp.ClientSession,
    settings: LLMSettings,
    payload: Json,
) -> Json:
    """Send one non-streaming chat completion request and return its JSON body."""
    url = f"{settings.base_url}/chat/completions"
    headers = {"Authorization": f"Bearer {settings.secret}"}

    try:
        async with asyncio.timeout(settings.timeout):
            async with client.post(url, headers=headers, json=payload) as response:
                if response.status >= 400:
                    raise AnalysisUnavailable(f"http_status_{response.status}")

                try:
                    body = await response.json(content_type=None)
                except (aiohttp.ContentTypeError, json.JSONDecodeError) as exc:
                    raise ValueError("invalid_response_json") from exc

    except AnalysisUnavailable:
        raise
    except TimeoutError as exc:
        raise AnalysisUnavailable("request_timeout") from exc
    except aiohttp.ClientError as exc:
        raise AnalysisUnavailable(f"transport_error:{type(exc).__name__}") from exc

    if not isinstance(body, dict):
        raise ValueError("invalid_response_envelope")

    return body
