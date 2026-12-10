import json
from typing import Any

import aiohttp
from pydantic import ValidationError

from kuberisk.config import LLMSettings
from kuberisk.domain.models import Profile, Verdict
from kuberisk.domain.rules import Window
from kuberisk.infrastructure.llm.prompts import SYSTEM_PROMPT
from kuberisk.infrastructure.llm.transport import post_chat_completion

Json = dict[str, Any]


class OpenAIAnalyzer:
    """Asynchronous adapter for a model returning a security verdict."""

    def __init__(self, client: aiohttp.ClientSession, config: LLMSettings) -> None:
        self._client = client
        self._config = config

    @staticmethod
    def _build_context(window: Window, profile: Profile) -> Json:
        context = profile.model_dump(mode="json")
        context["approved_event_ids"] = sorted(set(profile.approved_event_ids) & window.evidence)

        return {
            "profile": context,
            "events": [event.model_dump(mode="json") for event in window.events],
            "features": {feature: sorted(ids) for feature, ids in window.hits.items()},
        }

    def _build_request(self, window: Window, profile: Profile) -> Json:
        context = self._build_context(window, profile)
        request: Json = {
            "model": self._config.model,
            "temperature": self._config.temperature,
            "top_p": self._config.top_p,
            "reasoning_effort": self._config.reasoning_effort,
            "stream": False,
            "messages": [
                {"role": "system", "content": SYSTEM_PROMPT},
                {
                    "role": "user",
                    "content": json.dumps(context, ensure_ascii=False, separators=(",", ":")),
                },
            ],
        }

        if self._config.response_format == "json_object":
            request["response_format"] = {"type": "json_object"}
        elif self._config.response_format == "json_schema":
            request["response_format"] = {
                "type": "json_schema",
                "json_schema": {
                    "name": "security_verdict",
                    "strict": True,
                    "schema": Verdict.model_json_schema(),
                },
            }

        return request

    @staticmethod
    def _parse_response(response: Json) -> Verdict:
        try:
            choice = response["choices"][0]
            message = choice["message"]
            finish_reason = choice.get("finish_reason")
            content = message["content"]
        except (KeyError, IndexError, TypeError, AttributeError) as exc:
            raise ValueError("invalid_response_envelope") from exc

        if finish_reason == "length":
            raise ValueError("generation_truncated")
        if finish_reason not in {None, "stop"}:
            raise ValueError("unexpected_finish_reason")
        if not isinstance(content, str) or not content.strip():
            raise ValueError("empty_response_content")

        try:
            return Verdict.model_validate_json(content, strict=True)
        except ValidationError as exc:
            error_types = sorted(
                {
                    error["type"]
                    for error in exc.errors(
                        include_url=False,
                        include_context=False,
                        include_input=False,
                    )
                }
            )
            raise ValueError(f"invalid_verdict: {', '.join(error_types)}") from exc

    async def analyze(self, window: Window, profile: Profile) -> Verdict:
        """Analyze a correlated event window without taking cluster actions."""
        payload = await post_chat_completion(
            self._client,
            self._config,
            self._build_request(window, profile),
        )

        return self._parse_response(payload)
