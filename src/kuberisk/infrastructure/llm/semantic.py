import json
from typing import Any

import aiohttp
from pydantic import ValidationError

from kuberisk.config import LLMSettings
from kuberisk.domain.authorization import Operation, PolicyDocument, ScopeReport
from kuberisk.infrastructure.llm.prompts import SEMANTIC_PROMPT
from kuberisk.infrastructure.llm.transport import post_chat_completion


class SemanticScopeAnalyzer:
    """Interpret each requested operation against one approved document."""

    def __init__(self, client: aiohttp.ClientSession, config: LLMSettings) -> None:
        self._client = client
        self._config = config

    def _build_request(
        self,
        document: PolicyDocument,
        operations: tuple[Operation, ...],
    ) -> dict[str, Any]:
        request: dict[str, Any] = {
            "model": self._config.model,
            "temperature": self._config.temperature,
            "top_p": self._config.top_p,
            "reasoning_effort": self._config.reasoning_effort,
            "stream": False,
            "messages": [
                {"role": "system", "content": SEMANTIC_PROMPT},
                {
                    "role": "user",
                    "content": json.dumps(
                        {"document": document.text, "operations": operations},
                        ensure_ascii=False,
                    ),
                },
            ],
        }

        if self._config.response_format == "json_object":
            request["response_format"] = {"type": "json_object"}
        elif self._config.response_format == "json_schema":
            request["response_format"] = {
                "type": "json_schema",
                "json_schema": {
                    "name": "scope_report",
                    "strict": True,
                    "schema": ScopeReport.model_json_schema(),
                },
            }

        return request

    @staticmethod
    def _parse_response(response: dict[str, Any]) -> ScopeReport:
        try:
            choice = response["choices"][0]
            finish_reason = choice.get("finish_reason")
            content = choice["message"]["content"]
        except (KeyError, IndexError, TypeError, AttributeError) as exc:
            raise ValueError("invalid_response_envelope") from exc

        if finish_reason not in {None, "stop"}:
            raise ValueError("unexpected_finish_reason")
        if not isinstance(content, str) or not content.strip():
            raise ValueError("empty_response_content")

        try:
            return ScopeReport.model_validate_json(content, strict=True)
        except ValidationError as exc:
            codes = sorted(
                {
                    item["type"]
                    for item in exc.errors(
                        include_url=False,
                        include_context=False,
                        include_input=False,
                    )
                }
            )
            raise ValueError(f"invalid_scope_report:{','.join(codes)}") from exc

    async def analyze(
        self,
        document: PolicyDocument,
        operations: tuple[Operation, ...],
    ) -> ScopeReport:
        """Analyze document scope; validate the result at the application boundary."""
        response = await post_chat_completion(
            self._client,
            self._config,
            self._build_request(document, operations),
        )

        return self._parse_response(response)
