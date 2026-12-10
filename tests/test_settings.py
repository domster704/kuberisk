"""Configuration validation and environment mapping tests."""

import pytest
from pydantic import ValidationError

from kuberisk.config import LLMSettings


def test_settings_read_expected_environment_variables(monkeypatch) -> None:
    monkeypatch.setenv("LLM_BASE_URL", "http://llm.example/v1/")
    monkeypatch.setenv("LLM_API_KEY", "test-secret")
    monkeypatch.setenv("LLM_MODEL", "test-model")
    monkeypatch.setenv("LLM_TIMEOUT_SECONDS", "45")
    monkeypatch.setenv("LLM_REASONING_EFFORT", "high")
    monkeypatch.setenv("LLM_RESPONSE_FORMAT", "json_schema")

    settings = LLMSettings()

    assert settings.base_url == "http://llm.example/v1"
    assert settings.secret == "test-secret"
    assert settings.timeout == 45
    assert settings.response_format == "json_schema"
    assert "test-secret" not in repr(settings)


@pytest.mark.parametrize(
    "overrides",
    [
        {"base_url": "ftp://llm.example/v1"},
        {"base_url": "http://user:password@llm.example/v1"},
        {"base_url": "http://llm.example/v1?token=x"},
        {"api_key": " "},
        {"model": " "},
        {"timeout": 0},
        {"timeout": 601},
        {"temperature": 2.1},
        {"top_p": 0},
        {"reasoning_effort": "invalid"},
        {"response_format": "invalid"},
    ],
)
def test_settings_reject_invalid_values(overrides) -> None:
    values = {
        "base_url": "http://llm.example/v1",
        "api_key": "test-secret",
        "model": "test-model",
        **overrides,
    }

    with pytest.raises(ValidationError):
        LLMSettings(**values)
