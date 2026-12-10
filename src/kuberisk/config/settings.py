from urllib.parse import urlsplit

from pydantic import Field, SecretStr, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class LLMSettings(BaseSettings):
    """Settings for an OpenAI-compatible inference endpoint."""

    model_config = SettingsConfigDict(
        env_prefix="LLM_",
        case_sensitive=False,
        extra="ignore",
        populate_by_name=True,
    )

    base_url: str
    api_key: SecretStr
    model: str

    timeout: float = Field(default=120, validation_alias="LLM_TIMEOUT_SECONDS", gt=0, le=600)
    temperature: float = Field(default=0.0, ge=0, le=2)
    top_p: float = Field(default=0.95, gt=0, le=1)
    reasoning_effort: str = "high"
    response_format: str = "text"

    @field_validator("base_url")
    @classmethod
    def validate_base_url(cls, value: str) -> str:
        parsed = urlsplit(value)

        if (
            parsed.scheme not in {"http", "https"}
            or not parsed.hostname
            or parsed.query
            or parsed.fragment
            or parsed.username
            or parsed.password
        ):
            raise ValueError("Некорректный LLM_BASE_URL")

        return value.rstrip("/")

    @field_validator("api_key")
    @classmethod
    def validate_api_key(cls, value: SecretStr) -> SecretStr:
        if not value.get_secret_value().strip():
            raise ValueError("LLM_API_KEY не задан")

        return value

    @field_validator("model")
    @classmethod
    def validate_model(cls, value: str) -> str:
        if not value.strip():
            raise ValueError("LLM_MODEL не задан")

        return value.strip()

    @field_validator("reasoning_effort")
    @classmethod
    def validate_reasoning_effort(cls, value: str) -> str:
        if value not in {"off", "low", "medium", "high", "xhigh"}:
            raise ValueError("Некорректный LLM_REASONING_EFFORT")

        return value

    @field_validator("response_format")
    @classmethod
    def validate_response_format(cls, value: str) -> str:
        if value not in {"text", "json_object", "json_schema"}:
            raise ValueError("Некорректный LLM_RESPONSE_FORMAT")

        return value

    @classmethod
    def from_env(cls) -> "LLMSettings":
        """Load settings from the process environment."""
        return cls()

    @property
    def secret(self) -> str:
        """Return the API key for the Authorization header."""
        return self.api_key.get_secret_value()
