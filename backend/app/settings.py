
from pathlib import Path
from urllib.parse import urlsplit

from pydantic import Field, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


ROOT = Path(__file__).resolve().parents[2]


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_prefix="SENTINEL_",
        env_file=ROOT / ".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    database_path: Path = ROOT / "data" / "sentinel.db"

    ollama_url: str = "http://127.0.0.1:11434"
    ollama_model: str = "qwen2.5:3b"

    max_tool_calls: int = Field(default=6, ge=4, le=20)
    max_model_turns: int = Field(default=7, ge=3, le=20)
    max_duration: int = Field(default=120, ge=10, le=600)

    analyst_username: str = "analyst"
    analyst_password_hash: str = ""
    session_secret: str = ""
    session_hours: int = Field(default=8, ge=1, le=24)

    @field_validator("ollama_url")
    @classmethod
    def validate_ollama_url(cls, value: str) -> str:
        value = value.rstrip("/")
        parsed = urlsplit(value)

        if parsed.scheme != "http":
            raise ValueError("Ollama must use local HTTP")

        if parsed.hostname not in {
            "127.0.0.1",
            "localhost",
            "::1",
            "ollama",
        }:
            raise ValueError("Only local Ollama endpoints are allowed")

        if (
            parsed.username
            or parsed.password
            or parsed.query
            or parsed.fragment
            or parsed.path
        ):
            raise ValueError("Invalid Ollama base URL")

        return value


settings = Settings()
