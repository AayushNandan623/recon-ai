from functools import lru_cache
from pathlib import Path
from typing import Literal

from pydantic import Field, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    app_name: str = "ReconAI"
    environment: Literal["local", "development", "staging", "production"] = "local"
    log_level: str = "INFO"
    debug: bool = False

    database_url: str = Field(
        default="postgresql+asyncpg://reconai:reconai@localhost:5432/reconai"
    )
    database_echo: bool = False
    database_pool_size: int = 5
    database_max_overflow: int = 10

    redis_url: str = "redis://localhost:6379/0"
    artifacts_path: Path = Path("./artifacts")
    cors_origins: list[str] = Field(default_factory=lambda: ["http://localhost:5173"])

    github_token: str = ""
    chaos_api_key: str = ""
    virustotal_api_key: str = ""
    securitytrails_api_key: str = ""
    censys_api_id: str = ""
    censys_api_secret: str = ""
    urlscan_api_key: str = ""
    shodan_key: str = ""
    anthropic_api_key: str = ""
    gemini_api_key: str = ""
    ai_api_key: str = ""
    ai_api_base: str = ""
    ai_model_name: str = ""

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        case_sensitive=False,
        extra="ignore",
    )

    @field_validator("cors_origins", mode="before")
    @classmethod
    def _parse_cors_origins(cls, value: str | list[str]) -> list[str]:
        if isinstance(value, str):
            return [origin.strip() for origin in value.split(",") if origin.strip()]
        return value

    @field_validator("artifacts_path", mode="before")
    @classmethod
    def _expand_artifacts_path(cls, value: str | Path) -> Path:
        return Path(value).expanduser()


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    return Settings()


settings = get_settings()
