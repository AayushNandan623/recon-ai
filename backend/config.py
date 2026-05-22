from functools import lru_cache

from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    database_url: str = "postgresql+asyncpg://reconai:reconai@postgres:5432/reconai"
    redis_url: str = "redis://redis:6379/0"
    artifacts_path: str = "./artifacts"
    cors_origins: str = "http://localhost:5173,http://localhost:3000"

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

    model_config = SettingsConfigDict(env_file=".env", extra="ignore")

    @property
    def cors_origin_list(self) -> list[str]:
        return [origin.strip() for origin in self.cors_origins.split(",") if origin.strip()]


@lru_cache
def get_settings() -> Settings:
    return Settings()


settings = get_settings()
