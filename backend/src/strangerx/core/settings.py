"""Runtime configuration (environment variables prefixed ``SIX_``)."""

from __future__ import annotations

from functools import lru_cache
from pathlib import Path

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="SIX_", env_file=".env", extra="ignore")

    data_dir: Path = Field(default=Path("./six-data"), description="Database, evidence, secrets")
    database_url: str | None = Field(default=None, description="Defaults to SQLite in data_dir")
    bind_host: str = "127.0.0.1"
    bind_port: int = 8765
    # Origins allowed to call the API from a browser (dashboard dev server, Tauri webview).
    cors_origins: list[str] = [
        "http://localhost:5173",
        "http://127.0.0.1:5173",
        "tauri://localhost",
        "http://tauri.localhost",
    ]
    # Host header allowlist (DNS-rebinding defence for the localhost API).
    allowed_hosts: list[str] = ["localhost", "127.0.0.1", "testserver"]
    http_timeout_seconds: float = 15.0
    http_max_body_bytes: int = 2 * 1024 * 1024
    http_max_redirects: int = 10
    user_agent: str = "StrangerInspectorX/0.1 (+authorized-assessment)"

    @property
    def resolved_database_url(self) -> str:
        if self.database_url:
            return self.database_url
        return f"sqlite:///{(self.data_dir / 'six.db').resolve()}"


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    return Settings()
