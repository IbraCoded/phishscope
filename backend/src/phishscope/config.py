from functools import lru_cache
from pathlib import Path

from pydantic import SecretStr
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """All configuration comes from environment variables starting PHISHSCOPE_."""

    model_config = SettingsConfigDict(env_prefix="PHISHSCOPE_", env_file=".env", extra="ignore")

    log_level: str = "INFO"
    log_json: bool = False
    database_url: str = "postgresql+asyncpg://phishscope:phishscope@localhost:5432/phishscope"
    data_dir: Path = Path("data")

    # How long one check may spend on each part, in seconds.
    fetch_budget_s: float = 8.0
    lookup_budget_s: float = 5.0

    checks_per_minute: int = 10  # per visitor
    max_running_checks: int = 10  # across everyone, to protect a small server

    safe_browsing_api_key: SecretStr | None = None
    telegram_bot_token: SecretStr | None = None
    visitor_salt: SecretStr = SecretStr("change-me")

    phish_feed_url: str = (
        "https://raw.githubusercontent.com/Phishing-Database/Phishing.Database"
        "/master/phishing-links-NEW-last-hour.txt"
    )
    collect_every_minutes: int = 60
    phish_per_run: int = 30
    benign_per_run: int = 6  # each adds up to two more pages


@lru_cache
def get_settings() -> Settings:
    return Settings()
