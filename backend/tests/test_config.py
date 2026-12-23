import pytest

from phishscope.config import Settings


def test_settings_come_from_the_environment_and_secrets_stay_hidden(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("PHISHSCOPE_CHECKS_PER_MINUTE", "7")
    monkeypatch.setenv("PHISHSCOPE_TELEGRAM_BOT_TOKEN", "123:ABC")
    settings = Settings()
    assert settings.checks_per_minute == 7
    assert "123:ABC" not in repr(settings)
