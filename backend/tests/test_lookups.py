import asyncio
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from typing import Any

import httpx
import pytest
from pydantic import SecretStr

from phishscope.config import Settings
from phishscope.detection.hosts import parse_target
from phishscope.lookups import gather
from phishscope.lookups.facts import Facts, GoogleAnswer
from phishscope.lookups.gather import LiveFactFinder, find_everything
from phishscope.lookups.sources import RdapServers, lookup_registration, lookup_safe_browsing

SERVERS = RdapServers({"com": "https://registry.example/com/v1/"})


def client(answer: Callable[[httpx.Request], httpx.Response]) -> httpx.AsyncClient:
    return httpx.AsyncClient(transport=httpx.MockTransport(answer))


async def test_registration_date_comes_from_the_right_registry() -> None:
    def answer(request: httpx.Request) -> httpx.Response:
        assert str(request.url) == "https://registry.example/com/v1/domain/new.com"
        events = [
            {"eventAction": "last changed", "eventDate": "2026-12-20T00:00:00Z"},
            {"eventAction": "registration", "eventDate": "2026-12-01T08:30:00Z"},
        ]
        return httpx.Response(200, json={"events": events})

    async with client(answer) as http:
        found = await lookup_registration(http, SERVERS, "new.com")
    assert found == {"registered": True, "registered_at": datetime(2026, 12, 1, 8, 30, tzinfo=UTC)}


async def test_no_registry_means_unknown_but_404_means_not_registered() -> None:
    async with client(lambda _: httpx.Response(404)) as http:
        assert await lookup_registration(http, SERVERS, "startup.io") == {}  # .io has no server
        assert await lookup_registration(http, SERVERS, "nobody.com") == {"registered": False}


async def test_safe_browsing_sends_the_full_link() -> None:
    def answer(request: httpx.Request) -> httpx.Response:
        assert request.url.params["urls"] == "https://bad.example/login?x=1"
        return httpx.Response(
            200,
            json={
                "threats": [{"url": "bad.example/", "threatTypes": ["SOCIAL_ENGINEERING"]}],
                "cacheDuration": "300s",
            },
        )

    async with client(answer) as http:
        found = await lookup_safe_browsing(http, "key", "https://bad.example/login?x=1")
    assert found == GoogleAnswer(listed=True, threats=("SOCIAL_ENGINEERING",), keep=timedelta(minutes=5))
    async with client(lambda _: httpx.Response(200, json={})) as http:
        assert await lookup_safe_browsing(http, "key", "https://ok.example/") == GoogleAnswer(listed=False)


async def test_every_kind_of_threat_is_kept_once() -> None:
    threats = [{"threatTypes": ["SOCIAL_ENGINEERING", "MALWARE"]}, {"threatTypes": ["MALWARE"]}, {}]
    async with client(lambda _: httpx.Response(200, json={"threats": threats})) as http:
        found = await lookup_safe_browsing(http, "key", "https://bad.example/")
    assert found == GoogleAnswer(listed=True, threats=("MALWARE", "SOCIAL_ENGINEERING"))
    assert found.add_to(Facts()) == Facts(blocklisted=True, google_threats=found.threats)


@pytest.mark.parametrize(
    ("sent", "seconds"),
    [
        ("300s", 300),
        ("3.5s", 3.5),
        ("9" * 400 + "s", 86400),  # absurdly long, but must not raise
        ("0s", 0),
        ("-300s", 0),
        ("300", 0),
        ("5m", 0),
        ("nans", 0),
        ("", 0),
        (300, 0),
        (None, 0),
    ],
)
async def test_how_long_google_says_to_keep_an_answer(sent: object, seconds: float) -> None:
    async with client(lambda _: httpx.Response(200, json={"cacheDuration": sent})) as http:
        found = await lookup_safe_browsing(http, "key", "https://ok.example/")
    assert found == GoogleAnswer(listed=False, keep=timedelta(seconds=seconds))


async def test_google_gets_the_same_time_limit_as_the_others() -> None:
    async def slow(_: httpx.Request) -> httpx.Response:
        await asyncio.sleep(5)
        return httpx.Response(200, json={})

    settings = Settings(_env_file=None, safe_browsing_api_key=SecretStr("key"), lookup_budget_s=0.05)
    async with asyncio.timeout(1), httpx.AsyncClient(transport=httpx.MockTransport(slow)) as http:
        found = await LiveFactFinder(http, settings).ask_google(parse_target("https://example.com/"))
    assert found == GoogleAnswer(failed=True)


async def test_google_failing_and_not_being_asked_are_both_unknown() -> None:
    target = parse_target("https://example.com/")
    async with client(lambda _: httpx.Response(503)) as http:
        with_key = Settings(_env_file=None, safe_browsing_api_key=SecretStr("key"))
        failed = await LiveFactFinder(http, with_key).ask_google(target)
        no_key = Settings(_env_file=None, safe_browsing_api_key=None)
        not_asked = await LiveFactFinder(http, no_key).ask_google(target)
    assert failed.add_to(Facts(failed=("dns",))) == Facts(failed=("dns", "safe_browsing"))
    assert not_asked.add_to(Facts(failed=("dns",))) == Facts(failed=("dns",))


async def test_slow_and_broken_lookups_do_not_spoil_the_rest(monkeypatch: pytest.MonkeyPatch) -> None:
    async def slow(*_: Any) -> dict[str, Any]:
        await asyncio.sleep(5)
        return {}

    async def broken(*_: Any) -> dict[str, Any]:
        raise httpx.ConnectError("refused")

    async def fine(*_: Any) -> dict[str, Any]:
        return {"cert_valid": True}

    monkeypatch.setattr(gather, "lookup_registration", slow)
    monkeypatch.setattr(gather, "lookup_dns", broken)
    monkeypatch.setattr(gather, "lookup_certificate", fine)
    async with httpx.AsyncClient() as http:
        # Uses the real .env: if it has a Safe Browsing key, this calls Google and the test fails.
        # settings = Settings(lookup_budget_s=0.1)
        # Ignores .env and sets no key: Safe Browsing is skipped, so only the fakes above run.
        settings = Settings(_env_file=None, safe_browsing_api_key=None, lookup_budget_s=0.1)
        finder = LiveFactFinder(http, settings)
        found = await find_everything(finder, parse_target("https://example.com/"))
    assert found.failed == ("dns", "registration")
    assert found.cert_valid is True
    assert found.resolves is None  # unknown, not False


def test_facts_survive_being_stored() -> None:
    facts = Facts(
        registered_at=datetime(2026, 1, 1, tzinfo=UTC),
        nameservers=("a", "b"),
        google_threats=("MALWARE",),
        failed=("dns",),
    )
    assert Facts.from_dict(facts.to_dict()) == facts
