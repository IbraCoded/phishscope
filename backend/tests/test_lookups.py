import asyncio
from collections.abc import Callable
from datetime import UTC, datetime
from typing import Any

import httpx
import pytest

from phishscope.config import Settings
from phishscope.detection.hosts import parse_target
from phishscope.lookups import gather
from phishscope.lookups.facts import Facts
from phishscope.lookups.gather import LiveFactFinder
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
            200, json={"threats": [{"url": "bad.example/", "threatTypes": ["SOCIAL_ENGINEERING"]}]}
        )

    async with client(answer) as http:
        assert await lookup_safe_browsing(http, "key", "https://bad.example/login?x=1") == {
            "blocklisted": True
        }
    async with client(lambda _: httpx.Response(200, json={})) as http:
        assert await lookup_safe_browsing(http, "key", "https://ok.example/") == {"blocklisted": False}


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
        found = await finder.find(parse_target("https://example.com/"))
    assert found.failed == ("dns", "registration")
    assert found.cert_valid is True
    assert found.resolves is None  # unknown, not False


def test_facts_survive_being_stored() -> None:
    facts = Facts(registered_at=datetime(2026, 1, 1, tzinfo=UTC), nameservers=("a", "b"), failed=("dns",))
    assert Facts.from_dict(facts.to_dict()) == facts
