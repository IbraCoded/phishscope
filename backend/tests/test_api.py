import uuid
from collections.abc import AsyncIterator

import httpx
import pytest

from phishscope.checker import Checker
from phishscope.config import Settings
from phishscope.main import RateLimiter, create_app
from phishscope.store import MemoryStore


@pytest.fixture
async def client(checker: Checker, store: MemoryStore) -> AsyncIterator[httpx.AsyncClient]:
    app = create_app(Settings(checks_per_minute=3), checker, store)
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as c:
        yield c


async def test_check_then_feedback(client: httpx.AsyncClient, store: MemoryStore) -> None:
    response = await client.post("/api/check", json={"text": "https://paypal-login.com"})
    assert response.status_code == 200
    verdict = response.json()
    assert verdict["level"] == 1
    assert "PayPal" in verdict["reasons"][0]

    answer = {"check_id": verdict["check_id"], "was_scam": True}
    assert (await client.post("/api/feedback", json=answer)).status_code == 204
    assert store.feedback == {uuid.UUID(verdict["check_id"]): True}


async def test_mistakes_get_a_sentence_not_a_crash(client: httpx.AsyncClient) -> None:
    response = await client.post("/api/check", json={"text": "no link here"})
    assert response.status_code == 422
    assert "couldn't find a web link" in response.json()["detail"]
    assert (await client.post("/api/check", json={"wrong": "field"})).status_code == 422
    unknown = {"check_id": str(uuid.uuid4()), "was_scam": True}
    assert (await client.post("/api/feedback", json=unknown)).status_code == 404


async def test_too_many_checks(client: httpx.AsyncClient) -> None:
    codes = [(await client.post("/api/check", json={"text": "example.com"})).status_code for _ in range(4)]
    assert codes == [200, 200, 200, 429]


async def test_pages_and_health(client: httpx.AsyncClient) -> None:
    home = await client.get("/")
    assert "Is this link a scam?" in home.text
    assert "default-src 'self'" in home.headers["content-security-policy"]
    assert "Do you know if this was a scam?" in home.text
    # Swapping these would turn every answer into its opposite.
    assert 'data-scam="true">It was a scam<' in home.text and 'data-scam="false">It was genuine<' in home.text
    assert 'was_scam: event.target.dataset.scam === "true"' in (await client.get("/static/app.js")).text
    for notice in ("We can be wrong", "may share it with others", "can't guarantee"):
        assert notice in " ".join(home.text.split("<button")[0].split())  # before the button, so before use
    privacy = " ".join((await client.get("/privacy")).text.split())
    assert "the page it leads to" in privacy and "may share them with other companies" in privacy
    assert "We don't save what Google said" in privacy
    for path in ("/privacy", "/static/app.js", "/static/style.css", "/healthz", "/readyz"):
        assert (await client.get(path)).status_code == 200


def test_the_limit_resets_after_a_minute() -> None:
    now = [0.0]
    limiter = RateLimiter(limit=1, clock=lambda: now[0])
    assert limiter.allow("a") and not limiter.allow("a") and limiter.allow("b")
    now[0] = 61
    assert limiter.allow("a")
