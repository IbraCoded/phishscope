import asyncio
import socket
from collections.abc import Callable
from typing import Any

import httpx
import pytest

from phishscope.net.fetch import MAX_BYTES, Fetched, fetch_page

ADDRESSES = {
    "public.example": ["93.184.215.14"],
    "inside.example": ["10.0.0.5"],
    "metadata.example": ["169.254.169.254"],
    "mixed.example": ["93.184.215.14", "127.0.0.1"],
}


@pytest.fixture
def names(monkeypatch: pytest.MonkeyPatch) -> None:
    async def fake(self: Any, host: str, port: int, **_: Any) -> list[Any]:
        if host not in ADDRESSES:
            raise socket.gaierror("no such name")
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (ip, port)) for ip in ADDRESSES[host]]

    monkeypatch.setattr(asyncio.BaseEventLoop, "getaddrinfo", fake)


async def fetch(url: str, answer: Callable[[httpx.Request], httpx.Response]) -> Fetched:
    return await fetch_page(url, 2, transport=httpx.MockTransport(answer))


def html(text: str) -> httpx.Response:
    return httpx.Response(200, text=text, headers={"content-type": "text/html; charset=utf-8"})


@pytest.mark.usefixtures("names")
async def test_connects_to_the_checked_address_but_asks_by_name() -> None:
    seen: list[httpx.Request] = []

    def answer(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return html("<p>hi</p>")

    result = await fetch("https://public.example/a?b=1", answer)
    assert (result.status, result.html, result.final_url) == (
        "ok",
        "<p>hi</p>",
        "https://public.example/a?b=1",
    )
    assert str(seen[0].url) == "https://93.184.215.14/a?b=1"
    assert seen[0].headers["host"] == "public.example"
    assert seen[0].extensions["sni_hostname"] == "public.example"


@pytest.mark.usefixtures("names")
@pytest.mark.parametrize("url", ["inside.example", "metadata.example", "mixed.example", "public.example:22"])
async def test_private_places_and_odd_ports_are_never_contacted(url: str) -> None:
    def answer(request: httpx.Request) -> httpx.Response:
        raise AssertionError("we must not connect")

    assert (await fetch(f"http://{url}/", answer)).status == "blocked"


@pytest.mark.usefixtures("names")
async def test_every_redirect_is_checked_again() -> None:
    contacted: list[str] = []

    def answer(request: httpx.Request) -> httpx.Response:
        contacted.append(request.headers["host"])
        return httpx.Response(302, headers={"location": "http://metadata.example/latest"})

    result = await fetch("http://public.example/", answer)
    assert (result.status, contacted) == ("blocked", ["public.example"])


@pytest.mark.usefixtures("names")
async def test_huge_pages_are_cut_and_missing_sites_are_reported() -> None:
    big = await fetch("http://public.example/", lambda _: html("x" * (MAX_BYTES * 2)))
    assert big.html is not None and len(big.html) == MAX_BYTES
    assert (await fetch("http://gone.example/", lambda _: html(""))).status == "unreachable"


@pytest.mark.usefixtures("names")
async def test_endless_redirects_stop() -> None:
    def answer(_: httpx.Request) -> httpx.Response:
        return httpx.Response(302, headers={"location": "/again"})

    assert (await fetch("http://public.example/", answer)).status == "unreachable"
