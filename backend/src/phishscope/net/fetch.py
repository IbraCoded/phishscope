"""Open a page safely: checked address at every hop, size and time limits, no scripts."""

import asyncio
from dataclasses import dataclass
from urllib.parse import urljoin

import httpx

from phishscope.net.guard import BlockedAddress, resolve_public

MAX_HOPS = 6
MAX_BYTES = 1_000_000
HEADERS = {
    # Many scam pages hide from anything that looks like a bot, so look like a browser.
    "User-Agent": (
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
        "(KHTML, like Gecko) Chrome/140.0.0.0 Safari/537.36"
    ),
    "Accept": "text/html,application/xhtml+xml",
    "Accept-Language": "en-GB,en;q=0.9",
    "Accept-Encoding": "identity",  # a tiny compressed file can't unpack into gigabytes
}


@dataclass(frozen=True, slots=True)
class Fetched:
    status: str  # ok | http_error | not_html | unreachable | blocked
    final_url: str
    html: str | None = None
    http_status: int | None = None


async def fetch_page(url: str, budget_s: float, transport: httpx.AsyncBaseTransport | None = None) -> Fetched:
    # A new client every time: a shared one would carry cookies from one person's
    # check into the next. trust_env=False stops proxy settings bypassing our guard.
    async with httpx.AsyncClient(
        headers=HEADERS, timeout=budget_s, trust_env=False, transport=transport
    ) as client:
        current = url
        try:
            async with asyncio.timeout(budget_s):
                for _ in range(MAX_HOPS):
                    result = await _one_hop(client, current)
                    if isinstance(result, Fetched):
                        return result
                    current = result
        except BlockedAddress:
            return Fetched("blocked", current)
        except (httpx.HTTPError, httpx.InvalidURL, OSError, ValueError):
            pass  # OSError includes timeouts and names that don't exist
        return Fetched("unreachable", current)


async def _one_hop(client: httpx.AsyncClient, url: str) -> Fetched | str:
    """One request. Returns the page, or the next address when we're redirected."""
    link = httpx.URL(url)
    if link.scheme not in {"http", "https"} or not link.host:
        return Fetched("blocked", url)
    port = link.port or (443 if link.scheme == "https" else 80)
    ip = await resolve_public(link.host, port)

    # Connect to the address we checked, while still asking for the site by name and
    # checking its certificate against that name.
    request = client.build_request(
        "GET",
        link.copy_with(host=ip),
        headers={"Host": link.netloc.decode("ascii").rsplit("@", 1)[-1]},
        extensions={"sni_hostname": link.raw_host.decode("ascii")},
    )
    response = await client.send(request, stream=True)
    try:
        if response.has_redirect_location:
            return urljoin(url, response.headers["location"])
        if response.status_code >= 400:
            return Fetched("http_error", url, http_status=response.status_code)
        if "html" not in response.headers.get("content-type", "").lower():
            return Fetched("not_html", url, http_status=response.status_code)
        body = bytearray()
        async for chunk in response.aiter_bytes():
            body += chunk
            if len(body) >= MAX_BYTES:
                break
        try:
            html = bytes(body[:MAX_BYTES]).decode(response.encoding or "utf-8", errors="replace")
        except LookupError:  # the server named an encoding that doesn't exist
            html = bytes(body[:MAX_BYTES]).decode("utf-8", errors="replace")
        return Fetched("ok", url, html, response.status_code)
    finally:
        await response.aclose()
