"""One small function per outside source. Each one either answers or raises."""

import asyncio
import csv
import json
import re
import ssl
from contextlib import suppress
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import dns.asyncresolver
import dns.resolver
import httpx

from phishscope.lookups.facts import GoogleAnswer
from phishscope.net.guard import BlockedAddress, resolve_public

# --- RDAP: when was this domain registered? ----------------------------------


class RdapServers:
    """Which registry answers for which ending, from IANA's official list.

    Many countries (.io, .co, .me and .de among them) don't publish a server. For those
    we know nothing, which is very different from "this domain isn't registered".
    """

    def __init__(self, by_ending: dict[str, str]) -> None:
        self._by_ending = by_ending

    @classmethod
    def from_file(cls, path: Path) -> "RdapServers":
        if not path.exists():
            return cls({})
        services = json.loads(path.read_text())["services"]
        return cls({ending: urls[0] for endings, urls in services for ending in endings})

    def for_domain(self, domain: str) -> str | None:
        return self._by_ending.get(domain.rsplit(".", 1)[-1])


async def lookup_registration(http: httpx.AsyncClient, servers: RdapServers, domain: str) -> dict[str, Any]:
    server = servers.for_domain(domain)
    if server is None:
        return {}
    response = await http.get(f"{server.rstrip('/')}/domain/{domain}", follow_redirects=True)
    if response.status_code == 404:  # from the registry itself, so this is a real "no"
        return {"registered": False}
    response.raise_for_status()
    for event in response.json().get("events", []):
        if event.get("eventAction") == "registration":
            when = datetime.fromisoformat(event["eventDate"])
            return {"registered": True, "registered_at": when if when.tzinfo else when.replace(tzinfo=UTC)}
    return {"registered": True}


# --- DNS: does it exist, and is it set up for email? ---------------------------


async def lookup_dns(domain: str, hostname: str, timeout_s: float) -> dict[str, Any]:
    resolver = dns.asyncresolver.Resolver()
    resolver.lifetime = timeout_s

    async def records(name: str, kind: str) -> list[str]:
        try:
            answer = await resolver.resolve(name, kind)
        except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
            return []  # a real "no". Timeouts raise instead: "don't know" isn't "no".
        return [r.to_text().rstrip(".").lower() for r in answer]

    a, mx, ns = await asyncio.gather(records(hostname, "A"), records(domain, "MX"), records(domain, "NS"))
    return {"resolves": bool(a), "has_mail": bool(mx), "nameservers": tuple(sorted(ns))}


# --- TLS: when was its security certificate issued? -----------------------------


async def lookup_certificate(hostname: str) -> dict[str, Any]:
    try:
        ip = await resolve_public(hostname, 443)
        _, writer = await asyncio.open_connection(
            ip, 443, ssl=ssl.create_default_context(), server_hostname=hostname
        )
    except ssl.SSLCertVerificationError:
        return {"cert_valid": False}
    except (OSError, BlockedAddress):
        return {}  # no HTTPS here, or nothing there at all
    try:
        cert = writer.get_extra_info("peercert") or {}
    finally:
        writer.close()
        with suppress(OSError):
            await writer.wait_closed()
    issued = ssl.cert_time_to_seconds(cert["notBefore"])
    issuer = {key: value for part in cert.get("issuer", ()) for key, value in part}
    return {
        "cert_valid": True,
        "cert_issued_at": datetime.fromtimestamp(issued, UTC),
        "cert_issuer": issuer.get("organizationName"),
    }


# --- Google Safe Browsing: does Google already know it's bad? ---------------------

SAFE_BROWSING = "https://safebrowsing.googleapis.com/v5/urls:search"
_DURATION = re.compile(r"([0-9]+(?:\.[0-9]+)?)s")  # "300s" or "3.5s"


async def lookup_safe_browsing(http: httpx.AsyncClient, key: str, url: str) -> GoogleAnswer:
    response = await http.get(SAFE_BROWSING, params={"key": key, "urls": url, "alt": "json"})
    response.raise_for_status()
    answer = response.json()
    threats = answer.get("threats") or []
    kinds = {kind for threat in threats for kind in threat.get("threatTypes", [])}
    return GoogleAnswer(
        listed=bool(threats), threats=tuple(sorted(kinds)), keep=_duration(answer.get("cacheDuration"))
    )


def _duration(value: object) -> timedelta:
    """How long Google says to keep an answer. Zero if it's missing or makes no sense."""
    found = _DURATION.fullmatch(value) if isinstance(value, str) else None
    # Google never allows more than a day. The limit also stops a huge number from raising.
    return timedelta(seconds=min(float(found[1]), 86400)) if found else timedelta(0)


# --- Tranco: how popular is it? ----------------------------------------------------


def load_ranks(path: Path, top: int = 100_000) -> dict[str, int]:
    if not path.exists():
        return {}
    ranks: dict[str, int] = {}
    with path.open(newline="") as lines:
        for rank, domain in csv.reader(lines):
            if int(rank) > top:
                break
            ranks[domain.lower()] = int(rank)
    return ranks
