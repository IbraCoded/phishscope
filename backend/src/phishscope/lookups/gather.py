"""Ask every source at the same time, and stop waiting when the time is up."""

import asyncio
from collections.abc import Coroutine
from typing import Any, Protocol

import httpx
import structlog

from phishscope.config import Settings
from phishscope.detection.hosts import Target
from phishscope.lookups.facts import Facts, GoogleAnswer
from phishscope.lookups.sources import (
    RdapServers,
    load_ranks,
    lookup_certificate,
    lookup_dns,
    lookup_registration,
    lookup_safe_browsing,
)

log = structlog.get_logger(__name__)


class FactFinder(Protocol):
    async def find_site(self, target: Target) -> Facts: ...
    async def ask_google(self, target: Target) -> GoogleAnswer: ...


async def find_everything(finder: FactFinder, target: Target) -> Facts:
    """Fresh answers from everyone, Google included."""
    site, google = await asyncio.gather(finder.find_site(target), finder.ask_google(target))
    return google.add_to(site)


class LiveFactFinder:
    def __init__(self, http: httpx.AsyncClient, settings: Settings) -> None:
        self._http = http
        self._budget = settings.lookup_budget_s
        self._key = settings.safe_browsing_api_key
        self._rdap = RdapServers.from_file(settings.data_dir / "rdap.json")
        self._ranks = load_ranks(settings.data_dir / "tranco.csv")

    async def ask_google(self, target: Target) -> GoogleAnswer:
        key = self._key.get_secret_value() if self._key else ""
        if not key:
            return GoogleAnswer()
        try:
            async with asyncio.timeout(self._budget):
                return await lookup_safe_browsing(self._http, key, target.url)
        except Exception as error:
            log.info(
                "lookup_failed", source="safe_browsing", host=target.hostname, error=type(error).__name__
            )
            return GoogleAnswer(failed=True)

    async def find_site(self, target: Target) -> Facts:
        """Everything except Google. It's about the site, so it's the same for every page there."""
        host, domain = target.hostname, target.registrable_domain
        jobs: dict[str, Coroutine[Any, Any, dict[str, Any]]] = {}
        if not target.is_ip:
            jobs["certificate"] = lookup_certificate(host)
            jobs["dns"] = lookup_dns(domain, host, self._budget)
            # On github.io or sites.google.com the domain's age is the platform's age.
            if not target.is_shared_host:
                jobs["registration"] = lookup_registration(self._http, self._rdap, domain)

        tasks = {name: asyncio.create_task(job) for name, job in jobs.items()}
        if tasks:
            _, late = await asyncio.wait(tasks.values(), timeout=self._budget)
            for task in late:
                task.cancel()
            await asyncio.gather(*late, return_exceptions=True)

        found: dict[str, Any] = {}
        failed = []
        for name, task in tasks.items():
            if task.cancelled():
                failed.append(name)
            elif error := task.exception():
                failed.append(name)
                log.info("lookup_failed", source=name, host=host, error=type(error).__name__)
            else:
                found |= task.result()
        rank = None if target.is_shared_host else self._ranks.get(domain)
        return Facts(**found, rank=rank, failed=tuple(sorted(failed)))
