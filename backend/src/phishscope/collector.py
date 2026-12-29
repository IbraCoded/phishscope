"""Save labelled pages for the machine learning in Stage 2.

    uv run python -m phishscope.collector          # keep going, for the server
    uv run python -m phishscope.collector --once   # one round, to try it out

Scam pages disappear within hours, so nobody can collect them later. Genuine pages are
collected the same way and at the same time, so a model can't tell the two apart by how
they were gathered.
"""

import asyncio
import csv
import gzip
import random
import re
import sys
from collections import Counter
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from urllib.parse import urljoin, urlsplit

import httpx
import structlog
from bs4 import BeautifulSoup

from phishscope import __version__
from phishscope.checker import Fetch
from phishscope.config import Settings, get_settings
from phishscope.detection.brands import BrandIndex
from phishscope.detection.hosts import InvalidLink, parse_target, registrable_domain, same_site
from phishscope.detection.page import read_page
from phishscope.logs import configure_logging
from phishscope.lookups.gather import FactFinder, LiveFactFinder
from phishscope.net.fetch import fetch_page
from phishscope.scoring import RULES_VERSION, judge
from phishscope.store import PostgresStore, Store

log = structlog.get_logger(__name__)

RANK_BANDS = ((1, 10_000), (10_001, 100_000), (100_001, 1_000_000))
# phishunt says which services flagged each link. Google isn't here, because its terms limit
# keeping its answers. A new service has to be added by hand, in case it only repeats Google.
FLAGGED_BY = ("openphish", "phishtank", "tweetfeed", "urlscan")
MAX_PER_DOMAIN = 3  # one scam kit can fill a feed with a thousand near-identical links
_SIGN_IN = re.compile(r"\b(sign|log)[\s-]?(in|on)\b|\bmy account\b", re.IGNORECASE)


class Collector:
    def __init__(
        self,
        *,
        http: httpx.AsyncClient,
        store: Store,
        facts: FactFinder,
        brands: BrandIndex,
        settings: Settings,
        fetch: Fetch = fetch_page,
        rng: random.Random | None = None,
    ) -> None:
        self._http = http
        self._store = store
        self._facts = facts
        self._brands = brands
        self._settings = settings
        self._fetch = fetch
        self._rng = rng or random.Random()
        self._slots = asyncio.Semaphore(5)  # be polite, and leave room for real visitors

    async def run_once(self) -> Counter[str]:
        s = self._settings
        phish = await self._new_phish(s.phish_per_run)
        if not phish:
            # Skip the honest pages too, or a quiet feed would slowly fill the
            # dataset with one kind of page.
            return Counter()
        benign = sample_sites(s.data_dir / "tranco.csv", s.benign_per_run, self._rng)
        benign = await self._store.new_urls(benign, "benign")
        results = await asyncio.gather(
            *(self._save(url, "phish", "phishunt", flagged_by) for url, flagged_by in phish.items()),
            *(self._save_genuine(url) for url in benign),
        )
        totals: Counter[str] = sum(results, Counter())
        log.info("collected", **totals)
        return totals

    async def _new_phish(self, limit: int) -> dict[str, list[str]]:
        response = await self._http.get(self._settings.phish_feed_url, follow_redirects=True)
        response.raise_for_status()
        listed = response.json()["results"]
        links = confirmed_links(listed)
        fresh = few_per_domain(await self._store.new_urls(list(links), "phish"), limit)
        log.info("feed_read", listed=len(listed), confirmed=len(links), chosen=len(fresh))
        if not links:
            log.warning("feed_empty", url=self._settings.phish_feed_url)
        return {url: links[url] for url in fresh}

    async def _save_genuine(self, url: str) -> Counter[str]:
        """A homepage, plus its sign-in page and one ordinary inner page if it links to them.

        With homepages alone, a model learns "has a password box" or "has a path" means scam.
        """
        done, html, final_url = await self._save_page(url, "benign", "tranco-home")
        if html:
            for source, link in pages_to_follow(html, final_url, self._rng).items():
                done += await self._save(link, "benign", source)
        return done

    async def _save(
        self, url: str, label: str, source: str, flagged_by: list[str] | None = None
    ) -> Counter[str]:
        return (await self._save_page(url, label, source, flagged_by))[0]

    async def _save_page(
        self, url: str, label: str, source: str, flagged_by: list[str] | None = None
    ) -> tuple[Counter[str], str | None, str]:
        try:
            async with self._slots:
                listed = parse_target(url)
                now = datetime.now(UTC)
                fetched = await self._fetch(url, self._settings.fetch_budget_s)
                target = parse_target(fetched.final_url)
                # Not Google: its terms limit keeping its answers, and a model shouldn't copy it.
                facts = await self._facts.find_site(target)
        except InvalidLink:
            return Counter(skipped=1), None, url
        except Exception:  # one odd page must not lose the rest of the round
            log.exception("sample_failed", source=source)
            return Counter(failed=1), None, url

        # A "scam" link that lands on a well-known site isn't showing us the scam. It might
        # be an internet provider's block page, or the scammer sending robots to Google.
        status = fetched.status
        moved = not same_site(listed.hostname, target.hostname)
        well_known = facts.rank is not None or self._brands.owner_of(target.registrable_domain) is not None
        if label == "phish" and moved and well_known and not target.is_shared_host:
            status = "diverted"

        html = fetched.html
        page = read_page(html, fetched.final_url, self._brands) if html is not None else None
        result = judge(target, facts, page, self._brands, now)
        sample: dict[str, Any] = {
            "url": url,
            "final_url": fetched.final_url,
            "registrable_domain": target.registrable_domain,
            "label": label,
            "source": source,
            "flagged_by": flagged_by,
            "collected_at": now,
            "fetch_status": status,
            # Keep the page itself, so when we improve how we read pages we can read old ones again.
            "html_gz": gzip.compress(html.encode()) if html is not None else None,
            "page": page.to_dict() if page else None,
            "facts": facts.to_dict(),
            "signals": [s.code for s in result.signals],
            "score": result.score,
            "rules_version": RULES_VERSION,
        }
        saved = await self._store.save_sample(sample)
        outcome = f"{label}_{status}" if saved else "already_had"
        return Counter({outcome: 1}), html, fetched.final_url


def confirmed_links(rows: list[dict[str, Any]]) -> dict[str, list[str]]:
    """Links that a service other than Google has flagged too, newest first, with which ones.

    phishunt describes its own list as "suspicion, not verdict". These links become the
    answers a model learns from, so one opinion isn't enough.
    """
    confirmed: dict[str, set[str]] = {}
    for row in sorted(rows, key=lambda row: str(row.get("first_seen") or ""), reverse=True):
        link = str(row.get("url") or "")
        services = {name for name in FLAGGED_BY if row.get(f"malicious_{name}") is True}
        if services and link.startswith(("http://", "https://")):
            confirmed.setdefault(link, set()).update(services)
    return {link: sorted(services) for link, services in list(confirmed.items())[:5000]}


def few_per_domain(urls: list[str], limit: int) -> list[str]:
    seen: Counter[str] = Counter()
    chosen: list[str] = []
    for url in urls:
        try:
            domain = registrable_domain(urlsplit(url).hostname or "")
        except ValueError:
            continue
        if len(chosen) < limit and seen[domain] < MAX_PER_DOMAIN:
            seen[domain] += 1
            chosen.append(url)
    return chosen


def sample_sites(path: Path, count: int, rng: random.Random) -> list[str]:
    """Random genuine sites: as many small ones as famous ones, so "famous" isn't "safe"."""
    if not path.exists():
        return []
    bands: list[list[str]] = [[] for _ in RANK_BANDS]
    with path.open(newline="") as lines:
        for rank, domain in csv.reader(lines):
            for band, (low, high) in zip(bands, RANK_BANDS, strict=True):
                if low <= int(rank) <= high:
                    band.append(domain)
    each = max(1, count // len(bands))
    return [f"https://{d}/" for band in bands for d in rng.sample(band, min(each, len(band)))]


def pages_to_follow(html: str, page_url: str, rng: random.Random) -> dict[str, str]:
    here = urlsplit(page_url)
    sign_in: list[str] = []
    inner: list[str] = []
    for a in BeautifulSoup(html, "lxml").find_all("a", href=True):
        link = urljoin(page_url, str(a["href"])).split("#")[0]
        try:
            there = urlsplit(link)
        except ValueError:
            continue
        if there.scheme not in {"http", "https"} or not there.hostname or not here.hostname:
            continue
        if not same_site(there.hostname, here.hostname):
            continue
        if _SIGN_IN.search(a.get_text(" ")):
            sign_in.append(link)
        elif there.path.strip("/"):
            inner.append(link)
    chosen = {}
    if sign_in:
        chosen["tranco-login"] = sign_in[0]
    if inner:
        chosen["tranco-inner"] = rng.choice(inner)
    return chosen


async def main() -> None:
    settings = get_settings()
    configure_logging(settings.log_level, settings.log_json)
    store = PostgresStore.connect(settings.database_url)
    agent = {"User-Agent": f"PhishScope/{__version__} (+https://github.com/IbraCoded/phishscope)"}
    async with httpx.AsyncClient(timeout=30, headers=agent) as http:
        collector = Collector(
            http=http,
            store=store,
            facts=LiveFactFinder(http, settings),
            brands=BrandIndex.from_yaml(settings.data_dir / "brands.yaml"),
            settings=settings,
        )
        while True:
            try:
                await collector.run_once()
            except (httpx.HTTPError, ValueError, KeyError, TypeError) as exc:
                # Not reachable, or no longer in the format we expect.
                log.warning("feed_unavailable", error=type(exc).__name__)
            if "--once" in sys.argv:
                break
            await asyncio.sleep(settings.collect_every_minutes * 60)
    await store.close()


if __name__ == "__main__":
    asyncio.run(main())
