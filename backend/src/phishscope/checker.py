"""Check one link, start to finish. The website and the Telegram bot both use this."""

import asyncio
import hashlib
import hmac
import uuid
from collections.abc import AsyncIterator, Awaitable, Callable
from contextlib import asynccontextmanager
from datetime import UTC, datetime, timedelta

import httpx
import structlog
from pydantic import BaseModel

from phishscope import __version__
from phishscope.advisory import Credit, describe
from phishscope.config import Settings
from phishscope.detection.brands import BrandIndex
from phishscope.detection.hosts import InvalidLink, Target, find_link, parse_target
from phishscope.detection.page import Page, read_page
from phishscope.lookups.facts import Facts, GoogleAnswer
from phishscope.lookups.gather import FactFinder, LiveFactFinder
from phishscope.lookups.recent import RecentAnswers, link_key
from phishscope.net.fetch import Fetched, fetch_page
from phishscope.scoring import RULES_VERSION, Level, Result, judge
from phishscope.store import CheckRecord, PostgresStore, Store

log = structlog.get_logger(__name__)

Fetch = Callable[[str, float], Awaitable[Fetched]]


class Verdict(BaseModel):
    check_id: uuid.UUID
    host: str  # the site the verdict is about
    leads_to: str | None  # where the link ends up, when that's a different site
    level: Level
    headline: str
    reasons: list[str]
    credit: Credit | None  # only when Google lists the link. Belongs to the first reason
    advice: str
    caution: str | None  # goes with every warning


class Checker:
    def __init__(
        self,
        *,
        brands: BrandIndex,
        facts: FactFinder,
        store: Store,
        settings: Settings,
        fetch: Fetch = fetch_page,
        clock: Callable[[], datetime] = lambda: datetime.now(UTC),
    ) -> None:
        self._brands = brands
        self._facts = facts
        self._store = store
        self._settings = settings
        self._fetch = fetch
        self._clock = clock
        self._google_answers = RecentAnswers(clock)

    async def check(self, text: str, *, source: str, visitor: str | None = None) -> Verdict:
        first = parse_target(find_link(text))
        now = self._clock()

        # Opening the page and looking up the domain don't depend on each other.
        fetched, first_facts = await asyncio.gather(
            self._fetch(first.url, self._settings.fetch_budget_s), self._facts_for(first, now)
        )
        last = _target_or(first, fetched.final_url)
        page = read_page(fetched.html, fetched.final_url, self._brands) if fetched.html is not None else None

        last_facts = first_facts
        if last.hostname != first.hostname:
            last_facts = await self._facts_for(last, now)
        elif not first_facts.blocklisted and link_key(last) != link_key(first):
            # Everything else is about the whole site or the page we read. Google's answer is
            # about one exact link, so ask about the page people land on too.
            last_facts = (await self._ask_google(last)).add_to(first_facts)

        about, about_facts, result = self._worse_end(first, first_facts, last, last_facts, page, now)
        credit = None
        if about_facts.blocklisted:
            credit = Credit(learn_more=describe(about_facts.google_threats).learn_more)
        verdict = _verdict(about, first, last, result, page, first_facts, credit)

        # What we keep must not show what Google said, so judge again as if we hadn't asked.
        unasked = GoogleAnswer()
        host, _, own = self._worse_end(
            first, unasked.add_to(first_facts), last, unasked.add_to(last_facts), page, now
        )
        await self._store.save_check(
            CheckRecord(
                id=verdict.check_id,
                source=source,
                visitor=self._visitor_hash(visitor),
                host=host.hostname,
                level=own.level,
                score=own.score,
                signals=[s.code for s in own.signals],
                rules_version=RULES_VERSION,
            )
        )
        log.info("checked", host=host.hostname, level=int(own.level), source=source)
        return verdict

    def _worse_end(
        self,
        first: Target,
        first_facts: Facts,
        last: Target,
        last_facts: Facts,
        page: Page | None,
        now: datetime,
    ) -> tuple[Target, Facts, Result]:
        """Judge where the link starts and where it ends, and keep the worse. Scam sites often send
        anything that looks like a robot to google.com, and that mustn't make them look fine."""
        end = judge(last, last_facts, page, self._brands, now)
        if last.hostname != first.hostname:
            start = judge(first, first_facts, None, self._brands, now)
            if start.score > end.score:
                return first, first_facts, start
        return last, last_facts, end

    async def _facts_for(self, target: Target, now: datetime) -> Facts:
        site, google = await asyncio.gather(self._site_facts(target, now), self._ask_google(target))
        return google.add_to(site)

    async def _site_facts(self, target: Target, now: datetime) -> Facts:
        if cached := await self._store.cached_facts(target.hostname, now):
            return cached
        facts = await self._facts.find_site(target)
        await self._store.cache_facts(target.hostname, facts, _keep_for(facts, now), now)
        return facts

    async def _ask_google(self, target: Target) -> GoogleAnswer:
        if recent := self._google_answers.get(target):
            return recent
        asked_at = self._clock()
        answer = await self._facts.ask_google(target)
        self._google_answers.save(target, answer, asked_at)
        return answer

    def _visitor_hash(self, visitor: str | None) -> str | None:
        """Lets us count people without being able to say who they are."""
        if visitor is None:
            return None
        salt = self._settings.visitor_salt.get_secret_value().encode()
        return hmac.new(salt, visitor.encode(), hashlib.sha256).hexdigest()


def _keep_for(facts: Facts, now: datetime) -> timedelta:
    if facts.failed:
        return timedelta(minutes=5)  # try again soon
    age = facts.age_days(now)
    if facts.resolves is False or age is None or age < 30:
        return timedelta(hours=1)  # new sites change quickly
    return timedelta(hours=12)


def _target_or(fallback: Target, url: str) -> Target:
    try:
        return parse_target(url)
    except InvalidLink:
        return fallback


_HEADLINES = {
    Level.DANGER: "This looks like a scam",
    Level.CAREFUL: "Be very careful with this link",
    Level.NOTICE: "Something here is worth a second look",
    Level.NONE: "We found no warning signs",
}
_CAUTION = "We can be wrong, and sometimes warn about honest sites."
_ADVICE = {
    Level.DANGER: "Don't open it, and don't enter anything. If you already have, call your bank now.",
    Level.CAREFUL: "Don't enter passwords, card details or codes. Open the company's own app or website instead.",
    Level.NOTICE: "Make sure you know who sent it before you enter anything.",
    Level.NONE: "That isn't a promise that it's safe. If a message rushed you, contact the company yourself.",
}


def _verdict(
    about: Target,
    first: Target,
    last: Target,
    result: Result,
    page: Page | None,
    facts: Facts,
    credit: Credit | None,
) -> Verdict:
    headline, advice = _HEADLINES[result.level], _ADVICE[result.level]
    if credit:
        headline = "This link may be dangerous"  # Google asks us not to sound certain
    reasons = [s.message for s in result.signals[:4]] if result.level else []
    if page is None or page.needs_scripts:
        if facts.resolves is False:
            reasons.append("The site doesn't exist, or has already been taken down.")
        else:
            reasons.append("We couldn't read the page, so we could only check the address.")
        if result.level is Level.NONE:
            headline = "We couldn't check this properly"
            advice = "Treat it with care, and don't enter anything unless you're sure who sent it."
    return Verdict(
        check_id=uuid.uuid4(),
        host=about.unicode_hostname,
        leads_to=last.unicode_hostname if last.hostname != first.hostname else None,
        level=result.level,
        headline=headline,
        reasons=reasons,
        credit=credit,
        advice=advice,
        caution=_CAUTION if result.level else None,
    )


@asynccontextmanager
async def open_checker(settings: Settings) -> AsyncIterator[tuple[Checker, PostgresStore]]:
    """Build the real thing. The website and the bot each call this once, at startup."""
    store = PostgresStore.connect(settings.database_url)
    agent = {"User-Agent": f"PhishScope/{__version__} (+https://github.com/IbraCoded/phishscope)"}
    async with httpx.AsyncClient(timeout=settings.lookup_budget_s, headers=agent) as http:
        try:
            yield (
                Checker(
                    brands=BrandIndex.from_yaml(settings.data_dir / "brands.yaml"),
                    facts=LiveFactFinder(http, settings),
                    store=store,
                    settings=settings,
                ),
                store,
            )
        finally:
            await store.close()
