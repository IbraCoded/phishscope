"""Evidence in, verdict out.

Rules turn evidence into *signals*: single findings a person can read, each with a
weight. The weights combine into a score, and the score picks a level.
"""

import math
from dataclasses import dataclass
from datetime import datetime
from enum import IntEnum

from phishscope.advisory import describe
from phishscope.detection.brands import BrandIndex
from phishscope.detection.hosts import Target
from phishscope.detection.lookalike import Kind, Lookalike, fakes_government, find_lookalike
from phishscope.detection.page import Page
from phishscope.lookups.facts import Facts

RULES_VERSION = "rules-2"  # bump this whenever a rule or weight changes


class Level(IntEnum):
    NONE = 0
    NOTICE = 1
    CAREFUL = 2
    DANGER = 3


THRESHOLDS = ((0.8, Level.DANGER), (0.5, Level.CAREFUL), (0.25, Level.NOTICE))

# Endings that are very cheap to register in bulk. Plenty of honest sites use them too,
# so this only nudges a score that something else has already raised.
CHEAP_ENDINGS = frozenset("top xyz cam click cc icu shop online site live buzz sbs cfd vip".split())


@dataclass(frozen=True, slots=True)
class Signal:
    code: str
    weight: float  # roughly: how likely is a scam, if this were all we knew?
    message: str  # shown to people, so plain English


@dataclass(frozen=True, slots=True)
class Evidence:
    target: Target
    now: datetime
    lookalike: Lookalike | None
    facts: Facts
    page: Page | None  # None when we couldn't open it
    is_official: bool  # a protected brand's own site, where it may say who it is


@dataclass(frozen=True, slots=True)
class Result:
    score: float
    level: Level
    signals: list[Signal]  # strongest first


def judge(target: Target, facts: Facts, page: Page | None, brands: BrandIndex, now: datetime) -> Result:
    """The one way to score a site. The checker and the collector both use it, so the
    scores we save for training follow the same rules. The collector leaves Google out."""
    # Google owns sites.google.com, but anyone can publish there, so it isn't "official".
    is_official = not target.is_shared_host and brands.owner_of(target.registrable_domain) is not None
    return _evaluate(Evidence(target, now, find_lookalike(target, brands), facts, page, is_official))


def _evaluate(e: Evidence) -> Result:
    signals = sorted([*_address(e), *_page(e), *_outside(e)], key=lambda s: -s.weight)
    if e.facts.blocklisted:
        return Result(1.0, Level.DANGER, signals)
    score = combine([s.weight for s in signals])
    # Big, long-lived sites are rarely scams. This never excuses an imitation.
    if e.facts.rank is not None and e.lookalike is None:
        score *= 0.5
    level = next((level for limit, level in THRESHOLDS if score >= limit), Level.NONE)
    return Result(round(score, 3), level, signals)


def combine(weights: list[float]) -> float:
    """The chance that at least one warning is right, if they were independent.

    Three 0.3 warnings give 0.66: evidence adds up, but never past certainty.
    """
    return 1 - math.prod(1 - w for w in weights)


def _address(e: Evidence) -> list[Signal]:
    t, out = e.target, []
    if e.lookalike:
        brand, site = e.lookalike.brand, t.registrable_domain
        weight, message = {
            Kind.HOMOGLYPH: (0.6, f"The address uses look-alike characters to imitate {brand}."),
            Kind.SUBDOMAIN: (0.5, f"The address mentions {brand}, but really belongs to {site}."),
            Kind.TYPO: (0.45, f"The address is a misspelling of {brand}."),
            Kind.ADDED_WORDS: (
                0.45,
                f"The address uses {brand}'s name, but {site} isn't one we know they own.",
            ),
            Kind.WRONG_END: (0.3, f"The address uses {brand}'s name, but {site} isn't one we know they own."),
        }[e.lookalike.kind]
        out.append(Signal(f"lookalike_{e.lookalike.kind}", weight, message))
    elif "xn--" in t.hostname:
        out.append(
            Signal("foreign_letters", 0.1, f"The address contains unusual letters ({t.unicode_hostname}).")
        )
    if fakes_government(t):
        out.append(
            Signal("fake_government", 0.4, "The address says “gov” but isn't a real government address.")
        )
    if t.is_ip:
        out.append(Signal("ip_address", 0.35, "The link is a string of numbers instead of a site name."))
    if t.suffix in CHEAP_ENDINGS:
        out.append(
            Signal(
                "cheap_ending", 0.1, f"Addresses ending in .{t.suffix} are cheap and often used for scams."
            )
        )
    return out


def _page(e: Evidence) -> list[Signal]:
    page, t = e.page, e.target
    if page is None:
        return []
    out = []
    asks = {"password", "card"} & set(page.asks_for)
    secrets = {"card_pin", "bvn", "one_time_code"} & set(page.asks_for)

    if page.claims and not e.is_official:
        # The page says it *is* the brand, on an address the brand doesn't own.
        weight = 0.6 if asks or secrets else 0.35
        out.append(
            Signal(
                "claims_brand",
                weight,
                f"The page presents itself as {page.claims}, but the address isn't theirs.",
            )
        )
    elif page.mentions and (asks or secrets) and _has_suspicious_home(e):
        # A mention alone means nothing: "Sign in with Google" and "Pay with PayPal" are
        # everywhere. It only counts on a site that's already questionable.
        out.append(
            Signal("mentions_brand", 0.3, f"The page asks for private details and names {_named(e, page)}.")
        )
    if "card_pin" in secrets:
        out.append(Signal("asks_card_pin", 0.5, "The page asks for your card PIN. Real websites never do."))
    if "bvn" in secrets and e.facts.rank is None:
        out.append(Signal("asks_bvn", 0.25, "The page asks for your BVN."))
    if (asks or secrets) and t.is_shared_host:
        out.append(
            Signal(
                "form_on_shared_host",
                0.3,
                "The page asks for private details on a service where anyone can make a page.",
            )
        )
    if (asks or secrets) and t.scheme == "http":
        out.append(Signal("not_encrypted", 0.3, "The page asks for private details without encryption."))
    if (asks or secrets) and page.form_posts_to:
        out.append(
            Signal("sends_elsewhere", 0.15, f"What you type is sent to another site ({page.form_posts_to}).")
        )
    if page.urgent_phrases >= 2:
        out.append(Signal("pressure", 0.15, "The page uses wording that rushes you."))
    return out


def _outside(e: Evidence) -> list[Signal]:
    if e.facts.blocklisted:
        return [Signal("blocklisted", 1.0, describe(e.facts.google_threats).message)]
    if e.target.is_shared_host:
        return []
    age = e.facts.age_days(e.now)
    if age is not None and age < 7:
        return [Signal("days_old", 0.4, f"This web address was only registered {_ago(age)}.")]
    if age is not None and age < 30:
        return [Signal("weeks_old", 0.25, f"This web address was only registered {_ago(age)}.")]
    cert_age = e.facts.cert_age_days(e.now)
    if age is None and cert_age is not None and cert_age < 3:
        return [Signal("new_certificate", 0.1, "The site's security certificate is only days old.")]
    return []


def _has_suspicious_home(e: Evidence) -> bool:
    age = e.facts.age_days(e.now)
    return e.lookalike is not None or e.target.is_shared_host or (age is not None and age < 30)


def _named(e: Evidence, page: Page) -> str:
    """The brand the address imitates if there is one. Otherwise we can't tell which of
    the brands on the page is being faked, so we don't pretend to."""
    if e.lookalike:
        return e.lookalike.brand
    return " and ".join(page.mentions) if len(page.mentions) < 3 else "several well-known companies"


def _ago(days: float) -> str:
    whole = int(days)
    return {0: "today", 1: "yesterday"}.get(whole, f"{whole} days ago")
