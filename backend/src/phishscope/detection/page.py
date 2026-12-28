"""What a page says and asks for."""

import re
from dataclasses import asdict, dataclass, field
from typing import Any
from urllib.parse import urljoin, urlsplit

from bs4 import BeautifulSoup, Tag
from bs4.element import Comment, NavigableString

from phishscope.detection.brands import BrandIndex
from phishscope.detection.hosts import InvalidLink, same_site, to_ascii

URGENT_PHRASES = (
    "verify your account",
    "account has been suspended",
    "account will be suspended",
    "account will be restricted",
    "unusual activity",
    "confirm your identity",
    "update your payment",
    "payment was declined",
    "within 24 hours",
    "unlock your account",
    "failed delivery",
    "unable to deliver",
    "redelivery fee",
    "outstanding fine",
    "unpaid fine",
    "traffic offence",
    "claim your refund",
)
# Looked for in an input's name, id, placeholder and similar.
_ASKS = {
    "card": re.compile(r"card.?(num|no\b)|cc.?num|\bcvv|\bcvc|expiry", re.I),
    "card_pin": re.compile(r"\b(atm|card)[\s_-]*pin\b", re.I),
    "one_time_code": re.compile(r"\botp\b|one[\s_-]?time[\s_-]?(code|pass)", re.I),
    "bvn": re.compile(r"\bbvn\b|bank verification number", re.I),
}
_SPACE = re.compile(r"\s+")
_HIDDEN = {"script", "style", "noscript", "template"}


@dataclass(slots=True)
class Page:
    title: str = ""
    asks_for: list[str] = field(default_factory=list)  # password, card, card_pin, bvn...
    claims: str | None = None  # the brand this page presents itself as
    mentions: list[str] = field(default_factory=list)  # every brand named anywhere
    urgent_phrases: int = 0
    form_posts_to: str | None = None  # another site that receives what you type
    needs_scripts: bool = False  # almost empty until JavaScript runs, so we saw nothing

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def read_page(html: str, url: str, brands: BrandIndex) -> Page:
    soup = BeautifulSoup(html, "lxml")
    title = _tidy(soup.title.get_text()) if soup.title else ""
    text = visible_text(soup)
    headings = [title, *(_tidy(h.get_text(" ")) for h in soup.find_all("h1", limit=3))]
    return Page(
        title=title[:200],
        asks_for=_asks_for(soup),
        claims=next((c for h in headings if (c := brands.claimed_by(h))), None),
        mentions=brands.mentioned_in(f"{title} {text}"),
        urgent_phrases=sum(phrase in text.lower() for phrase in URGENT_PHRASES),
        form_posts_to=_form_posts_to(soup, url),
        needs_scripts=len(text) < 80 and not soup.find("input") and bool(soup.find("script")),
    )


def visible_text(soup: BeautifulSoup) -> str:
    pieces = (
        str(node)
        for node in (soup.body or soup).find_all(string=True)
        if isinstance(node, NavigableString)
        and not isinstance(node, Comment)
        and not any(parent.name in _HIDDEN for parent in node.parents)
    )
    return _tidy(" ".join(pieces))


def _asks_for(soup: BeautifulSoup) -> list[str]:
    found: set[str] = set()
    for box in soup.find_all("input"):
        if _attr(box, "type").lower() == "hidden":
            continue
        if _attr(box, "type").lower() == "password":
            found.add("password")
        if _attr(box, "autocomplete").lower().startswith("cc-"):
            found.add("card")
        words = " ".join(_attr(box, a) for a in ("name", "id", "placeholder", "aria-label"))
        found |= {what for what, pattern in _ASKS.items() if pattern.search(words)}
    return sorted(found)


def _form_posts_to(soup: BeautifulSoup, url: str) -> str | None:
    here = _host(url)
    for form in soup.find_all("form"):
        there = _host(urljoin(url, _attr(form, "action").strip()))
        if here and there and not same_site(here, there):
            return there
    return None


def _host(url: str) -> str | None:
    try:
        parts = urlsplit(url)
        return to_ascii(parts.hostname) if parts.scheme in {"http", "https"} and parts.hostname else None
    except (ValueError, InvalidLink):
        return None


def _attr(tag: Tag, name: str) -> str:
    value = tag.get(name)
    return " ".join(value) if isinstance(value, list) else str(value or "")


def _tidy(text: str) -> str:
    return _SPACE.sub(" ", text).strip()
