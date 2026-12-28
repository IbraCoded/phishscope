"""The brands we protect, loaded from data/brands.yaml."""

import re
from collections.abc import Iterable
from dataclasses import dataclass
from pathlib import Path

import yaml

# Words a page title can contain and still be saying nothing except "I am this brand".
_FILLER = frozenset(
    "log login logon in sign signin on to into your my the a and of for welcome official "
    "website site web home homepage page portal online internet mobile banking bank plc ltd "
    "limited inc uk nigeria ng account accounts secure security verify verification confirm "
    "payment customer user id password please enter".split()
)


@dataclass(frozen=True, slots=True)
class Brand:
    name: str
    labels: tuple[str, ...]  # what scammers imitate in an address
    domains: frozenset[str]  # what the brand really owns
    trusted_suffixes: tuple[str, ...]  # e.g. gov.uk: everything under it is genuine
    keywords: tuple[str, ...]  # what names the brand on a page
    common_labels: frozenset[str]  # labels that are also ordinary words


class BrandIndex:
    def __init__(self, brands: Iterable[Brand], not_typos: Iterable[str] = ()) -> None:
        self.brands = tuple(brands)
        self.not_typos = frozenset(not_typos)
        self._by_domain = {d: b for b in self.brands for d in b.domains}
        self._by_keyword = {k: b for b in self.brands for k in b.keywords}
        longest_first = sorted(self._by_keyword, key=len, reverse=True)
        self._keywords = re.compile(r"\b(" + "|".join(map(re.escape, longest_first)) + r")\b")

    @classmethod
    def from_yaml(cls, path: Path) -> "BrandIndex":
        raw = yaml.safe_load(path.read_text(encoding="utf-8"))
        return cls(
            (
                Brand(
                    name=b["name"],
                    labels=tuple(b["labels"]),
                    domains=frozenset(b["domains"]),
                    trusted_suffixes=tuple(b.get("trusted_suffixes", ())),
                    keywords=tuple(b["keywords"]),
                    common_labels=frozenset(b.get("common_labels", ())),
                )
                for b in raw["brands"]
            ),
            raw.get("not_typos", ()),
        )

    def owner_of(self, registrable_domain: str) -> Brand | None:
        if brand := self._by_domain.get(registrable_domain):
            return brand
        for brand in self.brands:
            for suffix in brand.trusted_suffixes:
                if registrable_domain == suffix or registrable_domain.endswith("." + suffix):
                    return brand
        return None

    def mentioned_in(self, text: str) -> list[str]:
        """Brands named anywhere in the text."""
        return sorted({self._by_keyword[m].name for m in self._keywords.findall(text.lower())})

    def claimed_by(self, heading: str) -> str | None:
        """The brand a title or main heading claims to *be*, if any.

        "Log in to PayPal" says nothing except PayPal, so it's a claim. "Pay with PayPal"
        and "PayPal vs Wise: 2026 review" contain other words, so they're only mentions.
        """
        text = heading.lower()
        found = {self._by_keyword[m].name for m in self._keywords.findall(text)}
        if len(found) != 1:
            return None
        rest = re.findall(r"[^\W_]+", self._keywords.sub(" ", text))
        return found.pop() if all(word in _FILLER for word in rest) else None
