"""Is this address pretending to belong to a brand we protect?

homoglyph   paypa1.com, rnicrosoft.com       looks the same, isn't the same
typo        gooogle.com, santandr.co.uk      one or two slips away
subdomain   paypal.com.account-check.xyz     the real owner is account-check.xyz
added_words paypal-login.com, frscgov.top    the brand plus words that sound official
wrong_end   paypal.support                   right name, but not an address they own
"""

import re
from dataclasses import dataclass
from enum import StrEnum

from phishscope.detection.brands import Brand, BrandIndex
from phishscope.detection.confusables import skeleton
from phishscope.detection.hosts import Target

MIN_TYPO_LABEL = 6  # "apple" is one slip from "ample" and "apply", so short names skip this
_SPLIT = re.compile(r"[-_.]+")

# Words scammers add to a brand's name to sound official or urgent.
BAIT = frozenset(
    "login logon signin secure security verify verification account accounts update support help "
    "helpdesk service services online web app official refund refunds claim reward rewards bonus "
    "promo giveaway gift prize delivery redelivery parcel package track tracking customs fee fees "
    "fine fines payment payments pay billing invoice alert notice unlock reset recover wallet "
    "bank banking ibank gov govt ng uk id tax portal".split()
)


class Kind(StrEnum):
    HOMOGLYPH = "homoglyph"
    SUBDOMAIN = "subdomain"
    TYPO = "typo"
    ADDED_WORDS = "added_words"
    WRONG_END = "wrong_end"


_STRONGEST_FIRST = list(Kind)


@dataclass(frozen=True, slots=True)
class Lookalike:
    brand: str
    kind: Kind


def find_lookalike(target: Target, index: BrandIndex) -> Lookalike | None:
    if target.is_ip or index.owner_of(target.registrable_domain):
        return None
    found = [
        Lookalike(brand.name, kind)
        for brand in index.brands
        for label in brand.labels
        if (kind := _match(target, brand, label, index.not_typos))
    ]
    return min(found, key=lambda m: _STRONGEST_FIRST.index(m.kind), default=None)


def _match(target: Target, brand: Brand, name: str, not_typos: frozenset[str]) -> Kind | None:
    label, shown = target.label, target.unicode_label
    is_common_word = name in brand.common_labels
    shape = skeleton(name)

    if shown != name and skeleton(shown) == shape:
        return Kind.HOMOGLYPH

    if label == name:
        # nationwide.com belongs to an American insurer. A name that's also an ordinary
        # word proves nothing by itself.
        return None if is_common_word else Kind.WRONG_END

    if not is_common_word and shape in map(skeleton, _SPLIT.split(target.subdomain)):
        return Kind.SUBDOMAIN

    if len(name) >= MIN_TYPO_LABEL and not is_common_word and label not in not_typos:
        slips = min(edits(label, name), edits(skeleton(shown), shape))
        allowed = 1 if len(name) < 9 else 2
        if 0 < slips <= allowed:
            return Kind.TYPO

    # paypal-login, secure-paypal, paypa1-refund: the brand is one of the words, and at
    # least one of the others is bait. "paypal-developers-meetup" is left alone.
    words = _SPLIT.split(shown)
    if len(words) > 1 and shape in map(skeleton, words):
        others = [w for w in words if skeleton(w) != shape]
        if any(_is_bait(w) for w in others):
            return Kind.ADDED_WORDS

    # frscgov, paypallogin, securepaypal: the same trick without a hyphen.
    if label.startswith(name) and _is_bait(label.removeprefix(name)):
        return Kind.ADDED_WORDS
    if label.endswith(name) and _is_bait(label.removesuffix(name)):
        return Kind.ADDED_WORDS
    return None


def _is_bait(text: str) -> bool:
    """True when text is made only of bait words: "gov", "govng", "loginsecure", "2026"."""
    text = text.strip("-_.")
    if not text or text.isdigit():
        return True
    return any(text.startswith(word) and _is_bait(text[len(word) :]) for word in BAIT)


def edits(a: str, b: str) -> int:
    """How many slips separate two words, counting a swap of neighbours ("payapl") as one."""
    if abs(len(a) - len(b)) > 2:
        return 3  # already further than we care about, so skip the work
    d = [[i + j if i * j == 0 else 0 for j in range(len(b) + 1)] for i in range(len(a) + 1)]
    for i in range(1, len(a) + 1):
        for j in range(1, len(b) + 1):
            cost = a[i - 1] != b[j - 1]
            d[i][j] = min(d[i - 1][j] + 1, d[i][j - 1] + 1, d[i - 1][j - 1] + cost)
            if i > 1 and j > 1 and a[i - 1] == b[j - 2] and a[i - 2] == b[j - 1]:
                d[i][j] = min(d[i][j], d[i - 2][j - 2] + 1)
    return d[-1][-1]


def fakes_government(target: Target) -> bool:
    """frsac-govt.cc, hmrc.gov.uk-refund.com: says "gov" but doesn't end in a real gov suffix."""
    if target.is_ip or "gov" in target.suffix.split("."):
        return False
    words = _SPLIT.split(f"{target.subdomain}.{target.label}")
    return any(w in {"gov", "govt", "govuk", "govng"} for w in words)
