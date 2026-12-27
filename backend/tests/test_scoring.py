import pytest

from phishscope.detection.brands import BrandIndex
from phishscope.detection.hosts import parse_target
from phishscope.detection.page import Page
from phishscope.lookups.facts import Facts
from phishscope.scoring import Level, Result, combine, judge

from .conftest import NOW


def score(brands: BrandIndex, url: str, facts: Facts | None = None, page: Page | None = None) -> Result:
    return judge(parse_target(url), facts or Facts(), page, brands, NOW)


def test_evidence_adds_up_but_never_reaches_certainty() -> None:
    assert combine([]) == 0
    assert combine([0.3, 0.3, 0.3]) == pytest.approx(0.657)
    assert combine([0.5] * 20) < 1


def test_popularity_never_excuses_an_imitation(brands: BrandIndex) -> None:
    plain = score(brands, "https://paypal-login.com/")
    popular = score(brands, "https://paypal-login.com/", Facts(rank=500))
    assert popular.score == plain.score


def test_popularity_never_excuses_a_blocklisted_site(brands: BrandIndex) -> None:
    result = score(brands, "https://famous.com/", Facts(rank=1, blocklisted=True))
    assert (result.level, result.score) == (Level.DANGER, 1.0)


def test_knowing_nothing_is_not_evidence(brands: BrandIndex) -> None:
    result = score(brands, "https://example.com/", Facts(failed=("dns", "registration")))
    assert (result.level, result.signals) == (Level.NONE, [])


def test_reasons_come_strongest_first(brands: BrandIndex) -> None:
    page = Page(asks_for=["password"], claims="PayPal", urgent_phrases=3)
    weights = [s.weight for s in score(brands, "http://paypa1.top/", page=page).signals]
    assert weights == sorted(weights, reverse=True) and len(weights) >= 4


def test_only_the_real_brand_may_say_it_is_the_brand(brands: BrandIndex) -> None:
    page = Page(asks_for=["password"], claims="PayPal")
    assert score(brands, "https://www.paypal.com/", page=page).signals == []
    assert score(brands, "https://old-church.org/", page=page).level is Level.CAREFUL
    # Google owns the address, but anyone can publish there.
    google = Page(asks_for=["password"], claims="Google")
    assert score(brands, "https://sites.google.com/view/x", page=google).level >= Level.CAREFUL


@pytest.mark.parametrize("asks_for", ["password", "card", "card_pin", "bvn", "one_time_code"])
def test_every_private_detail_deserves_a_safe_journey(brands: BrandIndex, asks_for: str) -> None:
    page = Page(asks_for=[asks_for], form_posts_to="elsewhere.net")
    codes = {s.code for s in score(brands, "http://example.com/", page=page).signals}
    assert {"not_encrypted", "sends_elsewhere"} <= codes


def test_the_right_brand_is_named(brands: BrandIndex) -> None:
    page = Page(asks_for=["password"], mentions=["Amazon", "PayPal"])
    new = Facts(registered_at=NOW)

    def message(url: str) -> str:
        return next(s.message for s in score(brands, url, new, page).signals if s.code == "mentions_brand")

    assert "names Amazon and PayPal" in message("https://sketchy.com/")  # we can't tell which
    assert "names PayPal" in message("https://paypal-login.com/")  # the address tells us
