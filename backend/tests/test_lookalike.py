import pytest

from phishscope.detection.brands import BrandIndex
from phishscope.detection.hosts import parse_target
from phishscope.detection.lookalike import Kind, edits, fakes_government, find_lookalike


@pytest.mark.parametrize(
    ("host", "brand", "kind"),
    [
        ("paypa1.com", "PayPal", Kind.HOMOGLYPH),
        ("pаypal.com", "PayPal", Kind.HOMOGLYPH),  # Cyrillic а
        ("rnicrosoft.com", "Microsoft", Kind.HOMOGLYPH),
        ("gooogle.com", "Google", Kind.TYPO),
        ("payapl.com", "PayPal", Kind.TYPO),
        ("palmpey.com", "PalmPay", Kind.TYPO),
        ("paypal.com.account-check.xyz", "PayPal", Kind.SUBDOMAIN),
        ("paypal-secure-login.com", "PayPal", Kind.ADDED_WORDS),
        ("paypa1-refund.com", "PayPal", Kind.ADDED_WORDS),
        ("hmrc-tax-refund.com", "HMRC", Kind.ADDED_WORDS),
        ("nationwide-login.com", "Nationwide", Kind.ADDED_WORDS),
        ("gtbank-verify.com", "GTBank", Kind.ADDED_WORDS),
        ("frscgov.top", "FRSC", Kind.ADDED_WORDS),  # a real one, September 2026
        ("paypal.support", "PayPal", Kind.WRONG_END),
        ("ledger-live-support.com", "Ledger", Kind.ADDED_WORDS),
    ],
)
def test_imitations_are_caught(brands: BrandIndex, host: str, brand: str, kind: Kind) -> None:
    match = find_lookalike(parse_target(f"https://{host}/"), brands)
    assert match is not None
    assert (match.brand, match.kind) == (brand, kind)


@pytest.mark.parametrize(
    "host",
    [
        "www.paypal.com",
        "www.google.com.ng",  # a real country site
        "www.amazon.it",
        "refund.hmrc.gov.uk",
        "www.frsc.gov.ng",
        "something-cloud.com",  # one slip from "icloud"
        "smith-finance.co.uk",  # one slip from "binance"
        "finance.com",
        "cloud.com",
        "applebees.com",
        "pineapple.com",
        "www.nationwide.com",  # an American insurer
        "www.halifax.ca",  # a city in Canada
        "outlookindia.com",  # a magazine
        "kuda.org",
        "mtn-bikes.com",
        "paypal-developers-meetup.org",
        "howgov.com",
        "ledger.ibracoded.dev",  # an accounting ledger
        "general-ledger-books.com",
    ],
)
def test_honest_sites_are_left_alone(brands: BrandIndex, host: str) -> None:
    assert find_lookalike(parse_target(f"https://{host}/"), brands) is None


def test_a_swap_of_neighbours_counts_as_one_slip() -> None:
    assert edits("payapl", "paypal") == 1
    assert edits("paypal", "paypal") == 0


@pytest.mark.parametrize(
    ("host", "fake"),
    [
        ("frsac-govt.cc", True),  # another real one
        ("hmrc.gov.uk-refund.com", True),
        ("www.frsc.gov.ng", False),
        ("www.gov.uk", False),
        ("governance-institute.org", False),
    ],
)
def test_fake_government_addresses(host: str, fake: bool) -> None:
    assert fakes_government(parse_target(f"https://{host}/")) is fake
