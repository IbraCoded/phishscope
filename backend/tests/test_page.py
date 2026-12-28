import pytest

from phishscope.detection.brands import BrandIndex
from phishscope.detection.page import Page, read_page

URL = "https://shop.example.com/account"


def read(brands: BrandIndex, html: str) -> Page:
    return read_page(html, URL, brands)


@pytest.mark.parametrize(
    ("heading", "claims"),
    [
        ("Log in to your PayPal account", "PayPal"),
        ("Sign in - Google Accounts", "Google"),
        ("GTBank Internet Banking", "GTBank"),
        ("Federal Road Safety Corps | Official Portal", "FRSC"),
        ("Sign in with Google", None),
        ("Pay with PayPal", None),
        ("PayPal vs Wise: 2026 review", None),
        ("Bob's Garden Centre", None),
    ],
)
def test_claiming_a_brand_is_not_the_same_as_mentioning_it(
    brands: BrandIndex, heading: str, claims: str | None
) -> None:
    assert read(brands, f"<title>{heading}</title><p>Hello</p>").claims == claims


@pytest.mark.parametrize(
    ("box", "asks_for"),
    [
        ('<input type="PassWord">', ["password"]),
        ('<input autocomplete="cc-number">', ["card"]),
        ('<input placeholder="Enter card PIN">', ["card_pin"]),
        ('<input name="bvn">', ["bvn"]),
        ('<input placeholder="Enter OTP">', ["one_time_code"]),
        ('<input name="postcode">', []),
        ('<input name="shipping">', []),
        ('<input type="hidden" name="card_number">', []),
    ],
)
def test_what_a_page_asks_for(brands: BrandIndex, box: str, asks_for: list[str]) -> None:
    assert read(brands, box).asks_for == asks_for


def test_only_forms_that_leave_the_site_are_reported(brands: BrandIndex) -> None:
    assert read(brands, '<form action="https://auth.example.com/x">').form_posts_to is None
    assert read(brands, '<form action="/login">').form_posts_to is None
    assert read(brands, '<form action="https://bad.example.net/p">').form_posts_to == "bad.example.net"


def test_hidden_text_does_not_count(brands: BrandIndex) -> None:
    page = read(brands, "<body><script>PayPal unusual activity</script><!-- PayPal --><p>Hi</p></body>")
    assert (page.mentions, page.urgent_phrases) == ([], 0)


def test_a_page_that_needs_scripts_is_recognised(brands: BrandIndex) -> None:
    assert read(brands, '<div id="root"></div><script src="/app.js"></script>').needs_scripts
    assert not read(brands, "<h1>Shop</h1><p>" + "words " * 30 + "</p>").needs_scripts
