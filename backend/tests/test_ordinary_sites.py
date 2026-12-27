"""Honest pages that must stay quiet.

This is the most important test file in the project. A tool that warns about everything
teaches people to ignore it. Every time PhishScope is wrong about an honest site, add
that page here first, watch the test fail, and only then change a rule.
"""

import pytest

from phishscope.checker import Checker
from phishscope.scoring import Level

from .conftest import FakeInternet, facts

LOGIN = '<input name="email"><input type="password"><button>Log in</button>'
GOOGLE = '<script src="https://accounts.google.com/gsi/client"></script><button>Sign in with Google</button>'

ORDINARY = {
    "a small site's login": ("https://smallsite.co.uk/login", f"<title>Smallsite</title>{LOGIN}"),
    "sign in with Google": ("https://smallsite.co.uk/in", f"<title>Smallsite</title>{LOGIN}{GOOGLE}"),
    "a startup on .io": ("https://startup.io/login", f"<title>Startup</title>{LOGIN}{GOOGLE}"),
    "a shop's checkout": (
        "https://bobsgarden.co.uk/pay",
        "<title>Checkout</title><p>Pay by card or PayPal. Sent by Royal Mail or DPD.</p>"
        '<input autocomplete="cc-number"><input name="cvv">',
    ),
    "social links in the footer": (
        "https://bakery.com.ng/login",
        f"<title>Bakery</title>{LOGIN}<footer>Facebook Instagram WhatsApp LinkedIn</footer>",
    ),
    "a login handled by another company": (
        "https://club.org.uk/login",
        f'<title>Club</title><form action="https://auth.example.net/login">{LOGIN}</form>',
    ),
    "the real PayPal": (
        "https://www.paypal.com/signin",
        f"<title>Log in to your PayPal account</title>{LOGIN}",
    ),
    "the real DVLA": ("https://driver.dvla.gov.uk/in", f"<title>DVLA account</title><h1>DVLA</h1>{LOGIN}"),
    "the real FRSC": ("https://www.frsc.gov.ng/login", f"<title>FRSC | Official Website</title>{LOGIN}"),
    "Google Nigeria": ("https://www.google.com.ng/", "<title>Google</title>"),
    "Amazon Italy": ("https://www.amazon.it/ap/signin", f"<title>Amazon Sign In</title>{LOGIN}"),
    "a review that names a brand": (
        "https://moneyblog.co.uk/paypal-review",
        f"<title>PayPal review: is it safe?</title><h1>PayPal vs Wise</h1>{LOGIN}",
    ),
    "a cloud company": ("https://something-cloud.com/login", f"<title>Something Cloud</title>{LOGIN}"),
    "an accountant": ("https://smith-finance.co.uk/", "<title>Smith Finance</title><p>Hello</p>"),
}


@pytest.mark.parametrize("name", ORDINARY)
@pytest.mark.parametrize("age_days", [3000, None], ids=["old", "age-unknown"])
async def test_no_warning(
    checker: Checker, internet: FakeInternet, name: str, age_days: float | None
) -> None:
    url, html = ORDINARY[name]
    internet.page(url, html)
    host = url.split("/")[2]
    internet.facts[host] = facts(age_days)
    verdict = await checker.check(url, source="web")
    assert verdict.level is Level.NONE, verdict.reasons


async def test_a_new_honest_site_gets_a_gentle_note_at_most(checker: Checker, internet: FakeInternet) -> None:
    url, html = ORDINARY["a small site's login"]
    internet.page(url, html)
    internet.facts["smallsite.co.uk"] = facts(age_days=3)
    assert (await checker.check(url, source="web")).level is Level.NOTICE
