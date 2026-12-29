"""Google's rules for warnings: https://developers.google.com/safe-browsing/v4/usage-limits#UserWarnings"""

import pytest

from phishscope.checker import Checker
from phishscope.lookups.facts import GoogleAnswer
from phishscope.scoring import Level

from .conftest import FakeInternet, facts

URL = "https://old-church.org/wp/secure"


@pytest.mark.parametrize(
    ("threats", "words", "learn_more"),
    [
        (("SOCIAL_ENGINEERING",), "trick you into giving away personal details", "antiphishing.org"),
        (("MALWARE",), "harmful software", "security/malware"),
        (("POTENTIALLY_HARMFUL_APPLICATION",), "harmful software", "security/malware"),
        (("UNWANTED_SOFTWARE",), "cause problems on your device", "unwanted-software-policy"),
        (("MALWARE", "SOCIAL_ENGINEERING"), "trick you", "antiphishing.org"),
        (("SOMETHING_NEW",), "This page may be dangerous.", None),
        ((), "This page may be dangerous.", None),
    ],
)
async def test_googles_warnings_are_careful_and_credited(
    checker: Checker, internet: FakeInternet, threats: tuple[str, ...], words: str, learn_more: str | None
) -> None:
    internet.google[URL] = GoogleAnswer(listed=True, threats=threats)
    verdict = await checker.check(URL, source="web")
    assert verdict.level is Level.DANGER
    assert verdict.headline == "This link may be dangerous"
    assert words in verdict.reasons[0] and " may " in verdict.reasons[0]
    assert verdict.credit is not None
    assert verdict.credit.text == "Advisory provided by Google"
    assert verdict.credit.link == "https://developers.google.com/safe-browsing/v4/advisory"
    assert "can't guarantee" in verdict.credit.notice
    if learn_more is None:
        assert verdict.credit.learn_more is None
    else:
        assert verdict.credit.learn_more is not None and learn_more in verdict.credit.learn_more


async def test_googles_reason_comes_first_among_ours(checker: Checker, internet: FakeInternet) -> None:
    url = "http://paypal-login.com/"
    internet.page(url, '<title>PayPal: Log in</title><input type="password"><input name="card_pin">')
    internet.google[url] = GoogleAnswer(listed=True, threats=("SOCIAL_ENGINEERING",))
    verdict = await checker.check(url, source="web")
    assert len(verdict.reasons) > 1
    assert "trick you" in verdict.reasons[0]
    assert not any("trick you" in reason for reason in verdict.reasons[1:])


async def test_our_own_warnings_never_credit_google(checker: Checker, internet: FakeInternet) -> None:
    internet.page("http://frscgov.top/ng", '<title>FRSC Official Portal</title><input placeholder="ATM PIN">')
    internet.facts["frscgov.top"] = facts(age_days=4)
    verdict = await checker.check("http://frscgov.top/ng", source="web")
    assert verdict.level is Level.DANGER
    assert verdict.credit is None
    assert "Google" not in verdict.model_dump_json()


async def test_every_warning_says_we_can_be_wrong(checker: Checker, internet: FakeInternet) -> None:
    internet.page("https://example.com/", "<title>Hello</title>")
    internet.google[URL] = GoogleAnswer(listed=True)
    for link, warns in {"https://paypal-login.com/": True, URL: True, "https://example.com/": False}.items():
        verdict = await checker.check(link, source="web")
        assert bool(verdict.level) is warns
        assert ("can be wrong" in (verdict.caution or "")) is warns
