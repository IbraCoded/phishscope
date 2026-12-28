import pytest

from phishscope.checker import Checker
from phishscope.detection.hosts import InvalidLink
from phishscope.net.fetch import Fetched
from phishscope.scoring import Level
from phishscope.store import MemoryStore

from .conftest import FakeInternet, facts

FAKE_FRSC = (
    "<title>FRSC Official Portal</title><h1>Federal Road Safety Corps</h1>"
    "<p>You have an unpaid fine. Pay within 24 hours.</p>"
    '<input name="card_number"><input placeholder="ATM PIN"><input name="cvv">'
)


async def test_the_frsc_scam_is_caught(checker: Checker, internet: FakeInternet) -> None:
    internet.page("http://frscgov.top/ng", FAKE_FRSC)
    internet.facts["frscgov.top"] = facts(age_days=4)
    verdict = await checker.check("FRSC: You have a new offence. frscgov.top/ng", source="web")
    assert verdict.level is Level.DANGER
    assert verdict.host == "frscgov.top"
    assert any("PIN" in reason for reason in verdict.reasons)


async def test_it_is_still_caught_after_the_page_is_gone(checker: Checker, internet: FakeInternet) -> None:
    internet.facts["frscgov.top"] = facts(age_days=None)
    verdict = await checker.check("frscgov.top/ng", source="web")
    assert verdict.level is Level.CAREFUL
    assert "couldn't read the page" in verdict.reasons[-1]


async def test_a_copied_login_on_a_hacked_old_site(checker: Checker, internet: FakeInternet) -> None:
    url = "https://old-church.org/wp/secure"
    internet.page(url, '<title>PayPal: Log in</title><input type="password">')
    assert (await checker.check(url, source="web")).level is Level.CAREFUL


async def test_a_google_form_pretending_to_be_google(checker: Checker, internet: FakeInternet) -> None:
    url = "https://sites.google.com/view/abc"
    internet.page(url, '<title>Google Account Verification</title><input type="password">')
    assert (await checker.check(url, source="web")).level >= Level.CAREFUL


async def test_a_fake_crypto_wallet(checker: Checker, internet: FakeInternet) -> None:
    # Found by the collector on its first real run. Only Google's list caught it then.
    url = "https://e7-ledger-livelogin-battery-support.vercel.app/"
    internet.page(url, "<title>Ledger Live</title><p>Connect your device</p>")
    assert (await checker.check(url, source="web")).level is Level.CAREFUL


async def test_a_scam_cannot_hide_by_sending_us_to_google(checker: Checker, internet: FakeInternet) -> None:
    internet.page("https://paypal-verify.com/", "<title>Google</title>", ends_at="https://www.google.com/")
    internet.facts["paypal-verify.com"] = facts(age_days=2)
    verdict = await checker.check("https://paypal-verify.com/", source="web")
    assert verdict.level >= Level.CAREFUL
    assert (verdict.host, verdict.leads_to) == ("paypal-verify.com", "www.google.com")


async def test_a_short_link_is_followed(checker: Checker, internet: FakeInternet) -> None:
    internet.page("https://bit.ly/x", FAKE_FRSC, ends_at="https://frscgov.top/ng")
    internet.facts["frscgov.top"] = facts(age_days=4)
    verdict = await checker.check("https://bit.ly/x", source="web")
    assert (verdict.level, verdict.host) == (Level.DANGER, "frscgov.top")


async def test_google_blocklist_always_wins(checker: Checker, internet: FakeInternet) -> None:
    internet.page("https://famous.com/", "<title>Famous</title>")
    internet.facts["famous.com"] = facts(blocklisted=True, rank=5)
    assert (await checker.check("https://famous.com/", source="web")).level is Level.DANGER


async def test_we_never_say_all_clear_when_we_could_not_look(
    checker: Checker, internet: FakeInternet
) -> None:
    verdict = await checker.check("https://quiet.example.com/", source="web")
    assert verdict.level is Level.NONE
    assert verdict.headline == "We couldn't check this properly"

    internet.page("https://app.example.com/", '<div id="root"></div><script src="/a.js"></script>')
    verdict = await checker.check("https://app.example.com/", source="web")
    assert verdict.headline == "We couldn't check this properly"


async def test_only_the_site_name_is_stored(
    checker: Checker, internet: FakeInternet, store: MemoryStore
) -> None:
    await checker.check("Hi Ada, https://example.com/reset?token=SECRET", source="telegram", visitor="12345")
    (record,) = store.checks.values()
    assert record.host == "example.com"
    assert "SECRET" not in repr(record) and "Ada" not in repr(record)
    assert record.visitor is not None and "12345" not in record.visitor


async def test_lookups_are_reused(checker: Checker, internet: FakeInternet) -> None:
    await checker.check("https://example.com/a", source="web")
    await checker.check("https://example.com/b", source="web")
    assert internet.lookups == ["example.com"]


async def test_strange_final_addresses_do_not_crash_us(checker: Checker, internet: FakeInternet) -> None:
    internet.pages["https://example.com/"] = Fetched("blocked", "http://127.0.0.1/")
    assert (await checker.check("https://example.com/", source="web")).host == "example.com"


async def test_private_addresses_are_refused_politely(checker: Checker) -> None:
    with pytest.raises(InvalidLink, match="private network"):
        await checker.check("http://192.168.1.1/", source="web")
