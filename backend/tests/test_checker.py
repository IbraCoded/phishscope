import asyncio
from dataclasses import replace
from datetime import timedelta
from uuid import UUID

import pytest
from structlog.testing import capture_logs

from phishscope.checker import Checker
from phishscope.config import Settings
from phishscope.detection.brands import BrandIndex
from phishscope.detection.hosts import InvalidLink, Target
from phishscope.lookups.facts import Facts, GoogleAnswer
from phishscope.net.fetch import Fetched
from phishscope.scoring import Level
from phishscope.store import MemoryStore

from .conftest import NOW, FakeClock, FakeInternet, facts

FAKE_FRSC = (
    "<title>FRSC Official Portal</title><h1>Federal Road Safety Corps</h1>"
    "<p>You have an unpaid fine. Pay within 24 hours.</p>"
    '<input name="card_number"><input placeholder="ATM PIN"><input name="cvv">'
)
LISTED = GoogleAnswer(listed=True, keep=timedelta(hours=24))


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
    internet.facts["famous.com"] = facts(rank=5)
    internet.google["https://famous.com/"] = LISTED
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


@pytest.mark.parametrize(
    ("start", "end", "listed"),
    [
        ("https://paypal-login.com/", "https://paypal-login.com/", "https://paypal-login.com/"),
        ("https://example.com/", "https://example.com/", "https://example.com/"),
        ("https://example.com/go", "https://example.com/landing", "https://example.com/landing"),
        # Google's answer changes which end the visitor is warned about, so that mustn't show either.
        ("https://example.com/", "https://paypal-login.com/", "https://example.com/"),
        ("https://paypal-login.com/", "https://example.com/", "https://example.com/"),
    ],
)
async def test_nothing_we_keep_shows_that_google_listed_a_link(
    brands: BrandIndex, clock: FakeClock, start: str, end: str, listed: str
) -> None:
    kept = []
    for answer in (GoogleAnswer(listed=False), GoogleAnswer(listed=True, threats=("MALWARE",))):
        net, store = FakeInternet(), MemoryStore()
        net.page(start, "<title>Hello</title>", ends_at=end)
        net.google[listed] = answer
        checker = Checker(
            brands=brands, facts=net, store=store, settings=Settings(), fetch=net.fetch, clock=clock
        )
        with capture_logs() as logs:
            verdict = await checker.check(start, source="web")
        assert (verdict.level is Level.DANGER) is bool(answer.listed)  # the visitor is still warned
        (record,) = store.checks.values()
        kept.append((replace(record, id=UUID(int=0)), logs))
    assert kept[0] == kept[1]


async def test_our_own_result_is_kept_when_google_warns(
    checker: Checker, internet: FakeInternet, store: MemoryStore
) -> None:
    url = "https://paypal-login.com/"
    internet.google[url] = GoogleAnswer(listed=True)
    await checker.check(url, source="web")
    (record,) = store.checks.values()
    assert (record.level, record.signals) == (Level.NOTICE, ["lookalike_added_words"])


async def test_lookups_are_reused(checker: Checker, internet: FakeInternet) -> None:
    await checker.check("https://example.com/a", source="web")
    await checker.check("https://example.com/b", source="web")
    assert internet.lookups == ["example.com"]


async def test_google_is_asked_again_within_30_minutes_but_the_domain_is_not(
    checker: Checker, internet: FakeInternet, clock: FakeClock
) -> None:
    url = "https://example.com/"
    internet.page(url, "<title>Hello</title>")
    internet.facts["example.com"] = facts(age_days=3000)
    internet.google[url] = LISTED
    assert (await checker.check(url, source="web")).level is Level.DANGER

    internet.google[url] = GoogleAnswer(listed=False)  # cleaned up since
    clock.now += timedelta(minutes=24)
    await checker.check(url, source="web")
    assert len(internet.asked_google) == 1
    clock.now += timedelta(minutes=2)
    assert (await checker.check(url, source="web")).level is Level.NONE
    assert len(internet.asked_google) == 2
    assert internet.lookups == ["example.com"]


async def test_google_can_ask_us_to_forget_sooner(
    checker: Checker, internet: FakeInternet, clock: FakeClock
) -> None:
    url = "https://example.com/"
    internet.google[url] = GoogleAnswer(listed=True, keep=timedelta(minutes=5))
    await checker.check(url, source="web")
    clock.now += timedelta(minutes=5)
    await checker.check(url, source="web")
    assert len(internet.asked_google) == 2


async def test_one_page_does_not_speak_for_the_rest_of_the_site(
    checker: Checker, internet: FakeInternet
) -> None:
    home, listed = "https://old-church.org/", "https://old-church.org/wp/secure"
    internet.page(home, "<title>Welcome</title>")
    internet.google[listed] = LISTED
    for _ in range(2):  # the second time round, both answers are saved
        assert (await checker.check(home, source="web")).level is Level.NONE
        assert (await checker.check(listed, source="web")).level is Level.DANGER
    assert internet.asked_google == [home, listed]


@pytest.mark.parametrize(
    ("first", "final", "level"),
    [
        (GoogleAnswer(listed=False), LISTED, Level.DANGER),
        (LISTED, GoogleAnswer(listed=False), Level.DANGER),
        (GoogleAnswer(failed=True), LISTED, Level.DANGER),
        (LISTED, GoogleAnswer(failed=True), Level.DANGER),
        (GoogleAnswer(listed=False), GoogleAnswer(listed=False), Level.NONE),
    ],
)
async def test_google_is_asked_about_both_ends_of_a_redirect_on_one_site(
    checker: Checker, internet: FakeInternet, first: GoogleAnswer, final: GoogleAnswer, level: Level
) -> None:
    start, end = "https://example.com/go", "https://example.com/landing"
    internet.page(start, "<title>Hello</title>", ends_at=end)
    internet.google = {start: first, end: final}
    verdict = await checker.check(start, source="web")
    assert verdict.level is level
    assert (verdict.credit is not None) is (level is Level.DANGER)
    assert verdict.leads_to is None
    assert internet.lookups == ["example.com"]


async def test_google_is_asked_once_when_the_page_is_the_same(
    checker: Checker, internet: FakeInternet
) -> None:
    url = "https://example.com/a"
    internet.google[url] = GoogleAnswer(listed=False)  # may not be reused, so asking twice would show
    internet.page(url, "<title>Hello</title>", ends_at=f"{url}#top")
    await checker.check(url, source="web")
    assert internet.asked_google == [url]


async def test_when_google_fails_we_ask_again_next_time(checker: Checker, internet: FakeInternet) -> None:
    url = "https://example.com/"
    internet.google[url] = GoogleAnswer(failed=True)
    assert (await checker.check(url, source="web")).level is Level.NONE
    internet.google[url] = LISTED
    assert (await checker.check(url, source="web")).level is Level.DANGER
    assert internet.lookups == ["example.com"]


async def test_google_answers_saved_by_an_older_version_are_ignored(
    checker: Checker, internet: FakeInternet, store: MemoryStore
) -> None:
    internet.page("https://example.com/", "<title>Hello</title>")
    await store.cache_facts("example.com", facts(blocklisted=True), timedelta(hours=12), NOW)
    assert (await checker.check("https://example.com/", source="web")).level is Level.NONE
    assert internet.lookups == []


@pytest.mark.parametrize("host", ["example.com", "sites.google.com"])
async def test_lookups_are_saved_under_the_site_name_without_googles_answer(
    checker: Checker, internet: FakeInternet, store: MemoryStore, host: str
) -> None:
    for page in ("a", "b"):
        internet.google[f"https://{host}/{page}?token=SECRET"] = LISTED
        await checker.check(f"https://{host}/{page}?token=SECRET", source="web")
    assert list(store.facts) == internet.lookups == [host]
    assert store.facts[host][0].blocklisted is None
    assert "SECRET" not in repr(vars(checker._google_answers))


async def test_a_slow_google_does_not_make_a_check_slower(
    brands: BrandIndex, store: MemoryStore, clock: FakeClock
) -> None:
    together = asyncio.Barrier(3)  # opens only when all three are running at once

    class Waits(FakeInternet):
        async def fetch(self, url: str, budget_s: float) -> Fetched:
            await together.wait()
            return await super().fetch(url, budget_s)

        async def find_site(self, target: Target) -> Facts:
            await together.wait()
            return await super().find_site(target)

        async def ask_google(self, target: Target) -> GoogleAnswer:
            await together.wait()
            return await super().ask_google(target)

    net = Waits()
    checker = Checker(
        brands=brands, facts=net, store=store, settings=Settings(), fetch=net.fetch, clock=clock
    )
    async with asyncio.timeout(1):
        await checker.check("https://example.com/", source="web")


async def test_strange_final_addresses_do_not_crash_us(checker: Checker, internet: FakeInternet) -> None:
    internet.pages["https://example.com/"] = Fetched("blocked", "http://127.0.0.1/")
    assert (await checker.check("https://example.com/", source="web")).host == "example.com"


async def test_private_addresses_are_refused_politely(checker: Checker) -> None:
    with pytest.raises(InvalidLink, match="private network"):
        await checker.check("http://192.168.1.1/", source="web")
