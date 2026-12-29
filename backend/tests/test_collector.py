import gzip
import random
from pathlib import Path

import httpx
import pytest

from phishscope.collector import Collector, confirmed_links, few_per_domain, pages_to_follow, sample_sites
from phishscope.config import Settings
from phishscope.detection.brands import BrandIndex
from phishscope.lookups.facts import GoogleAnswer
from phishscope.store import MemoryStore

from .conftest import FakeInternet, facts

HOME = (
    '<a href="/login">Sign in</a><a href="/blog/a-post">Post</a>'
    '<a href="https://elsewhere.example/login">Log in</a><p>Hello</p>'
)


def listed(url: str, first_seen: str = "2026-12-28T01:00:00+00:00", **flags: bool) -> dict[str, object]:
    return {"url": url, "first_seen": first_seen, "malicious_google": False} | flags


FEED = [
    listed("https://paypal-verify.com/x", malicious_openphish=True),
    listed("http://127.0.0.1/", malicious_urlscan=True),
    listed("https://only-google.com/", malicious_google=True),
    listed("https://only-a-guess.com/"),
]


@pytest.fixture
def collector(tmp_path: Path, brands: BrandIndex, internet: FakeInternet, store: MemoryStore) -> Collector:
    (tmp_path / "tranco.csv").write_text("1,honest.com\n")

    def feed(_: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"results": FEED})

    return Collector(
        http=httpx.AsyncClient(transport=httpx.MockTransport(feed)),
        store=store,
        facts=internet,
        brands=brands,
        settings=Settings(data_dir=tmp_path),
        fetch=internet.fetch,
        rng=random.Random(1),
    )


async def test_one_round(collector: Collector, internet: FakeInternet, store: MemoryStore) -> None:
    scam = '<title>PayPal</title><input type="password">'
    internet.page("https://paypal-verify.com/x", scam)
    internet.page("https://honest.com/", HOME)
    internet.page("https://honest.com/login", '<input type="password">')
    internet.page("https://honest.com/blog/a-post", "<p>words</p>")

    totals = await collector.run_once()
    assert totals == {"phish_ok": 1, "benign_ok": 3, "skipped": 1}
    row = store.samples[("https://paypal-verify.com/x", "phish")]
    assert row["flagged_by"] == ["openphish"]
    assert {r["flagged_by"] for r in store.samples.values() if r["label"] == "benign"} == {None}
    assert gzip.decompress(row["html_gz"]).decode() == scam
    assert "claims_brand" in row["signals"]
    assert {r["source"] for r in store.samples.values()} == {
        "phishunt",
        "tranco-home",
        "tranco-login",
        "tranco-inner",
    }

    again = await collector.run_once()
    assert again["phish_ok"] == again["benign_ok"] == 0  # nothing is saved twice


async def test_real_brands_are_not_accused(
    collector: Collector, internet: FakeInternet, store: MemoryStore, tmp_path: Path
) -> None:
    (tmp_path / "tranco.csv").write_text("1,paypal.com\n")
    internet.page("https://paypal.com/", '<title>Log in to PayPal</title><input type="password">')
    await collector.run_once()
    row = store.samples[("https://paypal.com/", "benign")]
    assert (row["signals"], row["score"]) == ([], 0)
    assert row["page"]["claims"] == "PayPal"  # what the page said is still recorded


async def test_samples_hold_our_own_findings_and_nothing_from_google(
    collector: Collector, internet: FakeInternet, store: MemoryStore
) -> None:
    # Google's terms limit keeping its answers, and its daily limit is for real visitors.
    url = "https://paypal-verify.com/x"
    internet.page(url, "<title>PayPal</title>")
    internet.google[url] = GoogleAnswer(listed=True, threats=("SOCIAL_ENGINEERING",))
    await collector.run_once()
    assert internet.asked_google == []
    row = store.samples[(url, "phish")]
    assert row["facts"]["blocklisted"] is None and row["facts"]["google_threats"] == []
    assert "claims_brand" in row["signals"] and "blocklisted" not in row["signals"]
    assert 0 < row["score"] < 1


async def test_a_quiet_feed_does_not_unbalance_the_data(
    collector: Collector, store: MemoryStore, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("tests.test_collector.FEED", [])
    assert await collector.run_once() == {}
    assert store.samples == {}


async def test_a_scam_link_that_lands_on_an_honest_site_is_not_saved_as_a_scam(
    collector: Collector, internet: FakeInternet, store: MemoryStore
) -> None:
    # A home internet provider blocking the page, or the scammer sending robots to Google.
    blocked = "<title>Virus Protection has blocked this page</title>"
    internet.page("https://paypal-verify.com/x", blocked, ends_at="https://www.virginmedia.com/blocked")
    internet.facts["www.virginmedia.com"] = facts(rank=5000)
    await collector.run_once()
    assert store.samples[("https://paypal-verify.com/x", "phish")]["fetch_status"] == "diverted"


async def test_a_short_link_to_a_scam_still_counts(
    collector: Collector, internet: FakeInternet, store: MemoryStore
) -> None:
    internet.page("https://paypal-verify.com/x", "<title>PayPal</title>", ends_at="https://other-scam.com/")
    await collector.run_once()
    assert store.samples[("https://paypal-verify.com/x", "phish")]["fetch_status"] == "ok"


def test_links_need_a_second_opinion_and_newest_come_first() -> None:
    old = listed("https://old.com/", "2026-03-01T00:00:00+00:00", malicious_urlscan=True)
    new = listed("https://new.com/", "2026-12-28T00:00:00+00:00", malicious_phishtank=True)
    guess = listed("https://guess.com/")
    assert list(confirmed_links([old, guess, new, old])) == ["https://new.com/", "https://old.com/"]


def test_googles_opinion_alone_is_not_enough_and_is_never_recorded() -> None:
    rows = [
        listed("https://google-only.com/", malicious_google=True),
        listed("https://both.com/", malicious_google=True, malicious_urlscan=True, malicious_openphish=True),
        listed("https://unknown-service.com/", malicious_brand_new=True),  # it might just repeat Google
    ]
    assert confirmed_links(rows) == {"https://both.com/": ["openphish", "urlscan"]}


def test_a_link_listed_twice_keeps_every_service() -> None:
    rows = [
        listed("https://a.com/", malicious_urlscan=True),
        listed("https://a.com/", malicious_tweetfeed=True),
    ]
    assert confirmed_links(rows) == {"https://a.com/": ["tweetfeed", "urlscan"]}


def test_one_kit_cannot_fill_the_dataset() -> None:
    links = [f"https://kit.example.com/{i}" for i in range(50)] + ["https://other.org/"]
    assert len(few_per_domain(links, limit=10)) == 4


def test_sites_come_from_every_level_of_popularity(tmp_path: Path) -> None:
    path = tmp_path / "tranco.csv"
    path.write_text("1,big.com\n2,big2.com\n50000,middle.com\n500000,small.com\n")
    chosen = sample_sites(path, count=3, rng=random.Random(0))
    assert {"https://middle.com/", "https://small.com/"} < set(chosen) and len(chosen) == 3


def test_only_the_sites_own_pages_are_followed() -> None:
    chosen = pages_to_follow(HOME, "https://honest.com/", random.Random(0))
    assert chosen == {
        "tranco-login": "https://honest.com/login",
        "tranco-inner": "https://honest.com/blog/a-post",
    }
