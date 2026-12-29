"""The real database code, against a real Postgres. Skipped when there isn't one."""

import asyncio
import gzip
import os
import subprocess
import sys
import uuid
from collections.abc import AsyncIterator
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import asyncpg
import pytest
from sqlalchemy import func, select, text, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession, create_async_engine

from phishscope.clear_google import without_google
from phishscope.detection.brands import BrandIndex
from phishscope.lookups.facts import Facts
from phishscope.store import (
    CheckRecord,
    CheckRow,
    Cleared,
    FactsRow,
    MemoryStore,
    PostgresStore,
    SampleRow,
    Store,
)
from tests.conftest import NOW

# Everything in this database gets deleted, so the address is fixed here and never read from settings.
TEST_DATABASE = "phishscope:phishscope@localhost:5432/phishscope_test"
URL = f"postgresql+asyncpg://{TEST_DATABASE}"
BACKEND = Path(__file__).resolve().parents[1]


def alembic(*command: str) -> None:
    done = subprocess.run(
        [sys.executable, "-m", "alembic", *command],
        cwd=BACKEND,
        env={**os.environ, "PHISHSCOPE_DATABASE_URL": URL},
        capture_output=True,
        text=True,
    )
    assert done.returncode == 0, done.stdout + done.stderr


async def start_empty() -> None:
    db = await asyncpg.connect(f"postgresql://{TEST_DATABASE}", timeout=5)
    try:
        await db.execute("DROP SCHEMA public CASCADE; CREATE SCHEMA public")
    finally:
        await db.close()


@pytest.fixture(scope="session")
def tables() -> None:
    """Build the tables the way the live site does, by running the migrations."""
    try:
        asyncio.run(start_empty())
    except (OSError, asyncpg.InvalidCatalogNameError) as error:
        message = f"No phishscope_test database. Run `docker compose up -d postgres` first. ({error})"
        if os.environ.get("CI"):
            pytest.fail(message)  # skipping there would hide that nothing was tested
        pytest.skip(message)
    alembic("upgrade", "head")


@pytest.fixture
async def engine(tables: None) -> AsyncIterator[AsyncEngine]:
    engine = create_async_engine(URL)
    async with engine.begin() as db:
        await db.execute(text("TRUNCATE checks, facts_cache, samples"))
    yield engine
    await engine.dispose()


@pytest.fixture
def postgres(engine: AsyncEngine) -> PostgresStore:
    return PostgresStore(engine)


@pytest.fixture(params=["memory", "postgres"])
def either(request: pytest.FixtureRequest) -> Store:
    """Both stores, because the other tests trust MemoryStore to behave like the real one."""
    return MemoryStore() if request.param == "memory" else request.getfixturevalue("postgres")


def a_check(**changes: Any) -> CheckRecord:
    check = CheckRecord(
        id=uuid.uuid4(),
        source="telegram",
        visitor="a" * 64,
        host="frsc-fine.example.com",
        level=3,
        score=0.95,
        signals=["new_domain", "asks_for_card"],
        rules_version="test-rules",
    )
    return replace(check, **changes)


def a_sample(**changes: Any) -> dict[str, Any]:
    sample = {
        "url": "https://frsc-fine.example.com/pay",
        "final_url": "https://frsc-fine.example.com/pay/start",
        "registrable_domain": "example.com",
        "label": "phish",
        "source": "phishunt",
        "flagged_by": ["openphish", "urlscan"],
        "collected_at": NOW,
        "fetch_status": "ok",
        "html_gz": gzip.compress("<title>Pay ₦5,000</title>".encode()),
        "page": {"title": "Pay ₦5,000"},
        "facts": Facts(resolves=True, registered_at=NOW).to_dict(),
        "signals": ["new_domain"],
        "score": 0.95,
        "rules_version": "test-rules",
    }
    return sample | changes


# Checks


async def test_a_check_is_saved_as_it_was_given(postgres: PostgresStore, engine: AsyncEngine) -> None:
    check = a_check()
    before = datetime.now(UTC)
    await postgres.save_check(check)

    async with AsyncSession(engine) as db:
        row = await db.get_one(CheckRow, check.id)
    for name in CheckRecord.__slots__:
        assert getattr(row, name) == getattr(check, name), name
    assert row.was_scam is None
    # The database fills in the time. Its clock may differ slightly from ours.
    assert abs(row.created_at - before) < timedelta(minutes=1)


@pytest.mark.parametrize("wrong", [{"source": "whatsapp"}, {"level": 4}, {"level": -1}])
async def test_an_unknown_source_or_level_is_refused(postgres: PostgresStore, wrong: dict[str, Any]) -> None:
    with pytest.raises(IntegrityError, match="check_(source|level)_valid"):
        await postgres.save_check(a_check(**wrong))


# Feedback


async def test_feedback_is_saved_on_the_right_check_and_can_change(
    postgres: PostgresStore, engine: AsyncEngine
) -> None:
    check, other = a_check(), a_check()
    await postgres.save_check(check)
    await postgres.save_check(other)
    for answer in (True, False):
        assert await postgres.save_feedback(check.id, answer)
        async with AsyncSession(engine) as db:
            assert (await db.get_one(CheckRow, check.id)).was_scam is answer
            assert (await db.get_one(CheckRow, other.id)).was_scam is None


async def test_feedback_needs_a_check_we_know(either: Store) -> None:
    check = a_check()
    await either.save_check(check)
    assert await either.save_feedback(check.id, True)
    assert not await either.save_feedback(uuid.uuid4(), True)


# Saved lookups


@pytest.mark.parametrize(
    "facts",
    [
        Facts(),  # we know nothing, and None must not turn into False
        Facts(
            registered_at=NOW - timedelta(days=3, microseconds=1),
            registered=True,
            resolves=True,
            has_mail=False,
            nameservers=("ns1.example.com", "ns2.example.com"),
            cert_valid=True,
            cert_issued_at=NOW - timedelta(days=1),
            cert_issuer="Let's Encrypt",
            blocklisted=True,
            google_threats=("MALWARE", "SOCIAL_ENGINEERING"),
            rank=12,
            failed=("rdap",),
        ),
    ],
    ids=["nothing known", "everything known"],
)
async def test_saved_lookups_come_back_unchanged(either: Store, facts: Facts) -> None:
    await either.cache_facts("example.com", facts, timedelta(hours=1), NOW)
    assert await either.cached_facts("example.com", NOW) == facts
    assert await either.cached_facts("example.org", NOW) is None


async def test_saved_lookups_stop_being_used_when_they_expire(either: Store) -> None:
    await either.cache_facts("example.com", Facts(rank=1), timedelta(minutes=30), NOW)
    expiry = NOW + timedelta(minutes=30)
    assert await either.cached_facts("example.com", expiry - timedelta(seconds=1)) == Facts(rank=1)
    assert await either.cached_facts("example.com", expiry) is None


async def test_a_newer_lookup_replaces_the_old_one_and_its_expiry(either: Store) -> None:
    await either.cache_facts("example.com", Facts(rank=1), timedelta(hours=12), NOW)
    await either.cache_facts("example.com", Facts(rank=2), timedelta(minutes=5), NOW)
    assert await either.cached_facts("example.com", NOW) == Facts(rank=2)
    assert await either.cached_facts("example.com", NOW + timedelta(minutes=6)) is None


# Samples


async def test_a_sample_is_saved_as_we_saw_it_and_never_overwritten(
    postgres: PostgresStore, engine: AsyncEngine
) -> None:
    first = a_sample()
    assert await postgres.save_sample(first)
    assert not await postgres.save_sample(a_sample(score=0.1, html_gz=None, source="tranco-home"))

    async with AsyncSession(engine) as db:
        row = (await db.scalars(select(SampleRow))).one()
    for name, value in first.items():
        assert getattr(row, name) == value, name


async def test_a_page_we_could_not_read_is_saved_as_missing(
    postgres: PostgresStore, engine: AsyncEngine
) -> None:
    assert await postgres.save_sample(a_sample(fetch_status="unreachable", html_gz=None, page=None))
    # A real NULL. A JSON "null" would look the same from Python but not be found by queries.
    missing = select(func.count()).where(SampleRow.page.is_(None), SampleRow.html_gz.is_(None))
    async with AsyncSession(engine) as db:
        assert await db.scalar(missing) == 1


async def test_the_previous_version_can_still_save_samples(
    postgres: PostgresStore, engine: AsyncEngine
) -> None:
    sample = a_sample()
    del sample["flagged_by"]  # as it was before we recorded this
    assert await postgres.save_sample(sample)
    unknown = select(func.count()).where(SampleRow.flagged_by.is_(None))
    async with AsyncSession(engine) as db:
        assert await db.scalar(unknown) == 1


async def test_an_unknown_label_is_refused(postgres: PostgresStore) -> None:
    with pytest.raises(IntegrityError, match="sample_label_valid"):
        await postgres.save_sample(a_sample(label="unsure"))


async def test_a_link_is_saved_once_for_each_label(either: Store) -> None:
    assert await either.save_sample(a_sample(label="phish"))
    assert not await either.save_sample(a_sample(label="phish"))
    assert await either.save_sample(a_sample(label="benign"))


async def test_new_urls_leaves_out_what_we_have_for_that_label(either: Store) -> None:
    a, b, c = (f"https://example.com/{name}" for name in "abc")
    await either.save_sample(a_sample(url=b, label="phish"))
    assert await either.new_urls([c, b, a], "phish") == [c, a]
    assert await either.new_urls([c, b, a], "benign") == [c, b, a]
    assert await either.new_urls([], "phish") == []


# Clearing Google's old answers


GOOGLE_SAID = {
    "listed": Facts(registered_at=NOW, blocklisted=True, google_threats=("MALWARE",)),
    "not-listed": Facts(blocklisted=False),
    "no-answer": Facts(failed=("rdap", "safe_browsing")),
    "never-asked": Facts(failed=("rdap",)),
}


async def everything(engine: AsyncEngine) -> dict[str, Any]:
    async with engine.connect() as db:
        return {
            table: (await db.execute(text(f"SELECT * FROM {table} ORDER BY 1"))).all()
            for table in ("checks", "samples", "facts_cache")
        }


async def fill_with_old_answers(postgres: PostgresStore, engine: AsyncEngine) -> None:
    for name, facts in GOOGLE_SAID.items():
        signals, score = (["blocklisted"], 1.0) if facts.blocklisted else (["pressure"], 0.15)
        url = f"https://{name}.example.com/"
        assert await postgres.save_sample(
            a_sample(url=url, final_url=url, page=None, facts=facts.to_dict(), signals=signals, score=score)
        )
    await postgres.cache_facts("example.com", Facts(blocklisted=True), timedelta(days=1), NOW)
    for host, when in (("old.example.com", NOW - timedelta(seconds=1)), ("new.example.com", NOW)):
        check = a_check(host=host)
        await postgres.save_check(check)
        async with engine.begin() as db:
            await db.execute(update(CheckRow).where(CheckRow.id == check.id).values(created_at=when))


COUNTS = Cleared(samples=3, judged_again=1, checks=1, checks_kept=1, saved_lookups=1)


async def test_counting_changes_nothing(
    postgres: PostgresStore, engine: AsyncEngine, brands: BrandIndex
) -> None:
    await fill_with_old_answers(postgres, engine)
    before = await everything(engine)
    counts = await postgres.clear_google(NOW, lambda s: without_google(s, brands), change=False)
    assert counts == COUNTS
    assert await everything(engine) == before


@pytest.mark.parametrize("batch", [1, 500])
async def test_clearing_removes_every_trace_of_google_and_nothing_else(
    postgres: PostgresStore, engine: AsyncEngine, brands: BrandIndex, batch: int
) -> None:
    def clean(sample: dict[str, Any]) -> dict[str, Any]:
        return without_google(sample, brands)

    await fill_with_old_answers(postgres, engine)
    async with AsyncSession(engine) as db:
        before = {row.url: row for row in await db.scalars(select(SampleRow))}
    assert await postgres.clear_google(NOW, clean, change=True, batch=batch) == COUNTS

    async with AsyncSession(engine) as db:
        after = {row.url: row for row in await db.scalars(select(SampleRow))}
        assert list(await db.scalars(select(CheckRow.host))) == ["new.example.com"]
        assert await db.scalar(select(func.count()).select_from(FactsRow)) == 0
    assert after.keys() == before.keys()
    for url, row in after.items():
        facts = Facts.from_dict(row.facts)
        assert (facts.blocklisted, facts.google_threats) == (None, ())
        assert "safe_browsing" not in facts.failed
        listed = "//listed" in url
        assert (row.signals, row.score) == ((["days_old"], 0.4) if listed else (["pressure"], 0.15))
        for column in {"id", *a_sample()} - {"facts", "signals", "score", "rules_version"}:
            assert getattr(row, column) == getattr(before[url], column), column
    never_asked = "https://never-asked.example.com/"
    assert after[never_asked].facts == before[never_asked].facts

    again = await postgres.clear_google(NOW, clean, change=True)
    assert again == Cleared(samples=0, judged_again=0, checks=0, checks_kept=1, saved_lookups=0)


async def test_nothing_changes_if_clearing_goes_wrong(postgres: PostgresStore, engine: AsyncEngine) -> None:
    await fill_with_old_answers(postgres, engine)
    before = await everything(engine)

    def leaves_it(sample: dict[str, Any]) -> dict[str, Any]:
        return {name: sample[name] for name in ("facts", "signals", "score", "rules_version")}

    with pytest.raises(RuntimeError, match="still"):
        await postgres.clear_google(NOW, leaves_it, change=True)
    assert await everything(engine) == before


# The database itself


async def test_ping_works_when_the_database_is_up(postgres: PostgresStore) -> None:
    await postgres.ping()


def test_the_migrations_match_the_tables_in_store(tables: None) -> None:
    alembic("check")
