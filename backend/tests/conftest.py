from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from phishscope.checker import Checker
from phishscope.config import Settings
from phishscope.detection.brands import BrandIndex
from phishscope.detection.hosts import Target
from phishscope.lookups.facts import Facts
from phishscope.net.fetch import Fetched
from phishscope.store import MemoryStore

NOW = datetime(2026, 12, 22, 12, 0, tzinfo=UTC)  # a fixed "today", so tests don't change with the date
DATA = Path(__file__).resolve().parents[1] / "data"


def facts(age_days: float | None = 3000, **known: object) -> Facts:
    """An old, ordinary domain unless a test says otherwise."""
    registered = None if age_days is None else NOW - timedelta(days=age_days)
    return Facts(registered_at=registered, resolves=True, **known)  # type: ignore[arg-type]


class FakeInternet:
    """Pages and domain facts that tests choose, in place of the real internet."""

    def __init__(self) -> None:
        self.pages: dict[str, Fetched] = {}
        self.facts: dict[str, Facts] = {}
        self.lookups: list[str] = []

    def page(self, url: str, html: str, *, ends_at: str | None = None) -> None:
        self.pages[url] = Fetched("ok", ends_at or url, html, 200)

    async def fetch(self, url: str, budget_s: float) -> Fetched:
        return self.pages.get(url, Fetched("unreachable", url))

    async def find(self, target: Target) -> Facts:
        self.lookups.append(target.hostname)
        return self.facts.get(target.hostname, facts())


@pytest.fixture(scope="session")
def brands() -> BrandIndex:
    return BrandIndex.from_yaml(DATA / "brands.yaml")


@pytest.fixture
def internet() -> FakeInternet:
    return FakeInternet()


@pytest.fixture
def store() -> MemoryStore:
    return MemoryStore()


@pytest.fixture
def checker(brands: BrandIndex, internet: FakeInternet, store: MemoryStore) -> Checker:
    return Checker(
        brands=brands,
        facts=internet,
        store=store,
        settings=Settings(),
        fetch=internet.fetch,
        clock=lambda: NOW,
    )
