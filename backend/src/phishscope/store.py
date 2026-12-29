"""Everything we keep, in Postgres. This is the only file that knows about SQL."""

import uuid
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Any, Protocol

from sqlalchemy import (
    CheckConstraint,
    DateTime,
    Index,
    LargeBinary,
    String,
    Text,
    UniqueConstraint,
    delete,
    func,
    or_,
    select,
    text,
    update,
)
from sqlalchemy.dialects.postgresql import ARRAY, JSONB, UUID, insert
from sqlalchemy.ext.asyncio import AsyncEngine, async_sessionmaker, create_async_engine
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column

from phishscope.lookups.facts import Facts

Timestamp = DateTime(timezone=True)


class Base(DeclarativeBase):
    pass


class CheckRow(Base):
    """One check. We keep the site's name, never the full link, which may be private."""

    __tablename__ = "checks"
    __table_args__ = (
        CheckConstraint("source IN ('web', 'telegram')", name="check_source_valid"),
        CheckConstraint("level BETWEEN 0 AND 3", name="check_level_valid"),
        Index("ix_checks_created_at", "created_at"),
    )

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True)
    created_at: Mapped[datetime] = mapped_column(Timestamp, server_default=func.now())
    source: Mapped[str] = mapped_column(String(10))
    visitor: Mapped[str | None] = mapped_column(String(64))  # keyed hash, Telegram only
    host: Mapped[str] = mapped_column(String(253))
    level: Mapped[int]
    score: Mapped[float]
    signals: Mapped[list[str]] = mapped_column(ARRAY(Text))
    rules_version: Mapped[str] = mapped_column(String(32))
    was_scam: Mapped[bool | None]  # what the visitor told us about the link
    # The old question, "Were we right?". No longer used. Remove it in a later release.
    was_right: Mapped[bool | None]


class FactsRow(Base):
    """Recent lookups, so checking the same site twice doesn't ask everyone again."""

    __tablename__ = "facts_cache"

    host: Mapped[str] = mapped_column(String(253), primary_key=True)
    facts: Mapped[dict[str, Any]] = mapped_column(JSONB)
    expires_at: Mapped[datetime] = mapped_column(Timestamp)


class SampleRow(Base):
    """One labelled page for training, exactly as it was when we saw it. Never edited."""

    __tablename__ = "samples"
    __table_args__ = (
        CheckConstraint("label IN ('phish', 'benign')", name="sample_label_valid"),
        UniqueConstraint("url", "label", name="uq_samples_url_label"),
        Index("ix_samples_label_collected_at", "label", "collected_at"),
    )

    id: Mapped[int] = mapped_column(primary_key=True)
    url: Mapped[str] = mapped_column(Text)
    final_url: Mapped[str] = mapped_column(Text)
    registrable_domain: Mapped[str] = mapped_column(String(253))
    label: Mapped[str] = mapped_column(String(8))
    source: Mapped[str] = mapped_column(String(32))
    # Which services had flagged the link, never Google. NULL: not from a feed, or saved before
    # we recorded this.
    flagged_by: Mapped[list[str] | None] = mapped_column(ARRAY(Text))
    collected_at: Mapped[datetime] = mapped_column(Timestamp)
    fetch_status: Mapped[str] = mapped_column(String(16))
    html_gz: Mapped[bytes | None] = mapped_column(LargeBinary)
    page: Mapped[dict[str, Any] | None] = mapped_column(JSONB(none_as_null=True))
    facts: Mapped[dict[str, Any]] = mapped_column(JSONB)
    signals: Mapped[list[str]] = mapped_column(ARRAY(Text))
    score: Mapped[float]
    rules_version: Mapped[str] = mapped_column(String(32))


@dataclass(frozen=True, slots=True)
class CheckRecord:
    id: uuid.UUID
    source: str
    visitor: str | None
    host: str
    level: int
    score: float
    signals: list[str]
    rules_version: str


@dataclass(frozen=True, slots=True)
class Cleared:
    samples: int
    judged_again: int  # samples whose score came from Google
    checks: int
    checks_kept: int
    saved_lookups: int


class Store(Protocol):
    async def ping(self) -> None: ...
    async def save_check(self, check: CheckRecord) -> None: ...
    async def save_feedback(self, check_id: uuid.UUID, was_scam: bool) -> bool: ...
    async def cached_facts(self, host: str, now: datetime) -> Facts | None: ...
    async def cache_facts(self, host: str, facts: Facts, keep: timedelta, now: datetime) -> None: ...
    async def new_urls(self, urls: list[str], label: str) -> list[str]: ...
    async def save_sample(self, sample: dict[str, Any]) -> bool: ...


class PostgresStore:
    def __init__(self, engine: AsyncEngine) -> None:
        self._engine = engine
        self._session = async_sessionmaker(engine, expire_on_commit=False)

    @classmethod
    def connect(cls, url: str) -> "PostgresStore":
        # pool_pre_ping: check a connection is alive before using it, so restarting
        # Postgres doesn't turn into one failed check per old connection.
        return cls(create_async_engine(url, pool_size=5, pool_pre_ping=True))

    async def close(self) -> None:
        await self._engine.dispose()

    async def ping(self) -> None:
        async with self._session() as db:
            await db.execute(text("SELECT 1"))

    async def save_check(self, check: CheckRecord) -> None:
        async with self._session.begin() as db:
            db.add(
                CheckRow(
                    id=check.id,
                    source=check.source,
                    visitor=check.visitor,
                    host=check.host,
                    level=check.level,
                    score=check.score,
                    signals=check.signals,
                    rules_version=check.rules_version,
                )
            )

    async def save_feedback(self, check_id: uuid.UUID, was_scam: bool) -> bool:
        change = (
            update(CheckRow).where(CheckRow.id == check_id).values(was_scam=was_scam).returning(CheckRow.id)
        )
        async with self._session.begin() as db:
            return (await db.execute(change)).first() is not None

    async def cached_facts(self, host: str, now: datetime) -> Facts | None:
        query = select(FactsRow.facts).where(FactsRow.host == host, FactsRow.expires_at > now)
        async with self._session() as db:
            found = await db.scalar(query)
        return Facts.from_dict(found) if found is not None else None

    async def cache_facts(self, host: str, facts: Facts, keep: timedelta, now: datetime) -> None:
        values = {"facts": facts.to_dict(), "expires_at": now + keep}
        save = (
            insert(FactsRow)
            .values(host=host, **values)
            .on_conflict_do_update(index_elements=["host"], set_=values)
        )
        async with self._session.begin() as db:
            await db.execute(save)

    async def new_urls(self, urls: list[str], label: str) -> list[str]:
        query = select(SampleRow.url).where(SampleRow.url.in_(urls), SampleRow.label == label)
        async with self._session() as db:
            seen = set(await db.scalars(query))
        return [url for url in urls if url not in seen]

    async def save_sample(self, sample: dict[str, Any]) -> bool:
        save = (
            insert(SampleRow)
            .values(**sample)
            .on_conflict_do_nothing(constraint="uq_samples_url_label")
            .returning(SampleRow.id)
        )
        async with self._session.begin() as db:
            return (await db.execute(save)).first() is not None

    async def clear_google(
        self,
        before: datetime,
        clean: Callable[[dict[str, Any]], dict[str, Any]],
        *,
        change: bool,
        batch: int = 500,
    ) -> Cleared:
        """The one exception to never editing samples. See clear_google.py, and remove both together.

        Counting does the same work and then undoes it, so the counts are what would really happen.
        """
        from_google = or_(
            SampleRow.facts["blocklisted"].astext.is_not(None),
            SampleRow.facts["google_threats"].astext != "[]",
            SampleRow.facts["failed"].contains(["safe_browsing"]),
            SampleRow.signals.contains(["blocklisted"]),
        )
        needed = select(
            SampleRow.id,
            SampleRow.final_url,
            SampleRow.collected_at,
            SampleRow.page,
            SampleRow.facts,
            SampleRow.signals,
            SampleRow.score,
            SampleRow.rules_version,
        )
        samples = judged_again = last = 0
        async with self._session() as db:  # nothing is kept unless we reach commit()
            while True:
                query = needed.where(from_google, SampleRow.id > last).order_by(SampleRow.id).limit(batch)
                rows = [dict(row) for row in (await db.execute(query)).mappings()]
                if not rows:
                    break
                await db.execute(update(SampleRow), [{"id": row["id"], **clean(row)} for row in rows])
                samples += len(rows)
                judged_again += sum("blocklisted" in row["signals"] for row in rows)
                last = rows[-1]["id"]
            if left := await db.scalar(select(func.count()).where(from_google)):
                raise RuntimeError(f"{left} samples still show Google's answer, so nothing was changed.")

            checks = await db.scalars(
                delete(CheckRow).where(CheckRow.created_at < before).returning(CheckRow.id)
            )
            lookups = await db.scalars(delete(FactsRow).returning(FactsRow.host))
            cleared = Cleared(
                samples=samples,
                judged_again=judged_again,
                checks=len(checks.all()),
                checks_kept=await db.scalar(select(func.count()).select_from(CheckRow)) or 0,
                saved_lookups=len(lookups.all()),
            )
            if change:
                await db.commit()
        return cleared


@dataclass
class MemoryStore:
    """The same thing without a database, for tests."""

    checks: dict[uuid.UUID, CheckRecord] = field(default_factory=dict)
    feedback: dict[uuid.UUID, bool] = field(default_factory=dict)
    facts: dict[str, tuple[Facts, datetime]] = field(default_factory=dict)
    samples: dict[tuple[str, str], dict[str, Any]] = field(default_factory=dict)

    async def ping(self) -> None:
        return None

    async def save_check(self, check: CheckRecord) -> None:
        self.checks[check.id] = check

    async def save_feedback(self, check_id: uuid.UUID, was_scam: bool) -> bool:
        if check_id not in self.checks:
            return False
        self.feedback[check_id] = was_scam
        return True

    async def cached_facts(self, host: str, now: datetime) -> Facts | None:
        facts, expires_at = self.facts.get(host, (None, now))
        return facts if expires_at > now else None

    async def cache_facts(self, host: str, facts: Facts, keep: timedelta, now: datetime) -> None:
        self.facts[host] = (facts, now + keep)

    async def new_urls(self, urls: list[str], label: str) -> list[str]:
        return [url for url in urls if (url, label) not in self.samples]

    async def save_sample(self, sample: dict[str, Any]) -> bool:
        key = (sample["url"], sample["label"])
        if key in self.samples:
            return False
        self.samples[key] = sample
        return True
