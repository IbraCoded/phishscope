"""What other organisations know about a domain. None always means "we don't know"."""

from dataclasses import asdict, dataclass, fields, replace
from datetime import datetime, timedelta
from typing import Any

_DATES = {"registered_at", "cert_issued_at"}


@dataclass(slots=True)
class Facts:
    registered_at: datetime | None = None
    registered: bool | None = None  # False: the registry says nobody owns this name
    resolves: bool | None = None
    has_mail: bool | None = None
    nameservers: tuple[str, ...] = ()
    cert_valid: bool | None = None
    cert_issued_at: datetime | None = None
    cert_issuer: str | None = None
    blocklisted: bool | None = None
    google_threats: tuple[str, ...] = ()  # what kind of danger, in Google's words
    rank: int | None = None  # Tranco popularity, 1 = most popular
    failed: tuple[str, ...] = ()  # lookups that broke or ran out of time

    def age_days(self, now: datetime) -> float | None:
        return _days(self.registered_at, now)

    def cert_age_days(self, now: datetime) -> float | None:
        return _days(self.cert_issued_at, now)

    def to_dict(self) -> dict[str, Any]:
        return {
            k: v.isoformat() if isinstance(v, datetime) else list(v) if isinstance(v, tuple) else v
            for k, v in asdict(self).items()
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "Facts":
        known = {f.name for f in fields(cls)}
        values = {k: v for k, v in data.items() if k in known}
        for name in _DATES & values.keys():
            values[name] = datetime.fromisoformat(values[name]) if values[name] else None
        for name in {"nameservers", "google_threats", "failed"} & values.keys():
            values[name] = tuple(values[name])
        return cls(**values)


@dataclass(frozen=True, slots=True)
class GoogleAnswer:
    """What Google says about one exact link. Kept apart from Facts, which are about the whole site."""

    listed: bool | None = None
    threats: tuple[str, ...] = ()
    keep: timedelta = timedelta(0)  # how long Google lets us reuse this. Zero: ask again next time
    failed: bool = False

    def add_to(self, site: Facts) -> Facts:
        """Always replaces what `site` says, which may be old or about another page."""
        failed = {*site.failed, "safe_browsing"} if self.failed else site.failed
        return replace(
            site, blocklisted=self.listed, google_threats=self.threats, failed=tuple(sorted(failed))
        )


def _days(since: datetime | None, now: datetime) -> float | None:
    return None if since is None else max(0.0, (now - since).total_seconds() / 86400)
