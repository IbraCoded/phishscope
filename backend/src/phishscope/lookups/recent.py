"""Google's recent answers, kept in memory and only for a short time."""

import hashlib
from collections import OrderedDict
from collections.abc import Callable
from datetime import datetime, timedelta
from urllib.parse import urlsplit

from phishscope.detection.hosts import Target
from phishscope.lookups.facts import GoogleAnswer

# Google's terms only allow a warning if we heard from Google in the last 30 minutes.
# The spare five minutes cover the time a check takes.
LONGEST = timedelta(minutes=25)
# Google's own expiry must not pass before the person sees the warning, for the same reason.
SPARE = timedelta(seconds=30)


class RecentAnswers:
    """Lives in memory, so nothing about anyone's links reaches the database or a backup."""

    def __init__(self, clock: Callable[[], datetime], most: int = 5_000) -> None:
        self._clock = clock
        self._most = most  # the server is small
        self._saved: OrderedDict[bytes, tuple[GoogleAnswer, datetime]] = OrderedDict()

    def __len__(self) -> int:
        return len(self._saved)

    def get(self, target: Target) -> GoogleAnswer | None:
        key = link_key(target)
        answer, expires_at = self._saved.get(key, (None, None))
        if expires_at is None or expires_at <= self._clock():
            return None
        self._saved.move_to_end(key)
        return answer

    def save(self, target: Target, answer: GoogleAnswer, asked_at: datetime) -> None:
        now = self._clock()
        for key in [key for key, (_, expires_at) in self._saved.items() if expires_at <= now]:
            del self._saved[key]
        expires_at = asked_at + min(answer.keep - SPARE, LONGEST)
        if answer.failed or expires_at <= now:
            return
        key = link_key(target)
        self._saved[key] = answer, expires_at
        self._saved.move_to_end(key)
        if len(self._saved) > self._most:
            self._saved.popitem(last=False)  # the one unused for longest


def link_key(target: Target) -> bytes:
    """A hash of the link, leaving out #fragments, which never change which page it is."""
    parts = urlsplit(target.url.strip())
    login = parts.netloc.rpartition("@")[0]
    # target.hostname is already lowercase. The path isn't changed: /A and /a can be different pages.
    exact = (parts.scheme, login, target.hostname, parts.port, parts.path or "/", parts.query)
    return hashlib.sha256(repr(exact).encode()).digest()
