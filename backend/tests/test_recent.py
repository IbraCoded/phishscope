from datetime import timedelta

import pytest

from phishscope.detection.hosts import parse_target
from phishscope.lookups.facts import GoogleAnswer
from phishscope.lookups.recent import RecentAnswers

from .conftest import FakeClock

A, B, C = (parse_target(f"https://example.com/{page}") for page in "abc")
LISTED = GoogleAnswer(listed=True, keep=timedelta(hours=24))


@pytest.mark.parametrize(
    ("link", "same"),
    [
        ("https://evil.com/x#b", True),
        ("HTTPS://EVIL.com/x", True),
        ("https://evil.com/X", False),
        ("https://evil.com/x?id=1", False),
        ("https://evil.com:8443/x", False),
        ("http://evil.com/x", False),
        ("https://www.evil.com/x", False),
    ],
)
def test_which_links_share_an_answer(clock: FakeClock, link: str, same: bool) -> None:
    recent = RecentAnswers(clock)
    recent.save(parse_target("https://evil.com/x#a"), LISTED, clock())
    assert (recent.get(parse_target(link)) is not None) is same


def test_time_counts_from_when_we_asked(clock: FakeClock) -> None:
    recent = RecentAnswers(clock)
    asked_at = clock()
    clock.now += timedelta(minutes=1)  # Google took a while
    recent.save(A, LISTED, asked_at)
    clock.now = asked_at + timedelta(minutes=25, seconds=-1)
    assert recent.get(A) == LISTED
    clock.now = asked_at + timedelta(minutes=25)
    assert recent.get(A) is None


@pytest.mark.parametrize(
    "answer", [GoogleAnswer(listed=True), GoogleAnswer(failed=True, keep=timedelta(hours=1)), GoogleAnswer()]
)
def test_answers_we_may_not_reuse_are_not_kept(clock: FakeClock, answer: GoogleAnswer) -> None:
    recent = RecentAnswers(clock)
    recent.save(A, answer, clock())
    assert len(recent) == 0


def test_when_full_the_answer_unused_for_longest_goes(clock: FakeClock) -> None:
    recent = RecentAnswers(clock, most=2)
    recent.save(A, LISTED, clock())
    recent.save(B, LISTED, clock())
    recent.get(A)
    recent.save(C, LISTED, clock())
    assert [recent.get(link) for link in (A, B, C)] == [LISTED, None, LISTED]


def test_expired_answers_are_cleared_out(clock: FakeClock) -> None:
    recent = RecentAnswers(clock)
    recent.save(A, LISTED, clock())
    recent.save(B, LISTED, clock())
    clock.now += timedelta(minutes=25)
    recent.save(C, LISTED, clock())
    assert len(recent) == 1
