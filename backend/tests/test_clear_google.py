from datetime import timedelta
from typing import Any

import pytest

from phishscope.clear_google import read_time, without_google
from phishscope.detection.brands import BrandIndex
from phishscope.detection.hosts import parse_target
from phishscope.detection.page import read_page
from phishscope.lookups.facts import Facts, GoogleAnswer
from phishscope.scoring import RULES_VERSION, judge
from tests.conftest import NOW, facts

LINK = "https://frsc-fine.example.com/pay"
HTML = "<title>FRSC payment</title><p>Pay your outstanding fine</p><form><input name=cardnumber></form>"
LISTED = GoogleAnswer(True, ("SOCIAL_ENGINEERING",))


def saved(link: str, site: Facts, html: str | None, brands: BrandIndex) -> dict[str, Any]:
    """What the collector saves for these facts."""
    page = read_page(html, link, brands) if html else None
    result = judge(parse_target(link), site, page, brands, NOW)
    return {
        "final_url": link,
        "collected_at": NOW,
        "page": page.to_dict() if page else None,
        "facts": site.to_dict(),
        "signals": [s.code for s in result.signals],
        "score": result.score,
        "rules_version": RULES_VERSION,
    }


@pytest.mark.parametrize("answer", [LISTED, GoogleAnswer(False), GoogleAnswer(failed=True)])
@pytest.mark.parametrize("html", [HTML, None])
@pytest.mark.parametrize("age_days", [3, 3000])
@pytest.mark.parametrize("link", [LINK, "https://example.com/", "https://someone.github.io/"])
def test_a_cleared_sample_is_what_we_would_have_saved_without_google(
    brands: BrandIndex, link: str, age_days: int, html: str | None, answer: GoogleAnswer
) -> None:
    site = facts(age_days, failed=("rdap",))
    before = saved(link, answer.add_to(site), html, brands)
    assert before | without_google(before, brands) == saved(link, site, html, brands)


def test_a_new_domain_is_noticed_again(brands: BrandIndex) -> None:
    """Google's answer used to hide this finding, so taking Google's away isn't enough."""
    before = saved("https://example.com/", LISTED.add_to(facts(3)), None, brands)
    assert before["signals"] == ["blocklisted"]
    assert without_google(before, brands)["signals"] == ["days_old"]


def test_samples_from_before_we_saved_the_kind_of_danger(brands: BrandIndex) -> None:
    before = saved(LINK, LISTED.add_to(facts(3)), HTML, brands)
    del before["facts"]["google_threats"]
    assert before | without_google(before, brands) == saved(LINK, facts(3), HTML, brands)


def test_a_score_google_did_not_change_is_left_alone(brands: BrandIndex) -> None:
    before = saved(LINK, GoogleAnswer(False).add_to(facts(3)), HTML, brands)
    before |= {"score": 0.123, "signals": ["an_old_rule"], "rules_version": "rules-1"}
    after = before | without_google(before, brands)
    assert after == before | {"facts": facts(3).to_dict()}


def test_the_time_must_be_exact_and_in_the_past() -> None:
    assert read_time("2026-12-22T11:00:00Z", now=NOW) == NOW - timedelta(hours=1)
    assert read_time("2026-12-22T12:00:00+01:00", now=NOW) == NOW - timedelta(hours=1)
    for wrong in ("2026-12-22T11:00:00", "2026-12-22", "yesterday", "2026-12-22T13:00:00Z"):
        with pytest.raises(ValueError):
            read_time(wrong, now=NOW)
