"""Remove the Google answers we saved before we stopped keeping them. For one use only.

Run it on the server, from deploy/, once the version that stopped saving them is live:

    ./backup.sh
    docker compose -f compose.prod.yml run --rm --no-deps collector \\
        python -m phishscope.clear_google --before 2026-12-29T18:00:00Z

`--before` is when that version went live. Every check saved before then is deleted. Nothing
changes until you add --change, so read the counts first. Delete this file afterwards.
"""

import argparse
import asyncio
from datetime import UTC, datetime
from typing import Any

from phishscope.config import get_settings
from phishscope.detection.brands import BrandIndex
from phishscope.detection.hosts import parse_target
from phishscope.detection.page import Page
from phishscope.lookups.facts import Facts, GoogleAnswer
from phishscope.scoring import RULES_VERSION, judge
from phishscope.store import PostgresStore


def without_google(sample: dict[str, Any], brands: BrandIndex) -> dict[str, Any]:
    """The columns to save, as if we had never asked Google about this sample."""
    old = Facts.from_dict(sample["facts"])
    facts = GoogleAnswer().add_to(old)
    facts.failed = tuple(name for name in old.failed if name != "safe_browsing")
    cleared = {name: sample[name] for name in ("signals", "score", "rules_version")}
    if "blocklisted" in sample["signals"]:
        # Google's answer set the score and hid how new the domain was, so judge it again from
        # what we saw that day. Every other score never depended on Google.
        page = Page(**sample["page"]) if sample["page"] else None
        result = judge(parse_target(sample["final_url"]), facts, page, brands, sample["collected_at"])
        cleared = {
            "signals": [s.code for s in result.signals],
            "score": result.score,
            "rules_version": RULES_VERSION,
        }
    return {"facts": facts.to_dict(), **cleared}


def read_time(value: str, now: datetime) -> datetime:
    time = datetime.fromisoformat(value)
    if time.tzinfo is None:
        raise ValueError("Add the time zone, such as 2026-12-29T18:00:00Z.")
    if time > now:
        raise ValueError("That time hasn't happened yet.")
    return time


async def main() -> None:
    parser = argparse.ArgumentParser(prog="python -m phishscope.clear_google")
    parser.add_argument("--before", required=True, help="when the new version went live")
    parser.add_argument("--change", action="store_true", help="make the changes, not just count them")
    options = parser.parse_args()
    try:
        before = read_time(options.before, datetime.now(UTC))
    except ValueError as error:
        parser.error(str(error))

    settings = get_settings()
    brands = BrandIndex.from_yaml(settings.data_dir / "brands.yaml")
    store = PostgresStore.connect(settings.database_url)
    try:
        done = await store.clear_google(before, lambda s: without_google(s, brands), change=options.change)
    finally:
        await store.close()
    print(f"Samples to clear: {done.samples}, of which {done.judged_again} need a new score")
    print(f"Checks to delete: {done.checks}, leaving {done.checks_kept}")
    print(f"Saved lookups to delete: {done.saved_lookups}")
    print("Done." if options.change else "Only counted. Nothing has changed. Add --change to do it.")


if __name__ == "__main__":
    asyncio.run(main())
