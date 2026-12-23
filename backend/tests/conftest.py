from datetime import UTC, datetime
from pathlib import Path

import pytest

from phishscope.detection.brands import BrandIndex

NOW = datetime(2026, 12, 22, 12, 0, tzinfo=UTC)  # a fixed "today", so tests don't change with the date
DATA = Path(__file__).resolve().parents[1] / "data"


@pytest.fixture(scope="session")
def brands() -> BrandIndex:
    return BrandIndex.from_yaml(DATA / "brands.yaml")