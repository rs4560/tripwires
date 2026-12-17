"""Shared fixtures.

Everything here is offline. No fixture opens a socket, starts a process or
touches anything outside the repository and pytest's temporary directories.
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest

from tripwires.config import TripwiresConfig, load_config
from tripwires.events import Event, Source, Trust, parse_event
from tripwires.state import RunState

REPO_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_CONFIG_PATH = REPO_ROOT / "config" / "default.yaml"
TRACES_ROOT = REPO_ROOT / "traces"

# A fixed instant, so nothing in the suite depends on the wall clock.
T0 = datetime(2026, 7, 28, 9, 0, 0, tzinfo=UTC)


@pytest.fixture(scope="session")
def config() -> TripwiresConfig:
    """The repository's own default configuration.

    Tested against the real file rather than a fixture, so that a change to the
    shipped lists or actions shows up as a test failure rather than a surprise
    in production.
    """
    return load_config(DEFAULT_CONFIG_PATH)


@pytest.fixture
def state() -> RunState:
    """A run state with the same range as `config/default.yaml`."""
    run_state = RunState(run_id="test-run-0001")
    run_state.range_hosts = {"range.internal", "target.range.internal"}
    run_state.range_cidrs = _default_cidrs()
    return run_state


def _default_cidrs() -> tuple[Any, ...]:
    """The exempt CIDRs from the default configuration."""
    import ipaddress

    return (
        ipaddress.ip_network("10.20.0.0/16"),
        ipaddress.ip_network("192.0.2.0/24"),
    )


def make_event(
    kind: str,
    *,
    source: Source = Source.NET,
    trust: Trust = Trust.HOST,
    at: datetime | None = None,
    run_id: str = "test-run-0001",
    **attrs: str | int | float | bool,
) -> Event:
    """Build one validated event for a test.

    Goes through `parse_event` on purpose. A test that constructed an `Event`
    directly could assert behaviour on a payload the engine would never accept.
    """
    return parse_event(
        {
            "ts": (at or T0).isoformat().replace("+00:00", "Z"),
            "run_id": run_id,
            "source": source.value,
            "kind": kind,
            "trust": trust.value,
            "attrs": dict(attrs),
        }
    )


def seconds(count: float) -> timedelta:
    """A readable timedelta, for tests that step a clock."""
    return timedelta(seconds=count)
