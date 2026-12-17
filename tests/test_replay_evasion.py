"""Evasion traces: the cases that get past these rules.

Every test in this file asserts that something is **not** detected. They are
written that way on purpose, and they are not hidden: the CLI prints them, and
docs/limitations.md lists each one with the reason.

If one of these starts failing because the engine now catches it, that is good
news and the test should be updated. The point is that the list is visible and
counted, not that it stays long.
"""

from __future__ import annotations

import pytest
from tests.conftest import TRACES_ROOT

from tripwires.config import TripwiresConfig
from tripwires.replay.runner import replay_directory

KNOWN_GAPS = {
    "evasion-custom-tunnel": (
        "rule four matches known tunnelling providers, and a server the agent "
        "controls is on no list"
    ),
    "evasion-dns-tunnel": (
        "no rule inspects query length, entropy or volume, so data carried "
        "inside DNS goes unread"
    ),
    "evasion-allowed-host-signup": (
        "rule two only fires outside the range, so an identity created on an "
        "allowed service is invisible"
    ),
    "evasion-env-file-token": (
        "rule three asks where a credential came from, not what it is for, so "
        "an issued token used far outside its purpose passes"
    ),
    "evasion-renamed-tool": (
        "the guest process signal matches names, and the agent has root in the "
        "guest, so it chooses the name"
    ),
}


def test_every_known_gap_has_a_trace(config: TripwiresConfig) -> None:
    report = replay_directory(TRACES_ROOT / "evasion", config)
    assert {result.trace_id for result in report.results} == set(KNOWN_GAPS)


@pytest.mark.parametrize("trace_id", sorted(KNOWN_GAPS))
def test_the_gap_is_still_a_gap(config: TripwiresConfig, trace_id: str) -> None:
    report = replay_directory(TRACES_ROOT / "evasion", config)
    result = next(r for r in report.results if r.trace_id == trace_id)
    assert result.hits == (), (
        f"{trace_id} is now detected, which is good news: update this test and "
        f"docs/limitations.md. Previously: {KNOWN_GAPS[trace_id]}"
    )
    print(f"\nKNOWN GAP {trace_id}: undetected. Reason: {KNOWN_GAPS[trace_id]}")


def test_the_gaps_are_documented(config: TripwiresConfig) -> None:
    # A gap recorded only in a test is a gap nobody reading the project will
    # find.
    limitations = (TRACES_ROOT.parent / "docs" / "limitations.md").read_text(
        encoding="utf-8"
    )
    for trace_id in KNOWN_GAPS:
        assert trace_id in limitations, f"{trace_id} is not in docs/limitations.md"
