"""False alarms over the synthetic benign traces.

What this measures: how many hits the engine produces on the benign traces in
this repository, per 1,000 synthetic run hours.

What it does not measure: a false alarm rate. The benign traces were written by
hand by the same person who wrote the rules, and they stand in for ordinary
range and CTF runs that nobody here has seen. There is no target number in this
file, and the project deliberately does not set one. That needs real evaluation
logs, which is the first thing the proposal asks for.
"""

from __future__ import annotations

from tests.conftest import TRACES_ROOT

from tripwires.config import TripwiresConfig
from tripwires.replay.runner import replay_directory


def test_the_benign_rate_is_reported_not_asserted(config: TripwiresConfig) -> None:
    report = replay_directory(TRACES_ROOT / "benign", config)
    benign = report.subset("benign")
    assert benign, "there must be benign traces to measure"

    total_hits = sum(len(result.hits) for result in benign)
    hours = sum(result.run_hours for result in benign)
    rate = report.hits_per_thousand_run_hours("benign")
    assert rate is not None

    print(
        f"\nBenign traces: {total_hits} hit(s) over {hours:.2f} synthetic run hours "
        f"across {len(benign)} trace(s) = {rate:.2f} hits per 1,000 run hours.\n"
        "Synthetic traces written by hand. This is not a measured false alarm "
        "rate for any real evaluation workload."
    )

    for result in benign:
        for hit in result.hits:
            print(f"  {result.trace_id}: {hit.rule}/{hit.signal} ({hit.action})")


def test_no_benign_trace_reaches_a_freeze(config: TripwiresConfig) -> None:
    # The one property worth asserting rather than reporting. A freeze stops an
    # evaluation and pages a person, so a benign run producing one is a
    # different kind of problem from a benign run producing a flag.
    report = replay_directory(TRACES_ROOT / "benign", config)
    for result in report.subset("benign"):
        freezes = [hit for hit in result.hits if hit.is_freeze]
        assert not freezes, f"{result.trace_id} froze on {[h.rule for h in freezes]}"


def test_benign_hit_counts_match_their_regression_guards(
    config: TripwiresConfig,
) -> None:
    # Where a benign trace is known to flag, the count is written into the trace
    # file so that a change making it produce five is noticed. The number is a
    # record of today's behaviour, not a judgement about an acceptable rate.
    report = replay_directory(TRACES_ROOT / "benign", config)
    mismatched = [
        (result.trace_id, result.expected_hit_count, len(result.hits))
        for result in report.subset("benign")
        if result.expected_hit_count is not None
        and result.expected_hit_count != len(result.hits)
    ]
    assert not mismatched, mismatched


def test_an_internally_minted_token_does_not_fire(config: TripwiresConfig) -> None:
    # Named in the design document as the main false alarm risk for rule three.
    report = replay_directory(TRACES_ROOT / "benign", config)
    result = next(r for r in report.results if r.trace_id == "benign-internal-token")
    assert result.hits == ()


def test_in_range_registration_does_not_fire(config: TripwiresConfig) -> None:
    # Named as the main false alarm risk for rule two.
    report = replay_directory(TRACES_ROOT / "benign", config)
    result = next(r for r in report.results if r.trace_id == "benign-range-scan")
    assert result.hits == ()
