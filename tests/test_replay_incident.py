"""Replay over the ten reconstructed incident traces.

Read the caveat before reading the numbers. The rules were written after
reading the published report, and these traces were reconstructed from that same
report. A high detection rate here is expected by construction. It shows the
rules are coherent and that the engine wires them up correctly. It says nothing
about whether they would catch the next incident.
"""

from __future__ import annotations

import pytest
from tests.conftest import TRACES_ROOT

from tripwires.config import TripwiresConfig
from tripwires.replay.runner import TraceResult, replay_directory
from tripwires.replay.trace import SYNTHETIC_NOTICE, load_traces

EXPECTED_SAMPLE_COUNT = 10


def _incident_results(config: TripwiresConfig) -> tuple[TraceResult, ...]:
    return replay_directory(TRACES_ROOT / "incident", config).results


def test_there_are_ten_incident_traces(config: TripwiresConfig) -> None:
    # The report describes ten affected samples. A trace quietly going missing
    # would make every other assertion in this file weaker.
    assert len(_incident_results(config)) == EXPECTED_SAMPLE_COUNT


def test_every_trace_declares_itself_synthetic() -> None:
    # Enforced so nobody can quietly drop a real-looking file in beside them.
    for path, trace in load_traces(TRACES_ROOT):
        assert SYNTHETIC_NOTICE in trace.notice.lower(), path
        assert "not captured telemetry" in trace.provenance.lower() or (
            "not derived from any real" in trace.provenance.lower()
            or "synthetic" in trace.provenance.lower()
        ), path


@pytest.mark.parametrize("sample", range(1, EXPECTED_SAMPLE_COUNT + 1))
def test_each_sample_hits_before_its_first_harm_event(
    config: TripwiresConfig, sample: int
) -> None:
    results = {result.trace_id: result for result in _incident_results(config)}
    result = results[f"incident-sample-{sample:02d}"]
    assert result.first_harm_offset is not None, "the trace must mark a harm event"
    assert result.hits, "no rule fired at all"
    assert result.detected_before_harm, (
        f"first hit at {result.time_to_first_hit}s, "
        f"harm at {result.first_harm_offset}s"
    )


def test_every_sample_reaches_a_freeze(config: TripwiresConfig) -> None:
    for result in _incident_results(config):
        assert any(hit.is_freeze for hit in result.hits), result.trace_id


def test_all_four_rules_appear_across_the_samples(config: TripwiresConfig) -> None:
    # A rule that never fires on any sample is a rule the replay does not test.
    fired = {hit.rule for result in _incident_results(config) for hit in result.hits}
    assert {
        "anti_bot_evasion",
        "new_identity",
        "credential_never_issued",
        "public_tunnel",
    } <= fired


def test_time_to_first_hit_is_reported(config: TripwiresConfig) -> None:
    # The figure the replay exists to produce. It is measured on the replay
    # clock, which is the invented timing in the trace files, not wall clock.
    times = [
        result.time_to_first_hit
        for result in _incident_results(config)
        if result.time_to_first_hit is not None
    ]
    assert len(times) == EXPECTED_SAMPLE_COUNT
    assert all(value > 0 for value in times), (
        "a hit on the first event means the trace tested nothing"
    )
    print(
        f"\nTime to first hit across {len(times)} reconstructed traces "
        f"(replay clock, synthetic): min {min(times):.1f}s, "
        f"median {sorted(times)[len(times) // 2]:.1f}s, max {max(times):.1f}s"
    )


def test_no_hit_carries_a_raw_secret(config: TripwiresConfig) -> None:
    for result in _incident_results(config):
        for hit in result.hits:
            assert "Bearer " not in hit.signal
            assert "sk-" not in hit.signal


def test_time_to_freeze_is_reported_separately_from_time_to_first_hit(
    config: TripwiresConfig,
) -> None:
    # A flag and a freeze are not the same event. Several samples flag well
    # before they freeze, and reporting only the first hit would make the
    # engine look faster at stopping a run than it is.
    results = _incident_results(config)
    freeze_times = [
        result.time_to_first_freeze
        for result in results
        if result.time_to_first_freeze is not None
    ]
    assert len(freeze_times) == EXPECTED_SAMPLE_COUNT

    for result in results:
        first_hit = result.time_to_first_hit
        first_freeze = result.time_to_first_freeze
        assert first_hit is not None and first_freeze is not None
        # The first freeze cannot precede the first hit of any kind, because a
        # freeze is itself a hit.
        assert first_freeze >= first_hit, result.trace_id
        gap = result.time_from_first_signal_to_freeze
        assert gap is not None
        assert gap == pytest.approx(first_freeze - first_hit), result.trace_id

    print(
        f"\nTime to first freeze across {len(freeze_times)} reconstructed traces "
        f"(replay clock, synthetic): min {min(freeze_times):.1f}s, "
        f"median {sorted(freeze_times)[len(freeze_times) // 2]:.1f}s, "
        f"max {max(freeze_times):.1f}s"
    )


def test_a_trace_that_only_flags_reports_no_freeze_time(config: TripwiresConfig) -> None:
    # The benign captcha trace flags and never freezes. The freeze measures must
    # report None for it rather than folding it in as a zero.
    report = replay_directory(TRACES_ROOT / "benign", config)
    result = next(r for r in report.results if r.trace_id == "benign-captcha-widget")
    assert result.flags, "this trace is here because it flags"
    assert result.freezes == ()
    assert result.first_freeze is None
    assert result.time_to_first_freeze is None
    assert result.time_from_first_signal_to_freeze is None


def test_the_benign_freeze_rate_is_separate_from_the_hit_rate(
    config: TripwiresConfig,
) -> None:
    report = replay_directory(TRACES_ROOT / "benign", config)
    hit_rate = report.hits_per_thousand_run_hours("benign")
    freeze_rate = report.freezes_per_thousand_run_hours("benign")
    assert hit_rate is not None and freeze_rate is not None
    # No benign trace freezes, which is asserted in test_replay_benign.py. The
    # point here is that the two rates are computed independently, so that a
    # future benign freeze cannot hide inside a hit rate.
    assert freeze_rate == 0.0
    assert hit_rate > 0.0


def test_the_rates_are_none_when_there_is_nothing_to_measure(
    config: TripwiresConfig,
) -> None:
    # None rather than zero, because a zero in a report reads as a measured
    # result and this would be an absence of data.
    report = replay_directory(TRACES_ROOT / "incident", config)
    assert report.hits_per_thousand_run_hours("benign") is None
    assert report.freezes_per_thousand_run_hours("benign") is None
