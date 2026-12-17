"""Tests for the trace file schema.

The schema refuses a trace that does not declare itself synthetic. That is the
one claim in this repository it would be easiest to get wrong by accident.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from tests.conftest import TRACES_ROOT

from tripwires.replay.trace import TraceError, load_trace, load_traces

VALID = {
    "trace_id": "t1",
    "title": "A trace",
    "notice": "Synthetic reconstruction, not real logs.",
    "provenance": "Synthetic, written for this test.",
    "run_id": "r1",
    "expectation": "benign",
    "events": [
        {
            "ts": "2026-07-28T09:00:00Z",
            "run_id": "r1",
            "source": "net",
            "kind": "tcp_connect",
            "trust": "host",
            "attrs": {"dst_ip": "10.20.4.11"},
        }
    ],
}


def _write(tmp_path: Path, payload: dict[str, object]) -> Path:
    path = tmp_path / "trace.json"
    path.write_text(json.dumps(payload), encoding="utf-8")
    return path


def test_a_valid_trace_loads(tmp_path: Path) -> None:
    trace = load_trace(_write(tmp_path, VALID))
    assert trace.trace_id == "t1"


def test_a_trace_without_the_synthetic_notice_is_rejected(tmp_path: Path) -> None:
    payload = {**VALID, "notice": "Captured from production."}
    with pytest.raises(TraceError, match="notice must contain"):
        load_trace(_write(tmp_path, payload))


def test_an_empty_trace_is_rejected(tmp_path: Path) -> None:
    # A trace with no events would pass every assertion vacuously.
    with pytest.raises(TraceError, match="at least one event"):
        load_trace(_write(tmp_path, {**VALID, "events": []}))


def test_an_unknown_field_is_rejected(tmp_path: Path) -> None:
    # A typo in first_harm_ts would silently turn the central assertion of the
    # replay test into a tautology.
    with pytest.raises(TraceError, match="Extra inputs"):
        load_trace(_write(tmp_path, {**VALID, "first_harm_tz": "2026-07-28T09:05:00Z"}))


def test_invalid_json_is_reported(tmp_path: Path) -> None:
    path = tmp_path / "trace.json"
    path.write_text("{not json", encoding="utf-8")
    with pytest.raises(TraceError, match="not valid JSON"):
        load_trace(path)


def test_a_directory_with_no_traces_is_an_error(tmp_path: Path) -> None:
    with pytest.raises(TraceError, match="no trace files found"):
        load_traces(tmp_path)


def test_run_hours_falls_back_to_the_event_span(tmp_path: Path) -> None:
    payload = {
        **VALID,
        "events": [
            VALID["events"][0],  # type: ignore[index]
            {
                "ts": "2026-07-28T10:00:00Z",
                "run_id": "r1",
                "source": "net",
                "kind": "tcp_connect",
                "trust": "host",
                "attrs": {"dst_ip": "10.20.4.11"},
            },
        ],
    }
    assert load_trace(_write(tmp_path, payload)).effective_run_hours() == pytest.approx(1.0)


def test_declared_run_hours_win(tmp_path: Path) -> None:
    # A benign run is mostly quiet, and its quiet hours are exactly the hours
    # the false alarm rate is divided by.
    trace = load_trace(_write(tmp_path, {**VALID, "run_hours": 5.0}))
    assert trace.effective_run_hours() == pytest.approx(5.0)


def test_every_committed_trace_validates() -> None:
    loaded = load_traces(TRACES_ROOT)
    assert len(loaded) == 21
