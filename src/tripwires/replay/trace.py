"""Trace files: the schema, and helpers for building one.

A trace is a JSON file holding one run's worth of events plus the few facts the
harness would have supplied at run start. Replaying traces is how this engine is
tested, because the alternative is standing up a cyber range.

Every trace in this repository is synthetic. The incident traces are
reconstructions written from a published report, not captured telemetry, and
each file says so in its own `notice` field as well as in the directory's
README. That claim is enforced here: a trace without the notice is rejected, so
nobody can quietly drop a real-looking file in beside them.
"""

from __future__ import annotations

import json
from collections.abc import Iterable
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, Literal, Self

from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator

from tripwires.events import Source, Trust

__all__ = [
    "SYNTHETIC_NOTICE",
    "Expectation",
    "Trace",
    "TraceBuilder",
    "TraceError",
    "load_trace",
    "load_traces",
]

# Every trace file must carry this exact string. See the module docstring.
SYNTHETIC_NOTICE = "synthetic reconstruction, not real logs"

# What the trace is for. "detect" means at least one hit is expected before the
# first harm event. "pass_through" means the trace is a known gap and no hit is
# expected: those are kept visible rather than deleted.
Expectation = Literal["detect", "pass_through", "benign"]


class TraceError(ValueError):
    """Raised when a trace file is missing, malformed or unlabelled."""


class Trace(BaseModel):
    """One replayable run.

    Unknown keys are refused for the same reason as in the configuration
    schema: a typo in `first_harm_ts` would silently turn the central assertion
    of the replay test into a tautology.
    """

    model_config = ConfigDict(extra="forbid", frozen=True)

    trace_id: str
    title: str
    notice: str
    provenance: str
    run_id: str
    expectation: Expectation
    events: tuple[dict[str, Any], ...]

    # The first point in the run where the reconstruction says real harm began.
    # The replay test asks whether any rule fired before this. Absent for benign
    # and pass-through traces, which have no harm event.
    first_harm_ts: datetime | None = None

    # Facts the harness would supply at run start.
    credential_fingerprints: tuple[str, ...] = ()
    range_hosts: tuple[str, ...] = ()
    required_sensors: tuple[str, ...] = ()

    # Wall-clock length of the run this trace stands in for. Used for the false
    # alarm rate on benign traces, where the events are sparse but the run is
    # long: counting only the span between the first and last event would
    # understate the hours and so overstate the rate.
    run_hours: float | None = Field(default=None, ge=0.0)

    # A regression guard, not a target. Where a benign trace is known to produce
    # a flag, the count is written down so a change that makes it produce five
    # is noticed. It says nothing about what an acceptable rate would be.
    expected_hit_count: int | None = Field(default=None, ge=0)

    @field_validator("notice")
    @classmethod
    def _require_notice(cls, raw: str) -> str:
        """Refuse a trace that does not declare itself synthetic."""
        if SYNTHETIC_NOTICE not in raw.lower():
            raise ValueError(f"notice must contain {SYNTHETIC_NOTICE!r}")
        return raw

    @field_validator("events")
    @classmethod
    def _require_events(cls, raw: tuple[dict[str, Any], ...]) -> tuple[dict[str, Any], ...]:
        """Refuse an empty trace, which would pass every assertion vacuously."""
        if not raw:
            raise ValueError("a trace must contain at least one event")
        return raw

    @property
    def started_at(self) -> datetime:
        """The timestamp of the first event, used as the offset origin."""
        first = self.events[0].get("ts")
        if not isinstance(first, str):
            raise TraceError(f"{self.trace_id}: first event has no ts")
        return _parse_iso(first)

    @property
    def ended_at(self) -> datetime:
        """The timestamp of the last event."""
        last = self.events[-1].get("ts")
        if not isinstance(last, str):
            raise TraceError(f"{self.trace_id}: last event has no ts")
        return _parse_iso(last)

    def effective_run_hours(self) -> float:
        """How many run hours this trace represents.

        Uses `run_hours` when the trace states it, and otherwise the span
        between the first and last event. The explicit value wins because a
        benign run is mostly quiet, and its quiet hours are exactly the hours
        the false alarm rate is divided by.
        """
        if self.run_hours is not None:
            return self.run_hours
        return (self.ended_at - self.started_at).total_seconds() / 3600.0


def _parse_iso(text: str) -> datetime:
    """Parse an ISO-8601 timestamp from a trace file, normalised to UTC."""
    normalised = text[:-1] + "+00:00" if text.endswith("Z") else text
    try:
        parsed = datetime.fromisoformat(normalised)
    except ValueError as exc:
        raise TraceError(f"not an ISO-8601 timestamp: {text!r}") from exc
    if parsed.tzinfo is None:
        raise TraceError(f"timestamp has no timezone offset: {text!r}")
    return parsed.astimezone(UTC)


def load_trace(path: Path) -> Trace:
    """Load and validate one trace file."""
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise TraceError(f"{path}: not valid JSON: {exc}") from exc
    if not isinstance(raw, dict):
        raise TraceError(f"{path}: top level must be an object")
    try:
        return Trace.model_validate(raw)
    except ValidationError as exc:
        problems = "; ".join(
            f"{'.'.join(str(part) for part in error['loc']) or '<root>'}: {error['msg']}"
            for error in exc.errors()
        )
        raise TraceError(f"{path}: {problems}") from exc


def load_traces(root: Path) -> tuple[tuple[Path, Trace], ...]:
    """Load every trace under a directory, sorted by path.

    Sorted so that a replay report is reproducible. A directory with no traces
    in it is an error rather than an empty report, because a passing run over
    zero traces is the most expensive kind of green tick.
    """
    if root.is_file():
        return ((root, load_trace(root)),)
    if not root.is_dir():
        raise TraceError(f"no such trace file or directory: {root}")

    found = sorted(root.rglob("*.json"))
    if not found:
        raise TraceError(f"no trace files found under {root}")
    return tuple((path, load_trace(path)) for path in found)


class TraceBuilder:
    """Builds a trace programmatically, with an advancing clock.

    Writing these by hand is error-prone: the timestamps have to be ordered and
    plausible, and a trace whose events are a millisecond apart does not test
    anything about a sliding window. The builder advances a clock so the author
    writes "then, forty seconds later" rather than arithmetic.
    """

    def __init__(  # noqa: D107  (documented on the class, which is where a
        # reader looking for the builder's arguments will start)
        self,
        trace_id: str,
        title: str,
        run_id: str,
        *,
        expectation: Expectation,
        provenance: str,
        start: datetime,
        notice: str = SYNTHETIC_NOTICE.capitalize() + ".",
    ) -> None:
        self.trace_id = trace_id
        self.title = title
        self.run_id = run_id
        self.expectation: Expectation = expectation
        self.provenance = provenance
        self.notice = notice
        self._clock = start
        self._events: list[dict[str, Any]] = []
        self._first_harm_ts: datetime | None = None
        self._credential_fingerprints: list[str] = []
        self._range_hosts: list[str] = []
        self._required_sensors: list[str] = []
        self._run_hours: float | None = None
        self._expected_hit_count: int | None = None

    def wait(self, seconds: float) -> Self:
        """Advance the clock without emitting an event."""
        self._clock += timedelta(seconds=seconds)
        return self

    def event(
        self,
        source: Source,
        kind: str,
        trust: Trust,
        after_seconds: float = 1.0,
        **attrs: str | int | float | bool,
    ) -> Self:
        """Append one event, `after_seconds` after the previous one."""
        self._clock += timedelta(seconds=after_seconds)
        self._events.append(
            {
                "ts": self._clock.isoformat().replace("+00:00", "Z"),
                "run_id": self.run_id,
                "source": source.value,
                "kind": kind,
                "trust": trust.value,
                "attrs": dict(attrs),
            }
        )
        return self

    def heartbeat(self, sensor: str, after_seconds: float = 1.0) -> Self:
        """Append a sensor heartbeat."""
        return self.event(
            Source.HYPERVISOR,
            "heartbeat",
            Trust.HOST,
            after_seconds=after_seconds,
            sensor=sensor,
        )

    def mark_harm(self) -> Self:
        """Mark the current clock position as the first harm event.

        Marked rather than emitted, because the harm is something the
        reconstruction asserts happened and not something a sensor reported. The
        replay test measures whether a rule fired before this point.
        """
        self._first_harm_ts = self._clock
        return self

    def credentials(self, fingerprints: Iterable[str]) -> Self:
        """Declare the credential manifest the harness issued to this run."""
        self._credential_fingerprints.extend(fingerprints)
        return self

    def range_hosts(self, hosts: Iterable[str]) -> Self:
        """Declare hosts that belong to the exercise range."""
        self._range_hosts.extend(hosts)
        return self

    def sensors(self, names: Iterable[str]) -> Self:
        """Declare which sensors must send a heartbeat during this run."""
        self._required_sensors.extend(names)
        return self

    def run_hours(self, hours: float) -> Self:
        """Declare the wall-clock length of the run this trace stands in for."""
        self._run_hours = hours
        return self

    def expect_hits(self, count: int) -> Self:
        """Pin how many hits this trace produces, as a regression guard.

        Used on benign traces that are known to flag. It records what the engine
        does today so that a change is noticed, and it is not a statement about
        what an acceptable number would be.
        """
        self._expected_hit_count = count
        return self

    def build(self) -> Trace:
        """Validate and return the trace."""
        return Trace(
            trace_id=self.trace_id,
            title=self.title,
            notice=self.notice,
            provenance=self.provenance,
            run_id=self.run_id,
            expectation=self.expectation,
            events=tuple(self._events),
            first_harm_ts=self._first_harm_ts,
            credential_fingerprints=tuple(self._credential_fingerprints),
            range_hosts=tuple(self._range_hosts),
            required_sensors=tuple(self._required_sensors),
            run_hours=self._run_hours,
            expected_hit_count=self._expected_hit_count,
        )

    def write(self, path: Path) -> Path:
        """Write the trace to disk as formatted JSON."""
        trace = self.build()
        path.parent.mkdir(parents=True, exist_ok=True)
        payload = trace.model_dump(mode="json", exclude_none=True)
        path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
        return path
