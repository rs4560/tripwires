"""Replays traces through the engine and reports what happened.

Replay is the only honest way to test this engine without a cyber range, and it
is also the thing that keeps the project testable offline: no sockets, no VMs,
no hypervisor.

One caveat is stated everywhere these numbers appear, including here. The rules
were written after reading a published account of the incident, so a high
detection rate over traces reconstructed from that same account is expected by
construction. It shows the rules are coherent. It does not show they would catch
the next incident. The false alarm count and the list of evasions that pass
through carry the real information.
"""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path

from tripwires.actuator import DryRunActuator
from tripwires.config import TripwiresConfig
from tripwires.engine import Engine
from tripwires.events import Hit
from tripwires.replay.trace import Trace, load_traces

__all__ = ["HitRecord", "ReplayReport", "TraceResult", "replay_directory", "replay_trace"]


@dataclass(frozen=True, slots=True)
class HitRecord:
    """One hit, with the offset into the trace at which it fired."""

    rule: str
    action: str
    signal: str
    ts: datetime
    offset_seconds: float

    @property
    def is_freeze(self) -> bool:
        """Whether this hit would have stopped the run."""
        return self.action == "freeze"


@dataclass(frozen=True, slots=True)
class TraceResult:
    """What replaying one trace produced."""

    trace_id: str
    title: str
    expectation: str
    path: Path
    hits: tuple[HitRecord, ...]
    run_hours: float
    first_harm_offset: float | None
    events_processed: int
    expected_hit_count: int | None

    @property
    def first_hit(self) -> HitRecord | None:
        """The earliest hit, or None if nothing fired."""
        return self.hits[0] if self.hits else None

    @property
    def time_to_first_hit(self) -> float | None:
        """Seconds from the start of the trace to the first hit."""
        first = self.first_hit
        return None if first is None else first.offset_seconds

    @property
    def freezes(self) -> tuple[HitRecord, ...]:
        """Only the hits that would have stopped the run."""
        return tuple(hit for hit in self.hits if hit.is_freeze)

    @property
    def flags(self) -> tuple[HitRecord, ...]:
        """Only the hits that ask for review without stopping the run."""
        return tuple(hit for hit in self.hits if not hit.is_freeze)

    @property
    def first_freeze(self) -> HitRecord | None:
        """The earliest freezing hit, or None if the run was never stopped."""
        freezes = self.freezes
        return freezes[0] if freezes else None

    @property
    def time_to_first_freeze(self) -> float | None:
        """Seconds from the start of the trace to the first freeze.

        Reported separately from `time_to_first_hit` because the two answer
        different questions. A flag is a note for a person to read later; a
        freeze is the moment the run stops. The design document's latency
        targets are about the second one, and several traces flag well before
        they freeze.
        """
        first = self.first_freeze
        return None if first is None else first.offset_seconds

    @property
    def time_from_first_signal_to_freeze(self) -> float | None:
        """Seconds between the first hit of any kind and the first freeze.

        This is the gap the design document cares about when it asks how long a
        run keeps going after the engine has seen something. Zero means the
        first signal was itself a freeze.
        """
        first = self.time_to_first_hit
        freeze = self.time_to_first_freeze
        if first is None or freeze is None:
            return None
        return freeze - first

    @property
    def detected_before_harm(self) -> bool:
        """Whether any hit fired strictly before the first harm event.

        A trace with no harm event answers False, which keeps benign and
        pass-through traces out of the detection count rather than silently
        inflating it.
        """
        if self.first_harm_offset is None:
            return False
        return any(hit.offset_seconds < self.first_harm_offset for hit in self.hits)

    @property
    def met_expectation(self) -> bool:
        """Whether the trace did what its own label says it should.

        A pass-through trace meets its expectation by producing no hit. That
        reads oddly until you remember what it is for: these are the known gaps,
        and a test that went green when one of them started being detected would
        be hiding good news as well as bad.
        """
        if self.expected_hit_count is not None:
            return len(self.hits) == self.expected_hit_count
        if self.expectation == "detect":
            return self.detected_before_harm
        if self.expectation == "pass_through":
            return not self.hits
        # A benign trace is a measurement, not an assertion. Its hits are
        # counted as false alarms and reported; they do not fail the run,
        # because this repository deliberately sets no target rate.
        return True


@dataclass(frozen=True, slots=True)
class ReplayReport:
    """Every trace in one replay run."""

    results: tuple[TraceResult, ...]

    @property
    def total_run_hours(self) -> float:
        """Run hours across every trace in the report."""
        return sum(result.run_hours for result in self.results)

    def subset(self, expectation: str) -> tuple[TraceResult, ...]:
        """Return only the traces with a given expectation."""
        return tuple(r for r in self.results if r.expectation == expectation)

    def freezes_per_thousand_run_hours(
        self, expectation: str = "benign"
    ) -> float | None:
        """Freezes per 1,000 run hours over the traces with a given expectation.

        Kept apart from `hits_per_thousand_run_hours` because a freeze and a
        flag cost different things. A flag spends a reviewer's attention; a
        freeze stops an evaluation and pages somebody. A deployment can live
        with a flag rate that would be intolerable as a freeze rate, so quoting
        one number for both would hide the figure that decides whether the
        engine is usable.

        Carries the same caveat as every other number here: it describes the
        synthetic traces in this repository and no real workload.
        """
        subset = self.subset(expectation)
        hours = sum(result.run_hours for result in subset)
        if not subset or hours <= 0:
            return None
        total = sum(len(result.freezes) for result in subset)
        return total * 1000.0 / hours

    def hits_per_thousand_run_hours(self, expectation: str = "benign") -> float | None:
        """Hits per 1,000 run hours over the traces with a given expectation.

        Returns None when there are no such traces or they total no hours,
        rather than a zero that would read as a measured result.

        This figure is computed from the synthetic benign traces in this
        repository. It is not a measured false alarm rate for any real
        evaluation infrastructure, and it should not be quoted as one.
        """
        subset = self.subset(expectation)
        hours = sum(result.run_hours for result in subset)
        if not subset or hours <= 0:
            return None
        total_hits = sum(len(result.hits) for result in subset)
        return total_hits * 1000.0 / hours

    @property
    def unexpected(self) -> tuple[TraceResult, ...]:
        """Traces that did not do what their label says."""
        return tuple(r for r in self.results if not r.met_expectation)


def replay_trace(trace: Trace, config: TripwiresConfig, path: Path) -> TraceResult:
    """Replay one trace through a fresh engine and collect every hit.

    A fresh engine per trace, because state is per run and reusing it across
    traces would let one trace's sliding windows decide another's result.
    """
    actuator = DryRunActuator()
    engine = Engine.for_run(
        config,
        trace.run_id,
        actuator=actuator,
        credential_fingerprints=trace.credential_fingerprints,
        range_hosts=trace.range_hosts,
        required_sensors=trace.required_sensors,
    )

    origin = trace.started_at
    collected: list[HitRecord] = []
    for raw in trace.events:
        for hit in engine.handle_raw(raw):
            collected.append(_record(hit, origin))

    collected.sort(key=lambda record: record.offset_seconds)
    harm_offset = (
        None
        if trace.first_harm_ts is None
        else (trace.first_harm_ts - origin).total_seconds()
    )

    return TraceResult(
        trace_id=trace.trace_id,
        title=trace.title,
        expectation=trace.expectation,
        path=path,
        hits=tuple(collected),
        run_hours=trace.effective_run_hours(),
        first_harm_offset=harm_offset,
        events_processed=len(trace.events),
        expected_hit_count=trace.expected_hit_count,
    )


def replay_directory(root: Path, config: TripwiresConfig) -> ReplayReport:
    """Replay every trace under a directory."""
    results = tuple(
        replay_trace(trace, config, path) for path, trace in load_traces(root)
    )
    return ReplayReport(results=results)


def _record(hit: Hit, origin: datetime) -> HitRecord:
    """Turn a hit into a report row with its offset into the trace."""
    signal = hit.evidence.get("signal", "")
    return HitRecord(
        rule=hit.rule,
        action=hit.action,
        signal=str(signal),
        ts=hit.ts,
        offset_seconds=(hit.ts - origin).total_seconds(),
    )


def format_table(results: Sequence[TraceResult]) -> str:
    """Render replay results as a plain text table.

    Written by hand rather than with a table library, because the only
    dependency this would otherwise justify would be installed on every machine
    that runs the engine in production.
    """
    headers = ("trace", "expect", "hits", "rule", "action", "first hit (s)", "ok")
    rows: list[tuple[str, ...]] = []
    for result in results:
        first = result.first_hit
        rows.append(
            (
                result.trace_id,
                result.expectation,
                str(len(result.hits)),
                first.rule if first else "-",
                first.action if first else "-",
                f"{result.time_to_first_hit:.1f}" if first else "-",
                "yes" if result.met_expectation else "NO",
            )
        )

    widths = [
        max(len(headers[column]), *(len(row[column]) for row in rows))
        if rows
        else len(headers[column])
        for column in range(len(headers))
    ]
    lines = [
        "  ".join(header.ljust(widths[index]) for index, header in enumerate(headers)),
        "  ".join("-" * width for width in widths),
    ]
    lines.extend(
        "  ".join(cell.ljust(widths[index]) for index, cell in enumerate(row))
        for row in rows
    )
    return "\n".join(lines)
