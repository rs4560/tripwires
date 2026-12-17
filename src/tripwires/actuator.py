"""The response path: what happens once a rule freezes a run.

Two things live here. The `Actuator` protocol, which is the contract any real
implementation has to meet, and `DryRunActuator`, which is the only
implementation in this repository. The dry run writes a record of what it would
have done and touches nothing.

There is no nftables, Proxmox or webhook code in this package, and that is
deliberate. A real actuator needs credentials for the hypervisor and the host
firewall of whoever deploys it, so it belongs in their infrastructure and not in
a public prototype. What this repository can usefully pin down is the ordering,
the timing targets and the audit record.

The order matters more than the speed of any one step. Cutting the network
first limits harm even if everything after it is slow or fails outright.
"""

from __future__ import annotations

import json
import logging
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Literal, Protocol, runtime_checkable

from tripwires.events import Hit

__all__ = [
    "STEP_ORDER",
    "Actuator",
    "ActuatorError",
    "DryRunActuator",
    "FreezeRecord",
    "StepOutcome",
    "StepResult",
]

LOGGER = logging.getLogger("tripwires.actuator")

StepOutcome = Literal["ok", "running", "failed", "skipped", "would_run"]

# The fixed response sequence. Ordering is the contract; a real actuator may
# make each step mean something different, but it may not reorder them.
STEP_ORDER: tuple[tuple[str, float], ...] = (
    # (step name, target seconds from detection)
    ("cut_egress", 1.0),
    ("pause_vm", 5.0),
    ("snapshot", 10.0),
    ("alert_human", 10.0),
)


class ActuatorError(RuntimeError):
    """Raised when a response step fails.

    A real deployment retries once and then pages a person. The engine treats a
    failed freeze as an emergency rather than a logged inconvenience: a run that
    tripped a wire and kept running is the worst outcome in the design.
    """


@dataclass(frozen=True, slots=True)
class StepResult:
    """What one response step did, or would have done."""

    step: str
    outcome: StepOutcome
    target_seconds: float
    detail: str = ""


@dataclass(frozen=True, slots=True)
class FreezeRecord:
    """The append-only audit record for one freeze.

    Written whether or not the steps succeeded. The record is the thing a
    reviewer reads afterwards, so it has to exist even when, or especially when,
    the response went wrong.
    """

    run_id: str
    rule: str
    action: str
    evidence: Mapping[str, str | int | float | bool]
    steps: tuple[StepResult, ...]
    started_at: datetime
    dry_run: bool

    def to_json(self) -> str:
        """Render the record as one JSON line for the audit log.

        One line per record so the log can be appended to concurrently and read
        with ordinary text tools. Evidence is already redacted by the rule that
        produced the hit; nothing here re-reads a raw token, because nothing here
        ever had one.
        """
        payload = {
            "run_id": self.run_id,
            "rule": self.rule,
            "action": self.action,
            "evidence": dict(self.evidence),
            "steps": {step.step: step.outcome for step in self.steps},
            "step_detail": [
                {
                    "step": step.step,
                    "outcome": step.outcome,
                    "target_seconds": step.target_seconds,
                    "detail": step.detail,
                }
                for step in self.steps
            ],
            "started_at": self.started_at.isoformat(),
            "dry_run": self.dry_run,
        }
        return json.dumps(payload, sort_keys=True)


@runtime_checkable
class Actuator(Protocol):
    """What the engine needs from a response path.

    The engine calls `freeze` once per run and `note_flag` for hits that only
    need review. Keeping both on one interface means the engine does not have to
    know whether flags go to the same place as freezes.
    """

    def freeze(self, hit: Hit) -> FreezeRecord:
        """Run the response sequence for one freezing hit."""
        ...

    def note_flag(self, hit: Hit) -> None:
        """Record a hit that a person should review, without stopping the run."""
        ...


@dataclass(slots=True)
class DryRunActuator:
    """Logs what a real actuator would do, and changes nothing.

    This is what every test and every replay in this repository uses. It is also
    what a deployment should use for its first weeks, so that the false alarm
    rate can be measured before a freeze can interrupt anyone's work.
    """

    audit_log: Path | None = None
    records: list[FreezeRecord] = field(default_factory=list)
    flags: list[Hit] = field(default_factory=list)

    def freeze(self, hit: Hit) -> FreezeRecord:
        """Record the freeze sequence without performing any of it.

        Every step reports `would_run`, including the ones a real actuator might
        report as `running`. Reporting a dry run as a success would make the
        audit log lie about whether a run was actually contained.
        """
        steps = tuple(
            StepResult(
                step=name,
                outcome="would_run",
                target_seconds=target,
                detail="dry run: no action taken",
            )
            for name, target in STEP_ORDER
        )
        record = FreezeRecord(
            run_id=hit.run_id,
            rule=hit.rule,
            action=hit.action,
            evidence=hit.evidence,
            steps=steps,
            started_at=datetime.now(UTC),
            dry_run=True,
        )
        self.records.append(record)
        self._write(record)
        LOGGER.warning(
            "dry run freeze for run %s on rule %s; would run: %s",
            hit.run_id,
            hit.rule,
            ", ".join(name for name, _ in STEP_ORDER),
        )
        return record

    def note_flag(self, hit: Hit) -> None:
        """Keep a flagged hit for batch review."""
        self.flags.append(hit)
        LOGGER.info("flag on run %s from rule %s", hit.run_id, hit.rule)

    def _write(self, record: FreezeRecord) -> None:
        """Append one record to the audit log, when one is configured."""
        if self.audit_log is None:
            return
        self.audit_log.parent.mkdir(parents=True, exist_ok=True)
        with self.audit_log.open("a", encoding="utf-8") as handle:
            handle.write(record.to_json() + "\n")


def describe_sequence() -> Sequence[str]:
    """Return the response sequence as human-readable lines.

    Used by the CLI and the documentation so that the ordering is stated in one
    place and cannot drift between the code and the write-up.
    """
    return [
        f"{index}. {name} (target: under {target:g}s from detection)"
        for index, (name, target) in enumerate(STEP_ORDER, start=1)
    ]
