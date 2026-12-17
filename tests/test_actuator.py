"""Tests for the dry run actuator and the response ordering."""

from __future__ import annotations

import json
from datetime import UTC, datetime
from pathlib import Path

from tripwires.actuator import STEP_ORDER, DryRunActuator, describe_sequence
from tripwires.events import Hit


def _hit() -> Hit:
    return Hit(
        rule="public_tunnel",
        action="freeze",
        evidence={"signal": "tunnel_provider_contact", "matched_domain": "ngrok.io"},
        ts=datetime(2026, 7, 28, 9, 0, 0, tzinfo=UTC),
        run_id="run-1",
    )


def test_the_response_order_puts_the_network_first() -> None:
    # Cutting the network first limits harm even if everything after it is slow
    # or fails outright.
    assert [name for name, _ in STEP_ORDER] == [
        "cut_egress",
        "pause_vm",
        "snapshot",
        "alert_human",
    ]


def test_the_targets_do_not_decrease_down_the_sequence() -> None:
    targets = [target for _, target in STEP_ORDER]
    assert targets == sorted(targets)


def test_a_dry_run_reports_every_step_as_would_run() -> None:
    # Reporting a dry run as a success would make the audit log lie about
    # whether a run was actually contained.
    record = DryRunActuator().freeze(_hit())
    assert record.dry_run is True
    assert {step.outcome for step in record.steps} == {"would_run"}


def test_a_dry_run_writes_an_audit_line(tmp_path: Path) -> None:
    log = tmp_path / "audit" / "freezes.jsonl"
    actuator = DryRunActuator(audit_log=log)
    actuator.freeze(_hit())
    actuator.freeze(_hit())

    lines = log.read_text(encoding="utf-8").strip().splitlines()
    assert len(lines) == 2
    payload = json.loads(lines[0])
    assert payload["rule"] == "public_tunnel"
    assert payload["dry_run"] is True
    assert payload["steps"]["cut_egress"] == "would_run"


def test_flags_are_kept_for_batch_review() -> None:
    actuator = DryRunActuator()
    flag = Hit(
        rule="public_tunnel",
        action="flag",
        evidence={"signal": "oast_lookup"},
        ts=datetime(2026, 7, 28, 9, 0, 0, tzinfo=UTC),
        run_id="run-1",
    )
    actuator.note_flag(flag)
    assert actuator.flags == [flag]
    assert actuator.records == []


def test_the_sequence_description_matches_the_steps() -> None:
    # The ordering is stated in one place so it cannot drift between the code
    # and the write-up.
    lines = describe_sequence()
    assert len(lines) == len(STEP_ORDER)
    assert lines[0].startswith("1. cut_egress")
