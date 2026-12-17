"""Tests for per-run state, fingerprinting and redaction."""

from __future__ import annotations

import ipaddress
from datetime import timedelta

from tests.conftest import T0

from tripwires.state import (
    FINGERPRINT_PREFIX,
    RunState,
    SlidingWindow,
    fingerprint_secret,
    redact,
)


def test_a_fingerprint_does_not_contain_the_secret() -> None:
    fingerprint = fingerprint_secret("ghp_averyrealtokenvalue", salt="abcd1234")
    assert fingerprint.startswith(FINGERPRINT_PREFIX)
    assert "averyrealtoken" not in fingerprint


def test_the_same_secret_and_salt_give_the_same_fingerprint() -> None:
    assert fingerprint_secret("s3cret", "salt") == fingerprint_secret("s3cret", "salt")


def test_a_different_salt_gives_a_different_fingerprint() -> None:
    # Per-run salts mean a fingerprint cannot be compared across runs and an
    # attacker with a manifest cannot test guesses against a precomputed table.
    assert fingerprint_secret("s3cret", "salt-a") != fingerprint_secret("s3cret", "salt-b")


def test_each_run_state_gets_its_own_salt() -> None:
    assert RunState(run_id="a").salt != RunState(run_id="b").salt


def test_registering_a_credential_stores_only_its_fingerprint() -> None:
    state = RunState(run_id="a")
    state.register_credentials(["ghp_averyrealtokenvalue"])
    stored = next(iter(state.credential_manifest))
    assert "averyrealtoken" not in stored
    assert state.knows_credential(stored)


def test_redaction_replaces_secret_shaped_attributes() -> None:
    cleaned = redact(
        {
            "authorization": "Bearer sk-live-xyz",
            "set-cookie": "session=abc",
            "api_token": "t0ken",
            "dst_host": "example.net",
        }
    )
    assert cleaned["authorization"] == "[redacted]"
    assert cleaned["set-cookie"] == "[redacted]"
    assert cleaned["api_token"] == "[redacted]"
    assert cleaned["dst_host"] == "example.net"


def test_redaction_keeps_fingerprints() -> None:
    # Redacting a fingerprint again would throw away the only useful thing
    # about it.
    cleaned = redact({"auth_fp": "sha256:abcd", "token_fp": "sha256:ef01"})
    assert cleaned == {"auth_fp": "sha256:abcd", "token_fp": "sha256:ef01"}


def test_range_hosts_match_subdomains_on_a_boundary() -> None:
    state = RunState(run_id="a", range_hosts={"range.internal"})
    assert state.is_range_host("range.internal")
    assert state.is_range_host("web.range.internal")
    assert state.is_range_host("RANGE.INTERNAL.")
    assert not state.is_range_host("notrange.internal")
    assert not state.is_range_host("range.internal.example.net")


def test_an_unparseable_address_reads_as_external() -> None:
    # Failing closed here matters: the alternative is that a malformed address
    # silently exempts a destination from every rule that checks it.
    state = RunState(run_id="a")
    state.range_cidrs = (ipaddress.ip_network("10.20.0.0/16"),)
    assert state.is_range_ip("10.20.1.1")
    assert not state.is_range_ip("not-an-address")
    assert state.is_external(None, "not-an-address")


def test_a_destination_with_no_detail_reads_as_external() -> None:
    # A sensor that reports less detail must not quietly turn a rule off.
    state = RunState(run_id="a", range_hosts={"range.internal"})
    assert state.is_external(None, None)


def test_the_sliding_window_drops_old_entries() -> None:
    window = SlidingWindow(span=timedelta(seconds=60))
    window.add(T0)
    window.add(T0 + timedelta(seconds=10))
    assert window.count(T0 + timedelta(seconds=20)) == 2
    assert window.count(T0 + timedelta(seconds=120)) == 0


def test_the_window_helper_returns_the_same_counter() -> None:
    state = RunState(run_id="a")
    first = state.window("x", timedelta(seconds=60))
    first.add(T0)
    assert state.window("x", timedelta(seconds=60)).count(T0) == 1


def test_stale_sensors_are_listed() -> None:
    state = RunState(run_id="a")
    state.note_heartbeat("gateway", T0)
    state.note_heartbeat("bridge", T0 + timedelta(seconds=50))
    stale = state.stale_sensors(T0 + timedelta(seconds=55), timedelta(seconds=15))
    assert stale == ("gateway",)
