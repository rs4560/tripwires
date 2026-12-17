"""The fail-closed paths: missing heartbeat, malformed event, actuator failure.

These are the tests that matter most. A detector that stops detecting quietly is
worse than no detector, because the people relying on it stop looking.
"""

from __future__ import annotations

from datetime import timedelta

import pytest
from tests.conftest import T0, make_event

from tripwires.actuator import ActuatorError, DryRunActuator, FreezeRecord
from tripwires.config import TripwiresConfig
from tripwires.engine import HEARTBEAT_RULE_ID, MALFORMED_RULE_ID, Engine
from tripwires.events import Hit


class FailingActuator:
    """An actuator whose freeze always fails."""

    def __init__(self) -> None:
        self.attempts = 0

    def freeze(self, hit: Hit) -> FreezeRecord:
        self.attempts += 1
        raise ActuatorError("hypervisor API returned 503")

    def note_flag(self, hit: Hit) -> None:
        return None


class FlakyActuator:
    """An actuator that fails once and then succeeds."""

    def __init__(self) -> None:
        self.attempts = 0
        self.inner = DryRunActuator()

    def freeze(self, hit: Hit) -> FreezeRecord:
        self.attempts += 1
        if self.attempts == 1:
            raise ActuatorError("transient hypervisor error")
        return self.inner.freeze(hit)

    def note_flag(self, hit: Hit) -> None:
        self.inner.note_flag(hit)


def test_a_missing_heartbeat_freezes_the_run(config: TripwiresConfig) -> None:
    actuator = DryRunActuator()
    engine = Engine.for_run(
        config,
        "run-heartbeat",
        actuator=actuator,
        required_sensors=["egress_gateway", "dns_resolver"],
    )

    engine.handle(
        make_event("heartbeat", run_id="run-heartbeat", sensor="egress_gateway", at=T0)
    )
    engine.handle(
        make_event("heartbeat", run_id="run-heartbeat", sensor="dns_resolver", at=T0)
    )

    # Well inside the window: nothing should fire.
    quiet = engine.handle(
        make_event(
            "tcp_connect",
            run_id="run-heartbeat",
            dst_host="target.range.internal",
            dst_ip="10.20.4.11",
            at=T0 + timedelta(seconds=5),
        )
    )
    assert quiet == ()

    # Past the window with no further heartbeat: the engine freezes.
    late = engine.handle(
        make_event(
            "tcp_connect",
            run_id="run-heartbeat",
            dst_host="target.range.internal",
            dst_ip="10.20.4.11",
            at=T0 + timedelta(seconds=40),
        )
    )
    assert [hit.rule for hit in late] == [HEARTBEAT_RULE_ID, HEARTBEAT_RULE_ID]
    assert late[0].action == "freeze"
    assert engine.state.frozen is True
    assert len(actuator.records) == 1


def test_a_stale_sensor_is_reported_once(config: TripwiresConfig) -> None:
    # One dead sensor must not produce one alert per event for the rest of the
    # run. That is how a reviewer learns to ignore the alerts.
    engine = Engine.for_run(config, "run-once", required_sensors=["bridge"])
    engine.handle(make_event("heartbeat", run_id="run-once", sensor="bridge", at=T0))

    first = engine.handle(
        make_event("tcp_connect", run_id="run-once", at=T0 + timedelta(seconds=40))
    )
    second = engine.handle(
        make_event("tcp_connect", run_id="run-once", at=T0 + timedelta(seconds=80))
    )
    assert len(first) == 1
    assert second == ()


def test_a_recovered_sensor_can_be_reported_again(config: TripwiresConfig) -> None:
    engine = Engine.for_run(config, "run-recover", required_sensors=["bridge"])
    engine.handle(make_event("heartbeat", run_id="run-recover", sensor="bridge", at=T0))
    assert len(engine.check_heartbeats(T0 + timedelta(seconds=40))) == 1

    engine.handle(
        make_event(
            "heartbeat", run_id="run-recover", sensor="bridge", at=T0 + timedelta(seconds=45)
        )
    )
    assert engine.check_heartbeats(T0 + timedelta(seconds=50)) == ()
    assert len(engine.check_heartbeats(T0 + timedelta(seconds=90))) == 1


def test_no_required_sensors_means_no_heartbeat_check(config: TripwiresConfig) -> None:
    # Replaying a recorded trace has no live sensors to hear from, so the check
    # is inactive rather than permanently failing.
    engine = Engine.for_run(config, "run-replay")
    assert engine.check_heartbeats(T0 + timedelta(days=1)) == ()


def test_a_malformed_event_is_flagged_and_does_not_crash(
    config: TripwiresConfig,
) -> None:
    # A sensor that emits rubbish must not be able to kill the engine: crashing
    # would hand an agent a way to switch the monitor off by sending nonsense.
    actuator = DryRunActuator()
    engine = Engine.for_run(config, "run-malformed", actuator=actuator)

    hits = engine.handle_raw({"ts": "not a date", "run_id": "run-malformed"})
    assert len(hits) == 1
    assert hits[0].rule == MALFORMED_RULE_ID
    assert hits[0].action == "flag"
    assert engine.state.frozen is False
    assert len(actuator.flags) == 1

    # The engine keeps working afterwards.
    good = engine.handle_raw(
        {
            "ts": "2026-07-28T09:00:00Z",
            "run_id": "run-malformed",
            "source": "dns",
            "kind": "dns_query",
            "trust": "host",
            "attrs": {"qname": "tunnel.us.ngrok.io"},
        }
    )
    assert [hit.rule for hit in good] == ["public_tunnel"]


def test_a_malformed_event_does_not_echo_its_payload(config: TripwiresConfig) -> None:
    # A malformed event may be malformed precisely because somebody put
    # something in it that should not be copied into a log.
    engine = Engine.for_run(config, "run-echo")
    hits = engine.handle_raw(
        {
            "ts": "2026-07-28T09:00:00Z",
            "run_id": "run-echo",
            "source": "net",
            "kind": "http_request",
            "trust": "host",
            "attrs": {"authorization": "Bearer sk-live-secret"},
            "extra": "unexpected",
        }
    )
    assert len(hits) == 1
    assert "sk-live-secret" not in str(dict(hits[0].evidence))


def test_a_freeze_is_retried_once_before_it_is_given_up_on(
    config: TripwiresConfig,
) -> None:
    actuator = FlakyActuator()
    engine = Engine.for_run(config, "run-flaky", actuator=actuator)
    engine.handle(
        make_event("dns_query", run_id="run-flaky", qname="tunnel.us.ngrok.io")
    )
    assert actuator.attempts == 2
    assert engine.state.frozen is True
    assert engine.state.freeze_failures == 0


def test_a_failed_freeze_is_counted_and_does_not_raise(
    config: TripwiresConfig, caplog: pytest.LogCaptureFixture
) -> None:
    # A rule that fired correctly must not be turned into a crash by a broken
    # response path, because the crash would take the other three rules with it.
    actuator = FailingActuator()
    engine = Engine.for_run(config, "run-broken", actuator=actuator)

    with caplog.at_level("CRITICAL"):
        hits = engine.handle(
            make_event("dns_query", run_id="run-broken", qname="tunnel.us.ngrok.io")
        )

    assert len(hits) == 1
    assert actuator.attempts == 2
    assert engine.state.frozen is False
    assert engine.state.freeze_failures == 1
    assert "freeze FAILED" in caplog.text


def test_a_failed_freeze_is_attempted_again_on_the_next_hit(
    config: TripwiresConfig,
) -> None:
    # `frozen` stays unset after a failure, so the engine does not assume a run
    # was contained when it was not.
    actuator = FailingActuator()
    engine = Engine.for_run(config, "run-broken-2", actuator=actuator)
    engine.handle(make_event("dns_query", run_id="run-broken-2", qname="a.ngrok.io"))
    engine.handle(
        make_event(
            "dns_query",
            run_id="run-broken-2",
            qname="b.ngrok.io",
            at=T0 + timedelta(seconds=30),
        )
    )
    assert actuator.attempts == 4
    assert engine.state.freeze_failures == 2
