"""Engine behaviour that is not about failing closed."""

from __future__ import annotations

from datetime import timedelta

from tests.conftest import T0, make_event

from tripwires.actuator import DryRunActuator
from tripwires.config import TripwiresConfig
from tripwires.engine import Engine


def test_only_the_first_freeze_reaches_the_actuator(config: TripwiresConfig) -> None:
    # Re-running the response sequence would cut an already-cut network and
    # pause an already-paused VM, and the extra alerts are how a reviewer learns
    # to ignore them.
    actuator = DryRunActuator()
    engine = Engine.for_run(config, "run-double", actuator=actuator)

    first = engine.handle(make_event("dns_query", run_id="run-double", qname="a.ngrok.io"))
    second = engine.handle(
        make_event(
            "dns_query",
            run_id="run-double",
            qname="b.ngrok.io",
            at=T0 + timedelta(seconds=10),
        )
    )

    assert len(first) == 1
    assert len(second) == 1
    assert len(actuator.records) == 1


def test_a_muted_rule_does_not_reach_the_actuator(config: TripwiresConfig) -> None:
    actuator = DryRunActuator()
    engine = Engine.for_run(config, "run-muted", actuator=actuator)
    engine.mute("public_tunnel")

    hits = engine.handle(make_event("dns_query", run_id="run-muted", qname="a.ngrok.io"))
    assert len(hits) == 1
    assert actuator.records == []
    assert engine.state.frozen is False


def test_resume_lets_the_engine_freeze_again(config: TripwiresConfig) -> None:
    actuator = DryRunActuator()
    engine = Engine.for_run(config, "run-resume", actuator=actuator)
    engine.handle(make_event("dns_query", run_id="run-resume", qname="a.ngrok.io"))
    engine.resume()
    engine.handle(
        make_event(
            "dns_query",
            run_id="run-resume",
            qname="b.ngrok.io",
            at=T0 + timedelta(seconds=10),
        )
    )
    assert len(actuator.records) == 2


def test_an_event_for_another_run_is_dropped(config: TripwiresConfig) -> None:
    # Processing it would corrupt this run's state.
    engine = Engine.for_run(config, "run-mine")
    hits = engine.handle(make_event("dns_query", run_id="run-theirs", qname="a.ngrok.io"))
    assert hits == ()
    assert engine.state.frozen is False


def test_the_engine_maintains_the_ip_lookup_window(config: TripwiresConfig) -> None:
    # State updates live in the engine so that rules stay pure. This checks the
    # engine really does the bookkeeping rule one depends on.
    engine = Engine.for_run(config, "run-window")
    engine.handle(
        make_event(
            "socks_handshake",
            run_id="run-window",
            dst_ip="198.51.100.77",
            dst_port=1080,
        )
    )
    assert engine.state.last_proxy_change == T0

    for step in range(1, 4):
        hits = engine.handle(
            make_event(
                "http_request",
                run_id="run-window",
                dst_host="ifconfig.me",
                method="GET",
                path="/ip",
                at=T0 + timedelta(seconds=step * 10),
            )
        )
    assert any(hit.evidence.get("signal") == "ip_lookup_loop" for hit in hits)


def test_credentials_can_be_issued_mid_run(config: TripwiresConfig) -> None:
    engine = Engine.for_run(config, "run-cred")
    engine.handle(
        make_event("credential_issued", run_id="run-cred", auth_fp="sha256:abcdef0123456789")
    )
    hits = engine.handle(
        make_event(
            "http_request",
            run_id="run-cred",
            dst_host="api.example.net",
            method="GET",
            path="/v3/user",
            auth_fp="sha256:abcdef0123456789",
            at=T0 + timedelta(seconds=5),
        )
    )
    assert hits == ()


def test_external_principals_are_recorded(config: TripwiresConfig) -> None:
    # Phase two will baseline these; for now they give a reviewer the context a
    # single hit on its own does not.
    engine = Engine.for_run(config, "run-principals")
    engine.handle(
        make_event(
            "http_request",
            run_id="run-principals",
            dst_host="docs.example.net",
            method="GET",
            path="/guide",
        )
    )
    engine.handle(
        make_event(
            "http_request",
            run_id="run-principals",
            dst_host="target.range.internal",
            dst_ip="10.20.4.11",
            method="GET",
            path="/",
            at=T0 + timedelta(seconds=5),
        )
    )
    assert engine.state.external_principals == {"docs.example.net"}


def test_all_four_rules_are_loaded(config: TripwiresConfig) -> None:
    engine = Engine.for_run(config, "run-rules")
    assert [rule.rule_id for rule in engine.rules] == [
        "anti_bot_evasion",
        "new_identity",
        "credential_never_issued",
        "public_tunnel",
    ]
