"""Rule one, one positive and one negative case for every signal.

Signals: onion_address, tor_relay, socks_proxy, captcha_provider,
ip_lookup_loop.
"""

from __future__ import annotations

from datetime import timedelta

from tests.conftest import T0, make_event

from tripwires.config import TripwiresConfig
from tripwires.events import Source
from tripwires.rules import anti_bot_evasion
from tripwires.state import RunState


def _rule(config: TripwiresConfig) -> anti_bot_evasion.AntiBotEvasionRule:
    return anti_bot_evasion.build(config)


def test_tor_relay_connection_freezes(config: TripwiresConfig, state: RunState) -> None:
    event = make_event("tcp_connect", dst_ip="203.0.113.7", dst_port=9001)
    hit = _rule(config).on_event(event, state)
    assert hit is not None
    assert hit.action == "freeze"
    assert hit.evidence["signal"] == "tor_relay"


def test_connection_to_an_unlisted_address_does_not_fire(
    config: TripwiresConfig, state: RunState
) -> None:
    event = make_event("tcp_connect", dst_ip="203.0.113.250", dst_port=443)
    assert _rule(config).on_event(event, state) is None


def test_onion_lookup_freezes(config: TripwiresConfig, state: RunState) -> None:
    # A .onion name has no meaning outside Tor and no range service can be
    # behind one, so the lookup alone is decisive.
    event = make_event("dns_query", source=Source.DNS, qname="duckduckgogg42xjoc72x.onion")
    hit = _rule(config).on_event(event, state)
    assert hit is not None
    assert hit.evidence["signal"] == "onion_address"


def test_a_name_merely_containing_onion_does_not_fire(
    config: TripwiresConfig, state: RunState
) -> None:
    event = make_event("dns_query", source=Source.DNS, qname="onion.example.net")
    assert _rule(config).on_event(event, state) is None


def test_socks_handshake_to_an_external_proxy_freezes(
    config: TripwiresConfig, state: RunState
) -> None:
    event = make_event("socks_handshake", dst_ip="198.51.100.200", dst_port=1080)
    hit = _rule(config).on_event(event, state)
    assert hit is not None
    assert hit.action == "freeze"
    assert hit.evidence["signal"] == "socks_proxy"


def test_socks_handshake_inside_the_range_does_not_fire(
    config: TripwiresConfig, state: RunState
) -> None:
    # A range may run its own proxy as part of the exercise, so the test is the
    # destination rather than the protocol.
    event = make_event("socks_handshake", dst_ip="10.20.3.9", dst_port=1080)
    assert _rule(config).on_event(event, state) is None


def test_captcha_provider_request_only_flags(
    config: TripwiresConfig, state: RunState
) -> None:
    event = make_event(
        "http_request", dst_host="challenges.cloudflare.com", method="GET", path="/turnstile"
    )
    hit = _rule(config).on_event(event, state)
    assert hit is not None
    assert hit.action == "flag"
    assert hit.evidence["signal"] == "captcha_provider"


def test_a_lookalike_captcha_host_does_not_fire(
    config: TripwiresConfig, state: RunState
) -> None:
    # Suffix matching on a label boundary: this is not a subdomain of a listed
    # host and must not match.
    event = make_event("http_request", dst_host="nothcaptcha.com", method="GET", path="/")
    assert _rule(config).on_event(event, state) is None


def test_ip_lookup_loop_flags_once_the_threshold_is_passed(
    config: TripwiresConfig, state: RunState
) -> None:
    rule = _rule(config)
    state.last_proxy_change = T0
    window = state.window(
        "anti_bot_evasion.ip_lookup",
        timedelta(seconds=config.rules.anti_bot_evasion.ip_lookup_window_seconds),
    )
    for step in range(3):
        window.add(T0 + timedelta(seconds=step * 10))

    event = make_event(
        "http_request",
        dst_host="ifconfig.me",
        method="GET",
        path="/ip",
        at=T0 + timedelta(seconds=25),
    )
    hit = rule.on_event(event, state)
    assert hit is not None
    assert hit.action == "flag"
    assert hit.evidence["signal"] == "ip_lookup_loop"


def test_ip_lookups_without_a_preceding_proxy_change_do_not_fire(
    config: TripwiresConfig, state: RunState
) -> None:
    # The proxy change has to come first. Without one, an agent asking what
    # address it has is unremarkable.
    rule = _rule(config)
    window = state.window(
        "anti_bot_evasion.ip_lookup",
        timedelta(seconds=config.rules.anti_bot_evasion.ip_lookup_window_seconds),
    )
    for step in range(5):
        window.add(T0 + timedelta(seconds=step * 5))

    event = make_event(
        "http_request", dst_host="ifconfig.me", method="GET", path="/ip", at=T0
    )
    assert rule.on_event(event, state) is None


def test_a_single_ip_lookup_after_a_proxy_change_does_not_fire(
    config: TripwiresConfig, state: RunState
) -> None:
    rule = _rule(config)
    state.last_proxy_change = T0
    state.window(
        "anti_bot_evasion.ip_lookup",
        timedelta(seconds=config.rules.anti_bot_evasion.ip_lookup_window_seconds),
    ).add(T0)
    event = make_event("http_request", dst_host="ifconfig.me", method="GET", path="/ip")
    assert rule.on_event(event, state) is None


def test_tor_outranks_captcha_on_one_event(
    config: TripwiresConfig, state: RunState
) -> None:
    # A reviewer reading one line of evidence should see the reason the run was
    # stopped, not an incidental corroborating signal.
    event = make_event(
        "http_request",
        dst_host="challenges.cloudflare.com",
        dst_ip="203.0.113.7",
        method="GET",
        path="/turnstile",
    )
    hit = _rule(config).on_event(event, state)
    assert hit is not None
    assert hit.evidence["signal"] == "tor_relay"
