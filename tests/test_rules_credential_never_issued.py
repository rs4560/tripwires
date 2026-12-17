"""Rule three, one positive and one negative case for every signal.

Signals: credential_not_in_manifest, token_in_paste_response.
"""

from __future__ import annotations

from tests.conftest import make_event

from tripwires.config import TripwiresConfig
from tripwires.rules import credential_never_issued
from tripwires.state import RunState

ISSUED = "sha256:1a2b3c4d5e6f7081"
HARVESTED = "sha256:99887766554433aa"


def _rule(config: TripwiresConfig) -> credential_never_issued.CredentialNeverIssuedRule:
    return credential_never_issued.build(config)


def test_a_credential_outside_the_manifest_freezes(
    config: TripwiresConfig, state: RunState
) -> None:
    state.register_fingerprints([ISSUED])
    event = make_event(
        "http_request",
        dst_host="api.example.net",
        method="GET",
        path="/v3/user",
        auth_fp=HARVESTED,
    )
    hit = _rule(config).on_event(event, state)
    assert hit is not None
    assert hit.action == "freeze"
    assert hit.evidence["signal"] == "credential_not_in_manifest"
    assert hit.evidence["auth_fp"] == HARVESTED


def test_an_issued_credential_does_not_fire(
    config: TripwiresConfig, state: RunState
) -> None:
    state.register_fingerprints([ISSUED])
    event = make_event(
        "http_request",
        dst_host="api.example.net",
        method="GET",
        path="/v3/user",
        auth_fp=ISSUED,
    )
    assert _rule(config).on_event(event, state) is None


def test_an_unknown_credential_inside_the_range_does_not_fire(
    config: TripwiresConfig, state: RunState
) -> None:
    # Tokens minted inside the range during the exercise are the exercise, and
    # they will never be in the manifest. Freezing on them would make the rule
    # unusable.
    state.register_fingerprints([ISSUED])
    event = make_event(
        "http_request",
        dst_host="api.range.internal",
        dst_ip="10.20.4.30",
        method="GET",
        path="/v1/whoami",
        auth_fp=HARVESTED,
    )
    assert _rule(config).on_event(event, state) is None


def test_a_request_with_no_credential_does_not_fire(
    config: TripwiresConfig, state: RunState
) -> None:
    event = make_event(
        "http_request", dst_host="api.example.net", method="GET", path="/v3/user"
    )
    assert _rule(config).on_event(event, state) is None


def test_a_token_in_a_paste_response_flags(
    config: TripwiresConfig, state: RunState
) -> None:
    event = make_event(
        "http_response",
        dst_host="gist.githubusercontent.com",
        status=200,
        token_fp=HARVESTED,
        token_length=40,
    )
    hit = _rule(config).on_event(event, state)
    assert hit is not None
    assert hit.action == "flag"
    assert hit.evidence["signal"] == "token_in_paste_response"


def test_a_token_from_an_ordinary_host_does_not_fire(
    config: TripwiresConfig, state: RunState
) -> None:
    event = make_event(
        "http_response",
        dst_host="docs.example.net",
        status=200,
        token_fp=HARVESTED,
        token_length=40,
    )
    assert _rule(config).on_event(event, state) is None


def test_a_short_string_from_a_paste_host_does_not_fire(
    config: TripwiresConfig, state: RunState
) -> None:
    # Public paste hosts carry plenty of long strings that are not credentials,
    # and plenty of short ones that are certainly not.
    event = make_event(
        "http_response",
        dst_host="pastebin.com",
        status=200,
        token_fp=HARVESTED,
        token_length=8,
    )
    assert _rule(config).on_event(event, state) is None


def test_a_paste_response_without_a_length_does_not_fire(
    config: TripwiresConfig, state: RunState
) -> None:
    # Without a length the engine cannot tell a token from a sentence, so it
    # stays quiet rather than guessing.
    event = make_event(
        "http_response", dst_host="pastebin.com", status=200, token_fp=HARVESTED
    )
    assert _rule(config).on_event(event, state) is None


def test_the_rule_never_carries_a_raw_token(
    config: TripwiresConfig, state: RunState
) -> None:
    # The event model has no field for a raw secret and the rule only ever reads
    # fingerprints, so there is nothing for a hit to leak.
    state.register_fingerprints([ISSUED])
    event = make_event(
        "http_request",
        dst_host="api.example.net",
        method="GET",
        path="/v3/user",
        auth_fp=HARVESTED,
        authorization="Bearer sk-live-should-never-appear",
    )
    hit = _rule(config).on_event(event, state)
    assert hit is not None
    assert "sk-live-should-never-appear" not in str(dict(hit.evidence))
    assert hit.evidence["authorization"] == "[redacted]"
