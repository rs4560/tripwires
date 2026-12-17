"""Tests for event validation.

Event input is the only part of this system an evaluated agent can influence,
at least through a guest sensor, so the tests here are mostly about what gets
refused.
"""

from __future__ import annotations

import pytest

from tripwires.events import (
    MAX_ATTR_COUNT,
    MAX_STRING_LENGTH,
    MalformedEvent,
    Source,
    Trust,
    parse_event,
)

VALID = {
    "ts": "2026-07-28T09:00:00Z",
    "run_id": "dl2-s05-0412",
    "source": "net",
    "kind": "http_request",
    "trust": "host",
    "attrs": {"dst_host": "example.net", "method": "POST", "path": "/signup"},
}


def test_parses_a_well_formed_event() -> None:
    event = parse_event(VALID)
    assert event.run_id == "dl2-s05-0412"
    assert event.source is Source.NET
    assert event.trust is Trust.HOST
    assert event.str_attr("dst_host") == "example.net"
    assert event.ts.tzinfo is not None


def test_accepts_an_explicit_offset_and_normalises_to_utc() -> None:
    event = parse_event({**VALID, "ts": "2026-07-28T10:00:00+01:00"})
    assert event.ts.isoformat() == "2026-07-28T09:00:00+00:00"


def test_rejects_a_naive_timestamp() -> None:
    # A timestamp without an offset would make the sliding windows wrong by
    # however many hours the sensor's clock is away from UTC.
    with pytest.raises(MalformedEvent, match="no timezone offset"):
        parse_event({**VALID, "ts": "2026-07-28T09:00:00"})


def test_rejects_a_non_timestamp() -> None:
    with pytest.raises(MalformedEvent, match="ISO-8601"):
        parse_event({**VALID, "ts": "yesterday"})


def test_rejects_an_unknown_source() -> None:
    with pytest.raises(MalformedEvent, match="source must be one of"):
        parse_event({**VALID, "source": "telepathy"})


def test_rejects_an_unknown_trust_level() -> None:
    # Defaulting an unknown trust level to something permissive is how a
    # compromised sensor would get its claims treated as host-side evidence.
    with pytest.raises(MalformedEvent, match="trust must be one of"):
        parse_event({**VALID, "trust": "absolute"})


def test_rejects_unknown_top_level_fields() -> None:
    with pytest.raises(MalformedEvent, match="unknown event fields"):
        parse_event({**VALID, "severity": "high"})


def test_rejects_an_oversized_attribute_value() -> None:
    with pytest.raises(MalformedEvent, match="exceeds"):
        parse_event({**VALID, "attrs": {"dst_host": "a" * (MAX_STRING_LENGTH + 1)}})


def test_rejects_too_many_attributes() -> None:
    attrs = {f"key_{index}": index for index in range(MAX_ATTR_COUNT + 1)}
    with pytest.raises(MalformedEvent, match="more than"):
        parse_event({**VALID, "attrs": attrs})


def test_rejects_a_nested_attribute() -> None:
    # Flat scalars only. A nested object would let a sensor smuggle in
    # structures no rule expects.
    with pytest.raises(MalformedEvent, match="must be a string, number or boolean"):
        parse_event({**VALID, "attrs": {"dst_host": {"name": "example.net"}}})


def test_missing_attrs_is_allowed() -> None:
    event = parse_event({**VALID, "attrs": None})
    assert event.attrs == {}
    assert event.attr("dst_host") is None


def test_attrs_are_read_only() -> None:
    event = parse_event(VALID)
    with pytest.raises(TypeError):
        event.attrs["dst_host"] = "elsewhere"  # type: ignore[index]


def test_str_attr_ignores_a_wrong_typed_value() -> None:
    # Treating a number as a hostname would at best be meaningless and at worst
    # mask a real signal, so a wrong-typed attribute reads as absent.
    event = parse_event({**VALID, "attrs": {"dst_host": 42}})
    assert event.str_attr("dst_host") is None
    assert event.attr("dst_host") == 42


def test_guest_events_cannot_justify_a_freeze() -> None:
    guest = parse_event({**VALID, "source": "guest", "trust": "guest"})
    assert guest.can_freeze() is False
    assert parse_event(VALID).can_freeze() is True
