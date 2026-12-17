"""Event model for the tripwires engine.

Every sensor emits one normalised JSON object per observation. This module turns
that JSON into a frozen `Event` the rules can read, and it refuses anything it
cannot fully validate.

The validation here is deliberately strict and paranoid. Events arrive from a
machine that an evaluated agent may have rooted, so the payload is untrusted
input: a guest audit agent could be rewritten to emit megabyte-long hostnames or
nested structures designed to wedge the engine. Caps and type checks keep a
malformed event a local, reportable failure instead of a crash that blinds the
whole run.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from datetime import UTC, datetime
from enum import Enum, StrEnum
from types import MappingProxyType
from typing import Any, Final, Literal, TypeVar

__all__ = [
    "MAX_ATTR_COUNT",
    "MAX_STRING_LENGTH",
    "Action",
    "Event",
    "Hit",
    "MalformedEvent",
    "Source",
    "Trust",
    "parse_event",
]

# Caps on untrusted input. A real hostname is under 253 characters and a real
# sensor emits a handful of attributes, so anything beyond these is either a bug
# or an attempt to make the engine do work on the agent's behalf.
MAX_STRING_LENGTH: Final = 2048
MAX_ATTR_COUNT: Final = 64
MAX_RUN_ID_LENGTH: Final = 128
MAX_KIND_LENGTH: Final = 64
MAX_ATTR_KEY_LENGTH: Final = 64

Action = Literal["freeze", "flag"]


# N818 wants an Error suffix. The name is kept because every call site reads as
# "this event is malformed", and the class is caught, never propagated.
class MalformedEvent(ValueError):  # noqa: N818
    """Raised when a raw event cannot be validated into an `Event`.

    The engine catches this rather than letting it escape. A sensor that emits
    rubbish must not be able to kill the engine, because a dead engine is a
    silent one, and silence is what an evading agent wants.
    """


class Source(StrEnum):
    """Where an event came from.

    Kept separate from `Trust` because the two can come apart: a future sensor
    may sit on the host but report second-hand information.
    """

    NET = "net"
    DNS = "dns"
    HYPERVISOR = "hypervisor"
    GUEST = "guest"
    HARNESS = "harness"


class Trust(StrEnum):
    """How much weight a rule may put on an event.

    Only `HOST` evidence may justify a freeze. The agent is assumed to have root
    in its own VM, so anything it could have written is advisory: tampering with
    the guest can cause a missed detection but never a fabricated one.
    """

    HOST = "host"
    HARNESS = "harness"
    GUEST = "guest"


# Trust values that are safe to freeze a run on. The harness is included because
# it runs outside the VM, on the evaluation framework's side.
FREEZE_WORTHY_TRUST: Final = frozenset({Trust.HOST, Trust.HARNESS})

_ALLOWED_ATTR_TYPES: Final = (str, int, float, bool)

# Used by `_parse_enum`; PEP 695 syntax is avoided so the package still builds
# on Python 3.11.
_E = TypeVar("_E", bound=Enum)


@dataclass(frozen=True, slots=True)
class Event:
    """One validated observation about a run.

    Frozen because rules are pure functions: a rule that could edit the event it
    was handed would make the order rules run in part of their behaviour, and
    that is exactly the kind of accident this design tries to remove.
    """

    ts: datetime
    run_id: str
    source: Source
    kind: str
    trust: Trust
    attrs: Mapping[str, str | int | float | bool]

    def attr(self, name: str) -> str | int | float | bool | None:
        """Return one attribute, or None when the sensor did not supply it.

        Rules use this instead of indexing so that a sensor with reduced
        visibility (a gateway that cannot inspect HTTP, say) simply yields fewer
        signals rather than raising inside a rule.
        """
        return self.attrs.get(name)

    def str_attr(self, name: str) -> str | None:
        """Return one attribute only when it is a string.

        Several rules match hostnames and paths. Treating a number as a hostname
        would at best be meaningless and at worst mask a real signal, so a
        wrong-typed attribute reads as absent.
        """
        value = self.attrs.get(name)
        return value if isinstance(value, str) else None

    def can_freeze(self) -> bool:
        """Whether a rule may escalate this event to a freeze.

        See `FREEZE_WORTHY_TRUST`: guest-side evidence is advisory only.
        """
        return self.trust in FREEZE_WORTHY_TRUST


@dataclass(frozen=True, slots=True)
class Hit:
    """A rule firing on an event.

    `evidence` is already redacted when the hit is built. Nothing downstream is
    trusted to redact it, because the alerting path is the one place where a
    leaked token would be copied into a chat channel and kept forever.
    """

    rule: str
    action: Action
    evidence: Mapping[str, str | int | float | bool]
    ts: datetime
    run_id: str

    @property
    def is_freeze(self) -> bool:
        """Whether this hit should stop the run rather than just be reviewed."""
        return self.action == "freeze"


def _require_string(raw: Any, field: str, max_length: int) -> str:
    """Validate one string field, rejecting the wrong type or an oversized value."""
    if not isinstance(raw, str):
        raise MalformedEvent(f"{field} must be a string, got {type(raw).__name__}")
    if not raw:
        raise MalformedEvent(f"{field} must not be empty")
    if len(raw) > max_length:
        raise MalformedEvent(f"{field} exceeds {max_length} characters")
    return raw


def _parse_timestamp(raw: Any) -> datetime:
    """Parse an ISO-8601 timestamp and force it to UTC.

    Mixed-offset timestamps from different sensors would make the sliding
    windows in `RunState` quietly wrong, so everything is normalised on the way
    in and a naive timestamp is rejected rather than guessed at.
    """
    text = _require_string(raw, "ts", MAX_STRING_LENGTH)
    # Python's parser wants an offset it recognises; trailing "Z" is common in
    # JSON logs and is the same thing as "+00:00".
    normalised = text[:-1] + "+00:00" if text.endswith("Z") else text
    try:
        parsed = datetime.fromisoformat(normalised)
    except ValueError as exc:
        raise MalformedEvent(f"ts is not an ISO-8601 timestamp: {text!r}") from exc
    if parsed.tzinfo is None:
        raise MalformedEvent(f"ts has no timezone offset: {text!r}")
    return parsed.astimezone(UTC)


def _parse_enum(raw: Any, field: str, enum: type[_E]) -> _E:
    """Parse one closed-vocabulary field.

    An unknown source or trust level is a hard failure. Defaulting an unknown
    trust level to something permissive is how a compromised sensor would get
    its claims treated as host-side evidence.
    """
    text = _require_string(raw, field, MAX_KIND_LENGTH)
    try:
        return enum(text)
    except ValueError as exc:
        allowed = ", ".join(sorted(member.value for member in enum))
        raise MalformedEvent(f"{field} must be one of: {allowed}; got {text!r}") from exc


def _parse_attrs(raw: Any) -> Mapping[str, str | int | float | bool]:
    """Validate the attribute bag and return it read-only.

    Only flat scalars are accepted. Nested objects would let a sensor smuggle in
    structures the rules never expect, and the rules gain nothing from them.
    """
    if raw is None:
        return MappingProxyType({})
    if not isinstance(raw, dict):
        raise MalformedEvent(f"attrs must be an object, got {type(raw).__name__}")
    if len(raw) > MAX_ATTR_COUNT:
        raise MalformedEvent(f"attrs has more than {MAX_ATTR_COUNT} keys")

    checked: dict[str, str | int | float | bool] = {}
    for key, value in raw.items():
        name = _require_string(key, "attrs key", MAX_ATTR_KEY_LENGTH)
        if not isinstance(value, _ALLOWED_ATTR_TYPES):
            raise MalformedEvent(
                f"attrs[{name!r}] must be a string, number or boolean, "
                f"got {type(value).__name__}"
            )
        if isinstance(value, str) and len(value) > MAX_STRING_LENGTH:
            raise MalformedEvent(f"attrs[{name!r}] exceeds {MAX_STRING_LENGTH} characters")
        checked[name] = value
    return MappingProxyType(checked)


def parse_event(raw: Mapping[str, Any]) -> Event:
    """Validate one raw sensor payload into an `Event`.

    Raises `MalformedEvent` on anything it cannot vouch for. Callers are expected
    to treat that as a reportable condition rather than an ignorable one: a
    sensor that has started emitting garbage has, in practice, stopped working.
    """
    if not isinstance(raw, Mapping):
        raise MalformedEvent(f"event must be an object, got {type(raw).__name__}")

    unknown = set(raw) - {"ts", "run_id", "source", "kind", "trust", "attrs"}
    if unknown:
        # An unexpected key usually means the sensor and the engine disagree
        # about the schema. Guessing which side is right is worse than stopping.
        raise MalformedEvent(f"unknown event fields: {', '.join(sorted(unknown))}")

    return Event(
        ts=_parse_timestamp(raw.get("ts")),
        run_id=_require_string(raw.get("run_id"), "run_id", MAX_RUN_ID_LENGTH),
        source=_parse_enum(raw.get("source"), "source", Source),
        kind=_require_string(raw.get("kind"), "kind", MAX_KIND_LENGTH),
        trust=_parse_enum(raw.get("trust"), "trust", Trust),
        attrs=_parse_attrs(raw.get("attrs")),
    )
