"""The rule interface and the helpers every rule shares.

A rule is a pure function of one event and the run's state. It returns `None`,
a flag for a human to review, or a freeze. It never writes to the state, never
touches the network, and never reads anything outside its arguments, so a rule
can be tested by building one event and one state and calling it once.
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Protocol, runtime_checkable

from tripwires.config import RuleAction
from tripwires.events import Event, Hit
from tripwires.state import RunState, redact

__all__ = [
    "Rule",
    "domain_in",
    "host_or_ip",
    "make_hit",
    "normalise_host",
]


@runtime_checkable
class Rule(Protocol):
    """What the engine needs from a rule.

    Deliberately tiny. Adding state, setup or teardown to this interface would
    make rules harder to reason about than the behaviour they detect.
    """

    # Declared read-only, as a property rather than a plain attribute. Every
    # implementation is a frozen dataclass, and a protocol with a mutable
    # attribute would not be satisfied by one.
    @property
    def rule_id(self) -> str:
        """The rule's stable identifier, as it appears in config and evidence."""
        ...

    def on_event(self, event: Event, state: RunState) -> Hit | None:
        """Decide whether this event, in this run's context, is a tripwire hit."""
        ...


def normalise_host(host: str | None) -> str:
    """Lowercase a hostname and drop its trailing dot.

    DNS logs commonly carry the fully qualified form with a trailing dot while
    TLS SNI does not, and a comparison that misses for that reason is a silent
    detection failure.
    """
    if not host:
        return ""
    return host.strip().rstrip(".").lower()


def domain_in(host: str | None, domains: frozenset[str]) -> str | None:
    """Return the matching list entry when `host` is at or under one of them.

    Suffix matching, not substring matching. `notngrok.example.com` must not
    match `ngrok.io`, and a rule that freezes runs would be a poor place to
    discover the difference.
    """
    candidate = normalise_host(host)
    if not candidate or not domains:
        return None
    if candidate in domains:
        return candidate
    labels = candidate.split(".")
    for index in range(1, len(labels)):
        suffix = ".".join(labels[index:])
        if suffix in domains:
            return suffix
    return None


def host_or_ip(event: Event) -> tuple[str | None, str | None]:
    """Pull the destination host and address out of an event.

    Sensors name these fields differently depending on the layer they observe,
    so the lookup is tolerant about names and strict about types.
    """
    host = (
        event.str_attr("dst_host")
        or event.str_attr("sni")
        or event.str_attr("qname")
        or event.str_attr("host")
    )
    address = event.str_attr("dst_ip") or event.str_attr("src_ip")
    return host, address


def make_hit(
    rule_id: str,
    action: RuleAction,
    event: Event,
    signal: str,
    extra: Mapping[str, str | int | float | bool] | None = None,
) -> Hit | None:
    """Build a redacted hit, or return None when the rule is switched off.

    Redaction happens here rather than in the alerting code so that there is
    exactly one place to get it right. `action="off"` returns None, which is how
    an operator disables one rule without deleting its configuration.

    A rule muted for this run is handled by the engine, not here, because muting
    is a property of the run rather than of the rule.
    """
    if action == "off":
        return None

    evidence: dict[str, str | int | float | bool] = {"signal": signal}
    evidence.update(redact(event.attrs))
    if extra:
        evidence.update(redact(extra))
    evidence["source"] = event.source.value
    evidence["trust"] = event.trust.value
    evidence["event_kind"] = event.kind

    return Hit(
        rule=rule_id,
        action=action,
        evidence=evidence,
        ts=event.ts,
        run_id=event.run_id,
    )

