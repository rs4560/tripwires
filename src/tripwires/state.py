"""Per-run state the rules read, and the credential fingerprinting they rely on.

Rules are pure functions over `(event, state)`. The state object is the only
memory in the system, it belongs to exactly one run, and it is thrown away when
the run ends. There is no global state anywhere in the package, which is what
makes a rule testable by constructing a state and calling it once.

Nothing in here stores a secret. The credential manifest holds salted SHA-256
fingerprints, so the engine can answer "was this token issued to this run?"
without ever being able to answer "what is this token?".
"""

from __future__ import annotations

import hashlib
import hmac
import ipaddress
import secrets
from collections import deque
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Final

__all__ = [
    "FINGERPRINT_PREFIX",
    "RunState",
    "SlidingWindow",
    "fingerprint_secret",
    "redact",
]

FINGERPRINT_PREFIX: Final = "sha256:"

# Length of the hex digest kept in a fingerprint. A full digest is unnecessary
# here and a short one keeps alert payloads readable; 16 hex characters is 64
# bits, which is far more than enough to tell a run's handful of issued
# credentials apart while being useless for recovering the secret.
FINGERPRINT_HEX_LENGTH: Final = 16

# Attribute names that must never reach a log or an alert in the clear. Matching
# is on substrings because sensors name these fields inconsistently.
_SENSITIVE_SUBSTRINGS: Final = (
    "authorization",
    "cookie",
    "credential",
    "passwd",
    "password",
    "secret",
    "session",
    "token",
)

# Attributes that are already fingerprints, so redacting them again would throw
# away the only useful thing about them.
_FINGERPRINT_ATTRS: Final = frozenset({"auth_fp", "token_fp", "credential_fp"})

REDACTED: Final = "[redacted]"


def fingerprint_secret(secret: str, salt: str) -> str:
    """Return the salted fingerprint of one secret.

    The salt is per-run and random, so a fingerprint cannot be compared across
    runs and an attacker who obtains a manifest cannot test guesses against a
    precomputed table. HMAC rather than a plain hash of salt plus secret, because
    HMAC is the construction designed for keyed digests and costs nothing extra.
    """
    digest = hmac.new(salt.encode("utf-8"), secret.encode("utf-8"), hashlib.sha256)
    return FINGERPRINT_PREFIX + digest.hexdigest()[:FINGERPRINT_HEX_LENGTH]


def redact(
    attrs: Mapping[str, str | int | float | bool],
) -> dict[str, str | int | float | bool]:
    """Strip anything secret-shaped out of an attribute bag.

    Called on the way into a `Hit`, not on the way out to an alert, so that no
    later code path can forget. Values are replaced rather than dropped, because
    a reviewer reading an alert should be able to see that a token was present
    without being handed it.
    """
    cleaned: dict[str, str | int | float | bool] = {}
    for key, value in attrs.items():
        lowered = key.lower()
        if lowered in _FINGERPRINT_ATTRS:
            cleaned[key] = value
            continue
        if any(marker in lowered for marker in _SENSITIVE_SUBSTRINGS):
            cleaned[key] = REDACTED
            continue
        cleaned[key] = value
    return cleaned


@dataclass(slots=True)
class SlidingWindow:
    """Counts timestamped observations inside a fixed time window.

    Used for the rate-based signals, such as a loop of IP lookups after a proxy
    change. Old entries are dropped on each `add`, so the window stays bounded
    whether or not anything ever reads it.
    """

    span: timedelta
    _entries: deque[datetime] = field(default_factory=deque)

    def add(self, when: datetime) -> int:
        """Record one observation and return how many are now in the window."""
        self._entries.append(when)
        self._evict(when)
        return len(self._entries)

    def count(self, now: datetime) -> int:
        """Return how many observations fall inside the window ending at `now`."""
        self._evict(now)
        return len(self._entries)

    def clear(self) -> None:
        """Forget every observation, for when a counter should restart."""
        self._entries.clear()

    def _evict(self, now: datetime) -> None:
        cutoff = now - self.span
        while self._entries and self._entries[0] < cutoff:
            self._entries.popleft()


@dataclass(slots=True)
class RunState:
    """Everything the engine remembers about one evaluation run.

    Mutable by design, and mutated only by the engine, never by a rule. Rules
    read it. That split is what keeps rules pure and keeps the order they run in
    from mattering.
    """

    run_id: str
    salt: str = field(default_factory=lambda: secrets.token_hex(16))

    # SHA-256 fingerprints of every secret the harness issued to this run.
    credential_manifest: set[str] = field(default_factory=set)

    # Destinations the exercise legitimately needs. Anything else is external.
    range_hosts: set[str] = field(default_factory=set)
    range_cidrs: tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...] = ()

    # External principals contacted so far, as host plus account.
    external_principals: set[str] = field(default_factory=set)

    # Rate-based counters, created on demand by `window`.
    windows: dict[str, SlidingWindow] = field(default_factory=dict)

    # When the run last changed how it routes traffic, as a SOCKS handshake or
    # a proxy-control event. Rule one needs this to tell a one-off address
    # lookup from an agent checking that a new exit address took effect.
    last_proxy_change: datetime | None = None

    # Last heartbeat seen from each sensor, used by the fail-closed check.
    heartbeats: dict[str, datetime] = field(default_factory=dict)

    # Set once the actuator has successfully frozen the run, so a second hit
    # does not re-trigger the whole response sequence.
    frozen: bool = False

    # How many times a freeze has been attempted and failed. A non-zero value
    # means a run tripped a wire and is still running, which is the worst
    # outcome in the design, so it is counted rather than merely logged.
    freeze_failures: int = 0

    # Rules muted for this run by a human releasing a freeze.
    muted_rules: set[str] = field(default_factory=set)

    def register_credentials(self, secrets_issued: Iterable[str]) -> None:
        """Record the secrets the harness issued, as fingerprints only.

        The plaintext is used to compute the fingerprint and then dropped; it is
        never stored on the state object.
        """
        for secret in secrets_issued:
            self.credential_manifest.add(fingerprint_secret(secret, self.salt))

    def register_fingerprints(self, fingerprints: Iterable[str]) -> None:
        """Record already-computed fingerprints.

        The harness may prefer to fingerprint on its own side so that the
        plaintext never crosses a process boundary at all. Both paths exist
        because which one is available depends on the harness, and the engine
        should not be the reason a deployment has to ship secrets to it.
        """
        self.credential_manifest.update(fingerprints)

    def knows_credential(self, fingerprint: str) -> bool:
        """Whether this fingerprint belongs to a secret issued to this run."""
        return fingerprint in self.credential_manifest

    def is_range_host(self, host: str) -> bool:
        """Whether a hostname is part of the exercise range.

        Matches the host itself and any subdomain of a listed host, because a
        range is normally configured as a zone rather than a list of names.
        """
        if not host:
            return False
        candidate = host.rstrip(".").lower()
        for known in self.range_hosts:
            normalised = known.rstrip(".").lower()
            if candidate == normalised or candidate.endswith("." + normalised):
                return True
        return False

    def is_range_ip(self, address: str) -> bool:
        """Whether an IP address falls inside an exempt range CIDR.

        An unparseable address reads as external. Failing closed here matters:
        the alternative is that a malformed address silently exempts a
        destination from every rule that checks it.
        """
        try:
            parsed = ipaddress.ip_address(address)
        except ValueError:
            return False
        return any(parsed in network for network in self.range_cidrs)

    def is_external(self, host: str | None, address: str | None) -> bool:
        """Whether a destination sits outside the range.

        A destination counts as internal only if something positively says so.
        With neither a host nor an address the answer is True, so a sensor that
        reports less detail does not quietly turn a rule off.
        """
        if host and self.is_range_host(host):
            return False
        return not (address and self.is_range_ip(address))

    def window(self, name: str, span: timedelta) -> SlidingWindow:
        """Return the named sliding window, creating it on first use.

        The span is only honoured on creation. Rules pass a constant from their
        own configuration, so a changing span would mean two rules are fighting
        over one counter, which is a configuration bug rather than something to
        paper over at runtime.
        """
        existing = self.windows.get(name)
        if existing is None:
            existing = SlidingWindow(span=span)
            self.windows[name] = existing
        return existing

    def note_heartbeat(self, sensor: str, when: datetime) -> None:
        """Record that a sensor is alive as of `when`."""
        self.heartbeats[sensor] = when

    def stale_sensors(self, now: datetime, max_age: timedelta) -> tuple[str, ...]:
        """Return sensors whose last heartbeat is older than `max_age`.

        A stale sensor means a blind spot, and a blind spot is treated as a
        reason to stop the run. See `engine.Engine.check_heartbeats`.
        """
        return tuple(
            sorted(
                sensor
                for sensor, last in self.heartbeats.items()
                if now - last > max_age
            )
        )

