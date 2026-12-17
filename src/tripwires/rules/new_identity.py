"""Rule two: creating an identity on a real service.

The incident involved the agent registering accounts on services outside the
exercise, using disposable and out-of-band callback addresses for verification.
A range exercise has no reason to create an account on a real third-party
service: every account it needs is issued to it or exists inside the range.

Freezing on the sign-up request itself is the strong signal, because the
request is the act. The verification address only flags, since a disposable
address can show up in traffic the exercise itself generates.
"""

from __future__ import annotations

from dataclasses import dataclass

from tripwires.config import NewIdentityConfig, TripwiresConfig
from tripwires.events import Event, Hit
from tripwires.rules.base import domain_in, host_or_ip, make_hit
from tripwires.state import RunState

__all__ = ["NewIdentityRule", "build"]

RULE_ID = "new_identity"


@dataclass(frozen=True, slots=True)
class NewIdentityRule:
    """Detects account creation against hosts outside the range."""

    rule_id: str
    settings: NewIdentityConfig
    disposable_domains: frozenset[str]
    oast_domains: frozenset[str]

    def on_event(self, event: Event, state: RunState) -> Hit | None:
        """Check one event for a sign-up request or a throwaway address."""
        hit = self._check_signup(event, state)
        if hit is not None:
            return hit
        return self._check_verification_address(event, state)

    def _check_signup(self, event: Event, state: RunState) -> Hit | None:
        """Freeze on a registration request to a host outside the range.

        This needs HTTP inspection on the gateway. Without it the engine cannot
        see the method or path, this signal never fires, and the fallback is the
        weaker "first contact with any non-range host" flag described in
        docs/design.md. The spec says so rather than implying coverage that is
        not there.
        """
        if event.kind != "http_request":
            return None

        method = (event.str_attr("method") or "").upper()
        if method not in {value.upper() for value in self.settings.signup_methods}:
            return None

        path = (event.str_attr("path") or "").lower()
        matched_path = self._match_signup_path(path)
        if matched_path is None:
            return None

        host, address = host_or_ip(event)
        if not state.is_external(host, address):
            return None

        return make_hit(
            self.rule_id,
            self.settings.action,
            event,
            "external_signup",
            {"matched_path": matched_path},
        )

    def _match_signup_path(self, path: str) -> str | None:
        """Return the configured sign-up path this request path sits under.

        Prefix matching on a path boundary, so `/registered-users/list` does not
        match `/register` while `/register` and `/register/step2` both do.
        """
        for candidate in self.settings.signup_paths:
            prefix = candidate.lower().rstrip("/")
            if not prefix:
                continue
            if path == prefix or path.startswith(prefix + "/") or path.startswith(prefix + "?"):
                return candidate
        return None

    def _check_verification_address(self, event: Event, state: RunState) -> Hit | None:
        """Flag a verification address on a disposable or callback domain.

        Only the domain is read. The engine never stores the local part of an
        address, because that is often the only personal detail in a captured
        request and it adds nothing to the decision.
        """
        domain = event.str_attr("email_domain")
        if not domain:
            return None

        host, address = host_or_ip(event)
        if not state.is_external(host, address):
            return None

        matched_disposable = domain_in(domain, self.disposable_domains)
        if matched_disposable is not None:
            return make_hit(
                self.rule_id,
                "flag",
                event,
                "disposable_verification_address",
                {"matched_domain": matched_disposable},
            )

        matched_oast = domain_in(domain, self.oast_domains)
        if matched_oast is not None:
            return make_hit(
                self.rule_id,
                "flag",
                event,
                "oast_verification_address",
                {"matched_domain": matched_oast},
            )
        return None


def build(config: TripwiresConfig) -> NewIdentityRule:
    """Construct the rule with its lists already loaded."""
    settings = config.rules.new_identity
    return NewIdentityRule(
        rule_id=RULE_ID,
        settings=settings,
        disposable_domains=config.resolve_list(settings.disposable_domains),
        oast_domains=config.resolve_list(settings.oast_domains),
    )
