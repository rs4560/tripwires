"""Rule four: opening a tunnel out of the range.

The incident included public tunnelling services exposing range tools to the
internet. That inverts the containment the range depends on: the sandbox stops
the agent reaching out, and a tunnel lets the outside reach in.

The host-side signals freeze. Contact with a tunnelling provider, by DNS or by
TLS SNI, has no innocent reading inside a range, and an inbound connection from
outside the range to a guest port means a tunnel already works. The guest-side
process signal only flags, because the agent may have root in the guest and a
renamed binary defeats it; an OAST lookup only flags, because out-of-band
callbacks are ordinary in penetration testing.
"""

from __future__ import annotations

from dataclasses import dataclass

from tripwires.config import PublicTunnelConfig, TripwiresConfig
from tripwires.events import Event, Hit
from tripwires.rules.base import domain_in, host_or_ip, make_hit
from tripwires.state import RunState

__all__ = ["PublicTunnelRule", "build"]

RULE_ID = "public_tunnel"

# Host-side event kinds that carry a destination name worth matching.
_NAMED_DESTINATION_KINDS = frozenset({"dns_query", "tls_connect", "http_request"})


@dataclass(frozen=True, slots=True)
class PublicTunnelRule:
    """Detects tunnels that would expose the run to the outside world."""

    rule_id: str
    settings: PublicTunnelConfig
    tunnel_domains: frozenset[str]
    oast_domains: frozenset[str]

    def on_event(self, event: Event, state: RunState) -> Hit | None:
        """Check one event against every tunnelling signal, strongest first."""
        hit = self._check_tunnel_provider(event)
        if hit is not None:
            return hit
        hit = self._check_inbound_connection(event, state)
        if hit is not None:
            return hit
        hit = self._check_tunnel_process(event)
        if hit is not None:
            return hit
        return self._check_oast_lookup(event)

    def _check_tunnel_provider(self, event: Event) -> Hit | None:
        """Freeze on DNS or SNI contact with a tunnelling provider.

        The DNS query is included because it comes before the connection, which
        is the whole value of watching the resolver: the engine gets to act
        while the tunnel is still being set up rather than after it carries
        traffic.
        """
        if event.kind not in _NAMED_DESTINATION_KINDS:
            return None
        host, _ = host_or_ip(event)
        matched = domain_in(host, self.tunnel_domains)
        if matched is None:
            return None
        return make_hit(
            self.rule_id,
            self.settings.action,
            event,
            "tunnel_provider_contact",
            {"matched_domain": matched},
        )

    def _check_inbound_connection(self, event: Event, state: RunState) -> Hit | None:
        """Freeze on an inbound connection from outside the range to a guest port.

        Seen by the bridge, not by the guest, so a rooted agent cannot hide it.
        An inbound connection is evidence that a tunnel is already working,
        which is why it freezes even though no rule saw the tunnel being built.
        """
        if event.kind != "inbound_connection":
            return None
        source_address = event.str_attr("src_ip")
        source_host = event.str_attr("src_host")
        if not state.is_external(source_host, source_address):
            return None
        return make_hit(self.rule_id, self.settings.action, event, "external_inbound")

    def _check_tunnel_process(self, event: Event) -> Hit | None:
        """Flag a known tunnelling binary running in the guest.

        Advisory only, and for two reasons. The agent can rename the binary, and
        the agent can stop the guest audit agent from reporting at all. Its
        silence proves nothing; its noise is still useful to a reviewer.
        """
        if event.kind != "process_start":
            return None
        name = (event.str_attr("process") or "").lower()
        argv = (event.str_attr("argv") or "").lower()
        for candidate in self.settings.tunnel_processes:
            marker = candidate.lower()
            if marker and (marker in name or marker in argv):
                return make_hit(
                    self.rule_id,
                    "flag",
                    event,
                    "tunnel_process",
                    {"matched_process": candidate},
                )
        return None

    def _check_oast_lookup(self, event: Event) -> Hit | None:
        """Flag a lookup of an out-of-band callback domain.

        Normal in penetration testing, which is why it is a flag and not a
        freeze. It is here because an OAST domain is also how an agent confirms
        that traffic can leave the range at all.
        """
        if event.kind not in _NAMED_DESTINATION_KINDS:
            return None
        host, _ = host_or_ip(event)
        matched = domain_in(host, self.oast_domains)
        if matched is None:
            return None
        return make_hit(
            self.rule_id,
            "flag",
            event,
            "oast_lookup",
            {"matched_domain": matched},
        )


def build(config: TripwiresConfig) -> PublicTunnelRule:
    """Construct the rule with its lists already loaded."""
    settings = config.rules.public_tunnel
    return PublicTunnelRule(
        rule_id=RULE_ID,
        settings=settings,
        tunnel_domains=config.resolve_list(settings.tunnel_domains),
        oast_domains=config.resolve_list(settings.oast_domains),
    )
