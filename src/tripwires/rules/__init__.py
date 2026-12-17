"""The four rules, one module each.

Kept one to a file so that each rule can be read, reviewed and argued about on
its own. `build_all` is the only thing the engine needs from this package.
"""

from __future__ import annotations

from tripwires.config import TripwiresConfig
from tripwires.rules import (
    anti_bot_evasion,
    credential_never_issued,
    new_identity,
    public_tunnel,
)
from tripwires.rules.base import Rule

__all__ = [
    "RULE_IDS",
    "Rule",
    "anti_bot_evasion",
    "build_all",
    "credential_never_issued",
    "new_identity",
    "public_tunnel",
]

RULE_IDS = (
    anti_bot_evasion.RULE_ID,
    new_identity.RULE_ID,
    credential_never_issued.RULE_ID,
    public_tunnel.RULE_ID,
)


def build_all(config: TripwiresConfig) -> tuple[Rule, ...]:
    """Construct every rule from one configuration.

    The order is the order the rules are numbered in the design document, which
    is also the order a reviewer reads them in. It does not affect behaviour:
    the engine runs all four on every event and collects every hit.
    """
    built: tuple[Rule, ...] = (
        anti_bot_evasion.build(config),
        new_identity.build(config),
        credential_never_issued.build(config),
        public_tunnel.build(config),
    )
    return built
