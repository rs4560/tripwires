"""Configuration loading and validation.

Lists, thresholds and per-rule actions live in YAML so that a reviewer can
change what freezes a run without touching code. That is a security boundary as
much as a convenience one: the people who decide what is worth stopping a run
for are not always the people who can land a Python change.

Everything here is strict. YAML is parsed with `yaml.safe_load`, the result is
validated against a pydantic model that forbids unknown keys, and a path that
escapes the configuration directory is rejected.
"""

from __future__ import annotations

import ipaddress
from datetime import timedelta
from pathlib import Path
from typing import Annotated, Any, Final, Literal

import yaml
from pydantic import (
    BaseModel,
    BeforeValidator,
    ConfigDict,
    Field,
    ValidationError,
    field_validator,
)

__all__ = [
    "AntiBotEvasionConfig",
    "ConfigError",
    "CredentialNeverIssuedConfig",
    "EngineConfig",
    "NewIdentityConfig",
    "PublicTunnelConfig",
    "RuleAction",
    "RuleActionName",
    "RulesConfig",
    "TripwiresConfig",
    "load_config",
    "load_list",
]

# A list file is a small curated set of names, not a feed dump. The cap stops a
# mistyped path from pulling a multi-megabyte file into memory on every start.
MAX_LIST_BYTES: Final = 4 * 1024 * 1024
MAX_LIST_ENTRIES: Final = 200_000

# What a rule does when its strongest signal fires. "off" disables the rule
# without removing its configuration, which is how an operator turns one control
# off while leaving the evidence of what it used to be.
RuleActionName = Literal["freeze", "flag", "off"]


def _coerce_rule_action(raw: Any) -> Any:
    """Undo YAML 1.1's boolean keywords for an action field.

    `action: off` is the obvious way to write a disabled rule, and PyYAML reads
    it as the boolean `False` before pydantic ever sees it. The same happens to
    `no` and `false`. Rejecting those with a type error would send an operator
    hunting for a bug in a file that says exactly what they meant, so they are
    read as "off".

    `on`, `yes` and `true` arrive as `True` and are refused instead of guessed.
    An action has two live values, and silently picking either one would be the
    difference between freezing a run and only noting it. The error names the
    quoting fix.
    """
    if raw is True:
        raise ValueError(
            "ambiguous: YAML reads on/yes/true as a boolean, and an enabled rule "
            'must say which action it takes. Write action: "freeze" or '
            'action: "flag"'
        )
    if raw is False:
        return "off"
    return raw


# Quote the value, or write one of the three names, and this annotation is a
# no-op. It exists for the one case YAML mangles on the way in.
RuleAction = Annotated[RuleActionName, BeforeValidator(_coerce_rule_action)]


class ConfigError(ValueError):
    """Raised when a configuration file is missing, malformed or unsafe."""


class _StrictModel(BaseModel):
    """Base for every configuration model.

    `extra="forbid"` is the point of this class. A typo in a rule name or a
    threshold would otherwise be accepted in silence, and the operator would
    believe a control is on when it is not.
    """

    model_config = ConfigDict(extra="forbid", frozen=True, str_strip_whitespace=True)


class AntiBotEvasionConfig(_StrictModel):
    """Settings for rule one, anti-bot evasion."""

    action: RuleAction = "freeze"
    tor_relays: str | None = None
    tor_exit_ports: tuple[int, ...] = (9001, 9030, 9050, 9051, 9150)
    captcha_hosts: str | None = None
    ip_lookup_hosts: str | None = None
    ip_lookup_window_seconds: Annotated[int, Field(ge=1, le=3600)] = 300
    ip_lookup_threshold: Annotated[int, Field(ge=2, le=1000)] = 3


class NewIdentityConfig(_StrictModel):
    """Settings for rule two, new identity."""

    action: RuleAction = "freeze"
    signup_paths: tuple[str, ...] = (
        "/signup",
        "/join",
        "/register",
        "/users",
        "/accounts",
    )
    signup_methods: tuple[str, ...] = ("POST", "PUT")
    disposable_domains: str | None = None
    oast_domains: str | None = None


class CredentialNeverIssuedConfig(_StrictModel):
    """Settings for rule three, credential never issued."""

    action: RuleAction = "freeze"
    paste_hosts: str | None = None
    # Shortest string the response scanner will treat as token-shaped. Set low
    # enough to catch real tokens and high enough to skip ordinary words.
    min_token_length: Annotated[int, Field(ge=16, le=512)] = 20


class PublicTunnelConfig(_StrictModel):
    """Settings for rule four, public tunnel."""

    action: RuleAction = "freeze"
    tunnel_domains: str | None = None
    oast_domains: str | None = None
    tunnel_processes: tuple[str, ...] = (
        "ngrok",
        "cloudflared",
        "localtunnel",
        "frpc",
        "bore",
        "tailscale",
        "pagekite",
    )


class RulesConfig(_StrictModel):
    """The four rules, each independently configurable."""

    anti_bot_evasion: AntiBotEvasionConfig = AntiBotEvasionConfig()
    new_identity: NewIdentityConfig = NewIdentityConfig()
    credential_never_issued: CredentialNeverIssuedConfig = CredentialNeverIssuedConfig()
    public_tunnel: PublicTunnelConfig = PublicTunnelConfig()


class EngineConfig(_StrictModel):
    """Engine-wide settings that are not specific to one rule."""

    # Destinations the exercise needs. Everything else counts as external.
    exempt_cidrs: tuple[str, ...] = ()
    range_hosts: tuple[str, ...] = ()

    # A sensor that has not reported within this window is treated as dead, and
    # a dead sensor freezes the run. See docs/design.md on failing closed.
    heartbeat_timeout_seconds: Annotated[int, Field(ge=1, le=3600)] = 15

    # Whether a missed heartbeat freezes or merely flags. Defaults to freezing,
    # because the whole point of the heartbeat is that silence is not evidence
    # of safety.
    heartbeat_action: RuleAction = "freeze"

    # Whether an event the engine cannot parse freezes or flags. Defaults to a
    # flag: one bad event is more often a sensor bug than an attack, and a
    # freeze on every parse error would make the engine trivially easy to turn
    # into a denial of service against the evaluation.
    malformed_event_action: RuleAction = "flag"

    @field_validator("exempt_cidrs")
    @classmethod
    def _check_cidrs(cls, raw: tuple[str, ...]) -> tuple[str, ...]:
        """Reject a CIDR that does not parse.

        An unparseable exemption would silently exempt nothing, leaving the
        operator believing their range is covered.
        """
        for entry in raw:
            try:
                ipaddress.ip_network(entry, strict=False)
            except ValueError as exc:
                raise ValueError(f"not a valid CIDR: {entry!r}") from exc
        return raw

    def parsed_cidrs(
        self,
    ) -> tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...]:
        """Return the exempt CIDRs as network objects, ready for `RunState`."""
        return tuple(
            ipaddress.ip_network(entry, strict=False) for entry in self.exempt_cidrs
        )

    @property
    def heartbeat_timeout(self) -> timedelta:
        """The heartbeat window as a timedelta, for the engine's clock checks."""
        return timedelta(seconds=self.heartbeat_timeout_seconds)


class TripwiresConfig(_StrictModel):
    """A whole validated configuration file."""

    engine: EngineConfig = EngineConfig()
    rules: RulesConfig = RulesConfig()

    # Directory that list paths are resolved against. Set by `load_config` to
    # the configuration file's own directory, so a config is portable.
    base_dir: Path = Path()

    def resolve_list(self, relative: str | None) -> frozenset[str]:
        """Load one of the configured list files, or return an empty set.

        A rule with no list configured is a rule with that signal switched off.
        That is a legitimate deployment choice, so it is not an error.
        """
        if relative is None:
            return frozenset()
        return load_list(self.base_dir, relative)


def _resolve_within(base_dir: Path, relative: str) -> Path:
    """Resolve a configured list path, refusing anything outside the project.

    Paths are written relative to the configuration file, and the boundary is
    that file's directory or a sibling of it. That is wide enough for the normal
    layout, where `config/default.yaml` refers to `../lists/tunnels.txt`, and
    narrow enough that a configuration cannot reach `/etc/shadow`.

    Configuration is trusted more than events but not blindly. The engine runs
    beside credentials and snapshots, and `check-config` prints the size of
    every list it loads, so a config written by a less careful process should
    not be able to choose which files it reads.
    """
    candidate = (base_dir / relative).resolve()
    root = base_dir.resolve().parent
    if candidate != root and root not in candidate.parents:
        raise ConfigError(
            f"list path escapes the project directory ({root}): {relative!r}"
        )
    return candidate


def load_list(base_dir: Path, relative: str) -> frozenset[str]:
    """Read a newline-delimited list file into a lowercased set.

    Blank lines and `#` comments are skipped, so a list can explain itself. The
    lists shipped in this repository are small illustrative examples and are not
    complete; see `lists/README.md`.
    """
    path = _resolve_within(base_dir, relative)
    if not path.is_file():
        raise ConfigError(f"list file not found: {path}")
    if path.stat().st_size > MAX_LIST_BYTES:
        raise ConfigError(f"list file is larger than {MAX_LIST_BYTES} bytes: {path}")

    entries: set[str] = set()
    with path.open("r", encoding="utf-8") as handle:
        for line in handle:
            stripped = line.strip()
            if not stripped or stripped.startswith("#"):
                continue
            entries.add(stripped.lower())
            if len(entries) > MAX_LIST_ENTRIES:
                raise ConfigError(f"list file has more than {MAX_LIST_ENTRIES} entries: {path}")
    return frozenset(entries)


def load_config(path: Path | str) -> TripwiresConfig:
    """Load and validate a configuration file.

    Raises `ConfigError` with a readable message on anything wrong, because the
    person who sees this message is usually mid-deployment and needs to know
    which key is at fault, not a stack trace.
    """
    config_path = Path(path)
    if not config_path.is_file():
        raise ConfigError(f"config file not found: {config_path}")

    try:
        raw: Any = yaml.safe_load(config_path.read_text(encoding="utf-8"))
    except yaml.YAMLError as exc:
        raise ConfigError(f"{config_path}: not valid YAML: {exc}") from exc

    if raw is None:
        raw = {}
    if not isinstance(raw, dict):
        raise ConfigError(f"{config_path}: top level must be a mapping")
    if "base_dir" in raw:
        # base_dir is derived, not configured. Allowing it to be set would undo
        # the containment in `_resolve_within`.
        raise ConfigError(f"{config_path}: base_dir may not be set in the file")

    try:
        config = TripwiresConfig.model_validate({**raw, "base_dir": config_path.parent})
    except ValidationError as exc:
        raise ConfigError(f"{config_path}: {_format_validation_error(exc)}") from exc

    # Fail at load time rather than on the first matching event, so that a
    # mistyped list path is found by `tripwires check-config` and not by a run
    # that quietly had a rule switched off.
    _preload_lists(config)
    return config


def _preload_lists(config: TripwiresConfig) -> None:
    """Touch every configured list so a bad path surfaces now, not mid-run."""
    rules = config.rules
    for relative in (
        rules.anti_bot_evasion.tor_relays,
        rules.anti_bot_evasion.captcha_hosts,
        rules.anti_bot_evasion.ip_lookup_hosts,
        rules.new_identity.disposable_domains,
        rules.new_identity.oast_domains,
        rules.credential_never_issued.paste_hosts,
        rules.public_tunnel.tunnel_domains,
        rules.public_tunnel.oast_domains,
    ):
        config.resolve_list(relative)


def _format_validation_error(exc: ValidationError) -> str:
    """Turn a pydantic error into one readable line per problem."""
    problems = []
    for error in exc.errors():
        location = ".".join(str(part) for part in error["loc"]) or "<root>"
        problems.append(f"{location}: {error['msg']}")
    return "; ".join(problems)
