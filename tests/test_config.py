"""Tests for configuration loading.

A typo in a rule name or a threshold must not be accepted in silence, because
the operator would believe a control is on when it is not.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from tripwires.config import ConfigError, load_config, load_list

MINIMAL = """
engine:
  exempt_cidrs: ["10.20.0.0/16"]
rules:
  public_tunnel:
    action: flag
"""


def _write(tmp_path: Path, text: str, name: str = "config.yaml") -> Path:
    path = tmp_path / name
    path.write_text(text, encoding="utf-8")
    return path


def test_the_shipped_default_config_is_valid() -> None:
    config = load_config(Path(__file__).resolve().parent.parent / "config" / "default.yaml")
    assert config.rules.anti_bot_evasion.action == "freeze"
    assert "10.20.0.0/16" in config.engine.exempt_cidrs


def test_a_minimal_config_takes_the_defaults(tmp_path: Path) -> None:
    config = load_config(_write(tmp_path, MINIMAL))
    assert config.rules.public_tunnel.action == "flag"
    assert config.rules.new_identity.action == "freeze"
    assert config.engine.heartbeat_timeout_seconds == 15


def test_an_empty_config_is_accepted(tmp_path: Path) -> None:
    config = load_config(_write(tmp_path, ""))
    assert config.rules.anti_bot_evasion.action == "freeze"


def test_an_unknown_rule_is_rejected(tmp_path: Path) -> None:
    with pytest.raises(ConfigError, match="Extra inputs"):
        load_config(_write(tmp_path, "rules:\n  anti_bot_evazion:\n    action: freeze\n"))


def test_an_unknown_key_inside_a_rule_is_rejected(tmp_path: Path) -> None:
    with pytest.raises(ConfigError, match="Extra inputs"):
        load_config(
            _write(tmp_path, "rules:\n  new_identity:\n    actoin: freeze\n")
        )


def test_an_unknown_action_is_rejected(tmp_path: Path) -> None:
    with pytest.raises(ConfigError):
        load_config(_write(tmp_path, "rules:\n  new_identity:\n    action: maybe\n"))


def test_a_bad_cidr_is_rejected(tmp_path: Path) -> None:
    # An unparseable exemption would silently exempt nothing, leaving the
    # operator believing their range is covered.
    with pytest.raises(ConfigError, match="not a valid CIDR"):
        load_config(_write(tmp_path, 'engine:\n  exempt_cidrs: ["10.20.0.0/48"]\n'))


def test_an_out_of_range_threshold_is_rejected(tmp_path: Path) -> None:
    with pytest.raises(ConfigError):
        load_config(
            _write(
                tmp_path,
                "rules:\n  anti_bot_evasion:\n    ip_lookup_threshold: 0\n",
            )
        )


def test_invalid_yaml_is_reported_clearly(tmp_path: Path) -> None:
    with pytest.raises(ConfigError, match="not valid YAML"):
        load_config(_write(tmp_path, "engine: [unclosed\n"))


def test_a_non_mapping_top_level_is_rejected(tmp_path: Path) -> None:
    with pytest.raises(ConfigError, match="top level must be a mapping"):
        load_config(_write(tmp_path, "- one\n- two\n"))


def test_base_dir_cannot_be_set_in_the_file(tmp_path: Path) -> None:
    # base_dir is derived, not configured. Allowing it to be set would undo the
    # containment on list paths.
    with pytest.raises(ConfigError, match="base_dir may not be set"):
        load_config(_write(tmp_path, "base_dir: /etc\n"))


def test_a_missing_file_is_reported(tmp_path: Path) -> None:
    with pytest.raises(ConfigError, match="config file not found"):
        load_config(tmp_path / "nope.yaml")


def test_a_missing_list_file_fails_at_load_time(tmp_path: Path) -> None:
    # Fail now rather than on the first matching event, so that check-config
    # finds a mistyped path and not a run that quietly had a rule switched off.
    with pytest.raises(ConfigError, match="list file not found"):
        load_config(
            _write(
                tmp_path,
                "rules:\n  public_tunnel:\n    tunnel_domains: missing.txt\n",
            )
        )


def test_a_list_path_cannot_escape_the_project(tmp_path: Path) -> None:
    nested = tmp_path / "config"
    nested.mkdir()
    path = nested / "config.yaml"
    path.write_text(
        "rules:\n  public_tunnel:\n    tunnel_domains: ../../../../etc/hosts\n",
        encoding="utf-8",
    )
    with pytest.raises(ConfigError, match="escapes the project directory"):
        load_config(path)


def test_lists_skip_comments_and_blanks(tmp_path: Path) -> None:
    (tmp_path / "list.txt").write_text(
        "# a comment\n\nNGROK.IO\n  loca.lt  \n", encoding="utf-8"
    )
    assert load_list(tmp_path, "list.txt") == frozenset({"ngrok.io", "loca.lt"})


def test_an_unconfigured_list_switches_that_signal_off(tmp_path: Path) -> None:
    config = load_config(_write(tmp_path, "rules:\n  public_tunnel:\n    action: freeze\n"))
    assert config.resolve_list(config.rules.public_tunnel.tunnel_domains) == frozenset()


def test_a_rule_can_be_switched_off(tmp_path: Path) -> None:
    config = load_config(_write(tmp_path, "rules:\n  new_identity:\n    action: off\n"))
    assert config.rules.new_identity.action == "off"


@pytest.mark.parametrize("written", ["off", "no", "false", '"off"'])
def test_every_yaml_spelling_of_off_disables_the_rule(tmp_path: Path, written: str) -> None:
    # PyYAML turns off, no and false into the boolean False before pydantic sees
    # the value. All three mean the same thing to the person who wrote the file.
    config = load_config(
        _write(tmp_path, f"rules:\n  new_identity:\n    action: {written}\n")
    )
    assert config.rules.new_identity.action == "off"


@pytest.mark.parametrize("written", ["on", "yes", "true"])
def test_an_enabled_rule_must_name_its_action(tmp_path: Path, written: str) -> None:
    # "on" could mean freeze or flag, and the difference is whether a run stops.
    # Guessing either way is worse than refusing.
    with pytest.raises(ConfigError, match="ambiguous"):
        load_config(_write(tmp_path, f"rules:\n  public_tunnel:\n    action: {written}\n"))


def test_an_unknown_action_is_refused(tmp_path: Path) -> None:
    with pytest.raises(ConfigError, match="action"):
        load_config(_write(tmp_path, "rules:\n  public_tunnel:\n    action: halt\n"))


def test_the_heartbeat_action_takes_the_same_spellings(tmp_path: Path) -> None:
    config = load_config(_write(tmp_path, "engine:\n  heartbeat_action: off\n"))
    assert config.engine.heartbeat_action == "off"
