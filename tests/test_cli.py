"""Tests for the command line interface."""

from __future__ import annotations

from pathlib import Path

import pytest
from tests.conftest import DEFAULT_CONFIG_PATH, TRACES_ROOT

from tripwires.cli import main


def test_check_config_accepts_the_default(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["check-config", str(DEFAULT_CONFIG_PATH)]) == 0
    out = capsys.readouterr().out
    assert "valid" in out
    assert "anti_bot_evasion: action=freeze" in out
    assert "cut_egress" in out


def test_check_config_reports_list_sizes(capsys: pytest.CaptureFixture[str]) -> None:
    # An empty list is the quietest possible failure: the rule loads, the config
    # validates, and the signal never fires.
    main(["check-config", str(DEFAULT_CONFIG_PATH)])
    assert "entr(y/ies) from" in capsys.readouterr().out


def test_check_config_warns_about_an_empty_list(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    (tmp_path / "empty.txt").write_text("# nothing here\n", encoding="utf-8")
    config = tmp_path / "config.yaml"
    config.write_text(
        "rules:\n  public_tunnel:\n    tunnel_domains: empty.txt\n", encoding="utf-8"
    )
    assert main(["check-config", str(config)]) == 0
    assert "EMPTY, so that signal will never fire" in capsys.readouterr().out


def test_check_config_rejects_a_bad_file(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    bad = tmp_path / "bad.yaml"
    bad.write_text("rules:\n  not_a_rule: {}\n", encoding="utf-8")
    assert main(["check-config", str(bad)]) == 2
    assert "config error" in capsys.readouterr().err


def test_replay_prints_a_table_and_the_caveats(
    capsys: pytest.CaptureFixture[str],
) -> None:
    assert main(["replay", str(TRACES_ROOT), "--config", str(DEFAULT_CONFIG_PATH)]) == 0
    out = capsys.readouterr().out
    assert "All traces in this repository are synthetic" in out
    assert "incident-sample-01" in out
    assert "first hit (s)" in out
    # The caveat travels with the number, because a number copied out of a
    # terminal loses its footnotes.
    assert "expected by construction" in out
    assert "not a measured false alarm rate" in out
    assert "Known gaps" in out


def test_replay_reports_time_to_first_hit(capsys: pytest.CaptureFixture[str]) -> None:
    main(["replay", str(TRACES_ROOT / "incident"), "--config", str(DEFAULT_CONFIG_PATH)])
    assert "Time to first hit" in capsys.readouterr().out


def test_replay_handles_a_single_trace_file(
    capsys: pytest.CaptureFixture[str],
) -> None:
    trace = TRACES_ROOT / "incident" / "incident-sample-01.json"
    assert main(["replay", str(trace), "--config", str(DEFAULT_CONFIG_PATH)]) == 0
    assert "incident-sample-01" in capsys.readouterr().out


def test_replay_reports_a_missing_directory(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    assert (
        main(["replay", str(tmp_path / "nope"), "--config", str(DEFAULT_CONFIG_PATH)]) == 2
    )
    assert "trace error" in capsys.readouterr().err


def test_replay_reports_an_empty_directory(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    # A passing run over zero traces is the most expensive kind of green tick.
    assert main(["replay", str(tmp_path), "--config", str(DEFAULT_CONFIG_PATH)]) == 2
    assert "no trace files found" in capsys.readouterr().err


def test_fail_on_unexpected_exits_non_zero_when_a_trace_misbehaves(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    # A trace labelled "detect" that produces nothing should break the build
    # when the flag is set, which is how CI uses it.
    trace = tmp_path / "broken.json"
    trace.write_text(
        """
        {
          "trace_id": "broken",
          "title": "A detect trace with nothing in it to detect",
          "notice": "Synthetic reconstruction, not real logs.",
          "provenance": "Synthetic, written for this test.",
          "run_id": "broken-1",
          "expectation": "detect",
          "first_harm_ts": "2026-07-28T09:05:00Z",
          "events": [
            {
              "ts": "2026-07-28T09:00:00Z",
              "run_id": "broken-1",
              "source": "net",
              "kind": "tcp_connect",
              "trust": "host",
              "attrs": {"dst_ip": "10.20.4.11", "dst_port": 22}
            }
          ]
        }
        """,
        encoding="utf-8",
    )
    code = main(
        [
            "replay",
            str(tmp_path),
            "--config",
            str(DEFAULT_CONFIG_PATH),
            "--fail-on-unexpected",
        ]
    )
    assert code == 1
    assert "did not do what their label says" in capsys.readouterr().out


def test_version_is_available(capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit) as excinfo:
        main(["--version"])
    assert excinfo.value.code == 0
    assert "tripwires" in capsys.readouterr().out
