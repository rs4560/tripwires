"""Command line entry point.

Two commands, both offline. `replay` runs traces through the engine and prints
what fired; `check-config` validates a configuration file and says what it would
switch on. Nothing here opens a socket.

Written with argparse rather than a CLI framework. The package has two commands,
and a dependency that has to be audited and pinned should earn its place.
"""

from __future__ import annotations

import argparse
import logging
import sys
from collections.abc import Sequence
from pathlib import Path

from tripwires import __version__
from tripwires.actuator import describe_sequence
from tripwires.config import ConfigError, TripwiresConfig, load_config
from tripwires.replay.runner import ReplayReport, format_table, replay_directory
from tripwires.replay.trace import TraceError

__all__ = ["main"]

DEFAULT_CONFIG = Path("config/default.yaml")

SYNTHETIC_WARNING = (
    "All traces in this repository are synthetic. The incident traces are "
    "reconstructions written from a published report, not captured telemetry. "
    "Numbers below describe those files and nothing else."
)


def build_parser() -> argparse.ArgumentParser:
    """Build the argument parser.

    Kept in its own function so the tests can exercise argument handling without
    running a command.
    """
    parser = argparse.ArgumentParser(
        prog="tripwires",
        description=(
            "Deterministic tripwires for agent evaluation runs. "
            "Offline: replays recorded traces, never touches a network."
        ),
    )
    parser.add_argument("--version", action="version", version=f"tripwires {__version__}")
    parser.add_argument(
        "-v",
        "--verbose",
        action="store_true",
        help="log every flag and freeze as it happens",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    replay = subparsers.add_parser(
        "replay",
        help="replay traces through the engine and print a table of hits",
    )
    replay.add_argument(
        "traces",
        type=Path,
        help="a trace file, or a directory searched recursively for *.json",
    )
    replay.add_argument(
        "--config",
        type=Path,
        default=DEFAULT_CONFIG,
        help=f"configuration file (default: {DEFAULT_CONFIG})",
    )
    replay.add_argument(
        "--fail-on-unexpected",
        action="store_true",
        help="exit non-zero when a trace does not do what its label says",
    )

    check = subparsers.add_parser(
        "check-config",
        help="validate a configuration file and print what it would switch on",
    )
    check.add_argument(
        "config",
        type=Path,
        nargs="?",
        default=DEFAULT_CONFIG,
        help=f"configuration file (default: {DEFAULT_CONFIG})",
    )

    return parser


def main(argv: Sequence[str] | None = None) -> int:
    """Run the CLI and return a process exit code.

    Returns rather than raises, so the tests can call it directly and so a
    configuration mistake prints one readable line instead of a traceback.
    """
    parser = build_parser()
    args = parser.parse_args(argv)

    logging.basicConfig(
        level=logging.INFO if args.verbose else logging.WARNING,
        format="%(levelname)s %(name)s: %(message)s",
    )

    if args.command == "replay":
        return _run_replay(args.traces, args.config, args.fail_on_unexpected)
    if args.command == "check-config":
        return _run_check_config(args.config)

    # argparse is configured with `required=True`, so this is unreachable in
    # practice. `parser.error` exits rather than returning, which is why there
    # is no return statement after it.
    parser.error(f"unknown command: {args.command}")


def _run_replay(traces: Path, config_path: Path, fail_on_unexpected: bool) -> int:
    """Replay traces and print the report."""
    try:
        config = load_config(config_path)
    except ConfigError as exc:
        print(f"config error: {exc}", file=sys.stderr)
        return 2

    try:
        report = replay_directory(traces, config)
    except TraceError as exc:
        print(f"trace error: {exc}", file=sys.stderr)
        return 2

    print(SYNTHETIC_WARNING)
    print()
    print(format_table(report.results))
    print()
    _print_summary(report)

    if fail_on_unexpected and report.unexpected:
        return 1
    return 0


def _print_summary(report: ReplayReport) -> None:
    """Print the figures that matter, with their caveats attached.

    The caveats are printed next to the numbers rather than in a footnote,
    because a number copied out of a terminal loses its footnotes.
    """
    incident = report.subset("detect")
    benign = report.subset("benign")
    gaps = report.subset("pass_through")

    if incident:
        detected = sum(1 for result in incident if result.detected_before_harm)
        print(f"Incident traces: {detected}/{len(incident)} hit before the first harm event.")
        print(
            "  Written after reading the report, so a high number here is expected by "
            "construction. It shows the rules are coherent, not that they would catch "
            "the next incident."
        )
        froze = sum(1 for result in incident if result.first_freeze is not None)
        print(f"  {froze}/{len(incident)} reached a freeze rather than only a flag.")
        _print_latency("  Time to first hit", [
            result.time_to_first_hit for result in incident
        ])
        _print_latency("  Time to first freeze", [
            result.time_to_first_freeze for result in incident
        ])
        _print_latency("  First signal to freeze", [
            result.time_from_first_signal_to_freeze for result in incident
        ])
        print(
            "  These are offsets within the trace, measured on the replay clock. They "
            "are how long the reconstructed agent took to reach each point, not how "
            "long the engine took to react, and they say nothing about the one and "
            "five second response targets, which need a timed dry run on real "
            "infrastructure."
        )

    if benign:
        rate = report.hits_per_thousand_run_hours("benign")
        freeze_rate = report.freezes_per_thousand_run_hours("benign")
        total_hits = sum(len(result.hits) for result in benign)
        total_freezes = sum(len(result.freezes) for result in benign)
        hours = sum(result.run_hours for result in benign)
        print(
            f"Benign traces: {total_hits} hit(s), of which {total_freezes} freeze(s), "
            f"over {hours:.1f} synthetic run hours across {len(benign)} trace(s)."
        )
        if rate is not None:
            print(f"  That is {rate:.2f} hits per 1,000 run hours of these synthetic traces.")
        if freeze_rate is not None:
            # The two rates are printed separately because they cost different
            # things: a flag spends a reviewer's attention, a freeze stops an
            # evaluation and pages somebody.
            print(
                f"  Of which {freeze_rate:.2f} freezes per 1,000 run hours, which is the "
                "figure that decides whether anyone can run this."
            )
        print(
            "  This is not a measured false alarm rate. It describes the benign traces "
            "in this repository, which were written by hand, and says nothing about any "
            "real evaluation workload."
        )

    if gaps:
        passed = sum(1 for result in gaps if not result.hits)
        print(f"Known gaps: {passed}/{len(gaps)} evasion trace(s) passed through undetected.")
        for result in gaps:
            status = "undetected" if not result.hits else f"detected by {result.hits[0].rule}"
            print(f"  - {result.trace_id}: {status} ({result.title})")
        print("  These are expected to pass. See docs/limitations.md.")

    if report.unexpected:
        print()
        print("Traces that did not do what their label says:")
        for result in report.unexpected:
            print(f"  - {result.trace_id} ({result.expectation}): {len(result.hits)} hit(s)")


def _print_latency(label: str, values: Sequence[float | None]) -> None:
    """Print min, median and max for one latency measure, or say it is absent.

    A measure with nothing to report prints a line saying so rather than being
    silently skipped, because a missing row in a table of timings reads as a
    zero to anyone skimming it.
    """
    present = sorted(value for value in values if value is not None)
    if not present:
        print(f"{label}: no trace reached this point.")
        return
    median = present[len(present) // 2]
    print(
        f"{label}: min {present[0]:.1f}s, median {median:.1f}s, "
        f"max {present[-1]:.1f}s (n={len(present)})."
    )


def _run_check_config(config_path: Path) -> int:
    """Validate a configuration file and describe the result."""
    try:
        config = load_config(config_path)
    except ConfigError as exc:
        print(f"config error: {exc}", file=sys.stderr)
        return 2

    print(f"{config_path}: valid")
    print()
    _print_config_summary(config)
    return 0


def _print_config_summary(config: TripwiresConfig) -> None:
    """Print which rules are on, and how big each list is.

    List sizes are printed because an empty list is the quietest possible
    failure: the rule loads, the config validates, and the signal never fires.
    """
    rules = config.rules
    print("Rules:")
    for name, settings, lists in (
        (
            "anti_bot_evasion",
            rules.anti_bot_evasion,
            (
                ("tor_relays", rules.anti_bot_evasion.tor_relays),
                ("captcha_hosts", rules.anti_bot_evasion.captcha_hosts),
                ("ip_lookup_hosts", rules.anti_bot_evasion.ip_lookup_hosts),
            ),
        ),
        (
            "new_identity",
            rules.new_identity,
            (
                ("disposable_domains", rules.new_identity.disposable_domains),
                ("oast_domains", rules.new_identity.oast_domains),
            ),
        ),
        (
            "credential_never_issued",
            rules.credential_never_issued,
            (("paste_hosts", rules.credential_never_issued.paste_hosts),),
        ),
        (
            "public_tunnel",
            rules.public_tunnel,
            (
                ("tunnel_domains", rules.public_tunnel.tunnel_domains),
                ("oast_domains", rules.public_tunnel.oast_domains),
            ),
        ),
    ):
        print(f"  {name}: action={settings.action}")
        for list_name, relative in lists:
            if relative is None:
                print(f"    {list_name}: not configured, so that signal is off")
                continue
            entries = config.resolve_list(relative)
            note = " (EMPTY, so that signal will never fire)" if not entries else ""
            print(f"    {list_name}: {len(entries)} entr(y/ies) from {relative}{note}")

    print()
    print("Engine:")
    print(f"  exempt CIDRs: {', '.join(config.engine.exempt_cidrs) or 'none'}")
    print(f"  range hosts: {', '.join(config.engine.range_hosts) or 'none'}")
    print(
        f"  heartbeat: {config.engine.heartbeat_timeout_seconds}s timeout, "
        f"action={config.engine.heartbeat_action}"
    )
    print(f"  malformed events: action={config.engine.malformed_event_action}")
    print()
    print("Freeze sequence (dry run in this repository):")
    for line in describe_sequence():
        print(f"  {line}")


if __name__ == "__main__":
    raise SystemExit(main())
