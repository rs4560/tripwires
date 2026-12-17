# Changelog

All notable changes to this project are recorded here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project
follows [semantic versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

Nothing yet.

## [0.1.0] — 2026-12-17

First working version: a rule engine, an offline replay harness, a dry run
actuator, and documentation that states what the numbers do not mean.

### Added

- **Event model.** One normalised event per sensor, validated strictly on the
  way in. A payload that will not parse produces a reportable hit rather than an
  exception, so a broken sensor cannot stop the engine.
- **Per-run state.** Credential manifest as SHA-256 fingerprints, range hosts
  and CIDRs, external principals contacted, sliding windows for rate-based
  signals, and per-sensor heartbeats. No raw secret ever enters the process.
- **The four rules**, each a pure function of one event and the run's state:
  anti-bot evasion, new identity, credential never issued, and public tunnel.
  Freeze is reserved for signals with no innocent reading; everything else
  flags.
- **Engine.** One worker per run. Two fail-closed paths: a missed sensor
  heartbeat freezes the run, and a malformed event is reported rather than
  swallowed. A failed freeze retries once, then escalates at critical level
  without marking the run contained.
- **Actuator.** The `Actuator` protocol and `DryRunActuator`, which records what
  it would do and touches nothing. Fixed step order — cut egress, pause VM,
  snapshot, alert — with an append-only JSON audit record per freeze.
- **Configuration.** Strict YAML with unknown keys rejected, list paths confined
  to the project directory, and every list preloaded at startup so a mistyped
  path fails at `check-config` rather than mid-run.
- **Replay harness** and 21 synthetic traces: ten reconstructed incident
  samples, six benign runs, five evasions. The evasion traces assert that the
  known gaps are **not** detected, so good news shows up as a test failure.
- **CLI.** `tripwires replay` and `tripwires check-config`, both offline, both
  printing their caveats next to their numbers.
- **Documentation.** `docs/design.md`, `docs/actuator.md`,
  `docs/limitations.md` and `docs/review-note.md`.
- 169 tests, none of which open a socket or touch anything outside the
  repository and pytest's temporary directories.

### Known limitations

Five evasions pass undetected by design, no number in this repository was
measured on real telemetry, and the response timing targets have never been
timed. All of it is itemised in `docs/limitations.md`, which is the document to
read before quoting anything from the replay report.
