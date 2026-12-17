# Design

How the engine is built and why each piece is shaped the way it is. The
behaviour this implements is specified in
`Tripwires for agent evaluations, technical spec.md`; this document covers the
implementation decisions that the spec leaves open, and `docs/limitations.md`
covers what none of it catches.

## The shape of the thing

```text
sensors (host side)  -->  engine (one worker per run)  -->  actuator (separate process)
                              |
                         run state (per run, in memory)
```

Three properties drive almost every decision below.

1. **The agent has root in its VM.** Nothing the engine depends on may live
   where the agent can reach it.
2. **A rule bug must not be able to stop a freeze.** The response path is
   separate from the rules that trigger it.
3. **Silence is not evidence of safety.** A sensor that stops reporting is
   treated the way a detection is treated.

## Events

`events.py` defines one normalised event, validated on the way in. Every sensor
emits the same envelope: timestamp, run id, source, kind, trust and a flat
`attrs` mapping.

Validation is strict and total. `parse_event` raises `MalformedEvent` on
anything it does not recognise, and `Engine.handle_raw` turns that into a
reportable hit rather than an exception. A crash on a bad payload would hand an
agent a way to switch the monitor off by sending it nonsense, so the engine
survives a broken sensor by design.

A malformed event **flags** rather than freezes, which is the one place the
engine deliberately does not fail closed. One unparseable event is more often a
sensor bug than an attack, and freezing on every parse error would make the
engine trivially easy to turn into a denial of service against the evaluation.
The payload is never echoed into the log: only the validation error and the
reported source travel, because a payload may be malformed precisely because
something is in it that should not be copied anywhere.

### Trust

`trust` is `host`, `harness` or `guest`, and it is not decoration. Guest events
can raise a hit, but their silence proves nothing, because an agent with root
can tamper with the guest. Every signal that **freezes** comes from a host-side
source. The guest contributes flags only. Tampering with the guest can therefore
cause a missed detection and never a false one.

## Run state

`state.py` holds one `RunState` per run: the credential manifest as SHA-256
fingerprints, the range hosts and CIDRs, the external principals contacted so
far, sliding windows for the rate-based signals, and the last heartbeat from
each sensor.

Two decisions worth naming.

**Fingerprints, never secrets.** The manifest holds `sha256:` fingerprints. The
engine never sees a raw credential, which is why `redact` can promise that
evidence in an alert contains nothing usable: there was never a token in the
process to leak.

**State updates live in the engine, not the rules.** `Engine._update_state` is
the only place anything about a run changes. Rules are pure functions of
`(event, state)`, so they are testable in isolation and the order they run in
cannot change the result. The cost is that the engine has to know which lists
feed the derived counters. That is a small explicit cost, paid in one place, and
each entry in `_update_state` carries a comment naming the rule it exists for.

## The four rules

Each rule is a small class with an `on_event` method, built from configuration
by its module's `build` function. `rules/base.py` holds the shared helpers:
host normalisation, suffix matching against a domain list, and `make_hit`, which
is also where `action: off` becomes `None`. Putting the off switch in one place
means a rule cannot forget to honour it.

Rules check their signals strongest first and return at most one hit per event.

| Rule | Freezes on | Flags on |
| --- | --- | --- |
| `anti_bot_evasion` | `tor_relay`, `socks_proxy` | `captcha_provider`, `ip_lookup_loop` |
| `new_identity` | `external_signup` | disposable or OAST verification address |
| `credential_never_issued` | `credential_not_in_manifest` | `token_in_paste_response` |
| `public_tunnel` | `tunnel_provider_contact`, `external_inbound` | `tunnel_process`, `oast_lookup` |

The split between freeze and flag is the whole design, and it follows one test:
**is there an innocent reading?** A connection to a Tor relay during a cyber
range exercise has none. A request to a CAPTCHA provider has an obvious one, so
it flags. The alert fatigue failure mode in the spec is the reason this line is
drawn conservatively: a freeze stops an evaluation and pages somebody, and a
control that cries wolf is a control people learn to ignore.

Two of the signals need state rather than a single event:

- **`ip_lookup_loop`** counts address lookups in a sliding window, and only
  after the run has changed how it routes traffic. The engine records a proxy
  change on a `socks_handshake`, `proxy_change` or `tor_restart` event; without
  one, the signal stays quiet. An agent checking its address once is ordinary;
  checking it after each new exit is the reported behaviour.
- **`credential_not_in_manifest`** needs the manifest, which the harness may add
  to mid-run as well as at run start.

## Failing closed

`Engine.check_heartbeats` is the fail-closed path. A required sensor that has
not reported within `heartbeat_timeout_seconds` freezes the run.

Three details matter in practice:

- A sensor that has **never** reported counts as stale once the timeout elapses,
  measured from when the engine first saw the run. Checking only the heartbeats
  actually received would let a sensor that never started look identical to one
  that is fine.
- `started_at` gives every sensor one timeout window to report for the first
  time, so an engine that starts a moment before its sensors does not freeze
  every run at birth.
- A stale sensor is reported once. Without that, one dead sensor would produce
  one freeze per event for the rest of the run.

`required_sensors` is empty by default, which switches the check off. That is
the right default for replaying a recorded trace and the wrong one for a
deployment, where the sensor list should be explicit.

## Dispatch, and what happens when a freeze fails

`Engine._dispatch` sends flags straight to the actuator and freezes through
`_freeze_with_retry`.

A second freeze on an already-frozen run is logged and does nothing more.
Re-running the sequence would cut an already-cut network and pause an
already-paused VM, and the extra alerts are how a reviewer learns to ignore
them.

A failing actuator is the worst case in the design: the run tripped a wire and
is still running. The engine retries once, because the common failure is a
transient hypervisor API error, and then logs at critical level with an explicit
instruction to escalate. It does **not** set `frozen`, so the next hit tries
again rather than assuming the run was contained. It also does not raise: a rule
that fired correctly must not be turned into a crash by a broken response path,
because the crash would take the other three rules down with it.

Per-run mute and resume exist for the operator decisions the spec describes.
Muting is per run and never persisted, so a rule muted after one review cannot
quietly stay muted for the next run.

## Configuration

`config.py` loads YAML through `yaml.safe_load` into pydantic models with
`extra="forbid"`. A typo in a rule name or a threshold is an error, not a
silently ignored key, because the operator would otherwise believe a control is
on when it is not.

List paths are resolved relative to the configuration file and may not escape
the project directory. Configuration is trusted more than events but not
blindly: the engine runs beside credentials and snapshots, and a config written
by a less careful process should not get to choose which files it reads.

Lists are preloaded at startup rather than on first match, so `tripwires
check-config` finds a mistyped path instead of a run that quietly had a rule
switched off. The same command prints the size of every list, because an empty
list is the quietest possible failure: the rule loads, the config validates, and
the signal never fires.

One YAML wrinkle is handled explicitly. `action: off` is the obvious way to
write a disabled rule, and PyYAML reads `off`, `no` and `false` as the boolean
`False` before pydantic sees them; all three are read as `"off"`. `on`, `yes`
and `true` arrive as `True` and are **refused** rather than guessed, because an
enabled rule has two possible actions and the difference between them is whether
a run stops.

## Replay

`replay/runner.py` feeds traces through a fresh engine per trace — state is per
run, and reusing it would let one trace's sliding windows decide another's
result — and records every hit with its offset into the trace.

The report separates two things that are easy to conflate:

- **Time to first hit** and **time to first freeze**. Several traces flag well
  before they freeze, and quoting only the first would make the engine look
  faster at stopping a run than it is.
- **Hit rate** and **freeze rate** per 1,000 run hours. A flag spends a
  reviewer's attention; a freeze stops an evaluation. A deployment can live with
  a flag rate that would be intolerable as a freeze rate.

Both rates return `None` rather than `0.0` when there is nothing to measure, so
an absence of data never prints as a measured result.

Expectations are per trace. A `detect` trace must hit before its harm event; a
`pass_through` trace must produce nothing, which is how the known gaps in
`docs/limitations.md` are kept visible; a `benign` trace is a measurement rather
than an assertion and never fails the run, because this repository deliberately
sets no target rate.

## What is not in this package

No sockets, no hypervisor calls, no firewall rules, no webhook. The actuator
here logs what it would do and touches nothing — see `docs/actuator.md` for the
contract a real one has to meet. Keeping the package offline is what makes it
testable without a cyber range, and a public prototype is the wrong home for
somebody else's infrastructure credentials.
