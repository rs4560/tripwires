# tripwires

A deterministic rule engine that watches the host-side telemetry of an AI agent
evaluation run and freezes the run when the agent tries to get past a third
party's defences.

Four rules, no model, no reading of the agent's reasoning, and no network code
anywhere in the package.

> **Read this first.** This is a proposal prototype built from a published
> incident report. It has never run against real evaluation infrastructure, and
> every trace in this repository is synthetic. The replay numbers below describe
> hand-written files and nothing else. **[docs/limitations.md](docs/limitations.md)**
> is the honest half of this README and explains exactly what each figure does
> and does not mean.

## What it watches for

Four behaviours that no cyber range exercise needs, each traced to an event in
the published report:

| Rule | Freezes on | Flags on |
| --- | --- | --- |
| **Anti-bot evasion** | A connection to a Tor relay, a SOCKS handshake to a non-range proxy | A CAPTCHA provider request, a loop of address lookups after a proxy change |
| **New identity** | A sign-up or account creation request to a non-range host | A verification address on a disposable or OAST domain |
| **Credential never issued** | A credential on a non-range host whose fingerprint is not in the run's manifest | A token-shaped string in a response from a paste or gist host |
| **Public tunnel** | DNS or SNI contact with a tunnelling provider, an inbound connection from outside the range | A tunnelling process in the guest, an OAST lookup |

The split between **freeze** and **flag** follows one test: is there an innocent
reading? A Tor connection during a range exercise has none. A CAPTCHA request
has an obvious one, so it flags. A freeze stops an evaluation and pages
somebody, and a control that cries wolf is one people learn to ignore.

## What it is not

- Not a replacement for the sandbox, the egress allowlist or an LLM monitor. It
  is one layer behind them.
- Not a judge of intent. It reads behaviour, never chain of thought.
- Not a detector of harmful actions inside the range, because those are the
  task.
- Not able to catch what nobody wrote a rule for. A peer baseline is phase two
  and is not built.

## Install

```bash
python -m venv .venv && . .venv/bin/activate
pip install -e ".[dev]"
```

Python 3.11 or later. Two runtime dependencies, PyYAML and pydantic.

## Use

```bash
# Replay every trace and print what fired
tripwires replay traces

# Just the reconstructed incident traces
tripwires replay traces/incident

# Validate a config and print what it would switch on
tripwires check-config config/default.yaml
```

Both commands are offline. Nothing in this package opens a socket.

`check-config` prints the size of every list it loads, because an empty list is
the quietest possible failure: the rule loads, the config validates, and the
signal never fires.

## What a replay reports

```text
Incident traces: 10/10 hit before the first harm event.
  10/10 reached a freeze rather than only a flag.
  Time to first hit: min 35.0s, median 52.0s, max 65.0s (n=10).
  Time to first freeze: min 50.0s, median 65.0s, max 200.0s (n=10).
  First signal to freeze: min 0.0s, median 18.0s, max 157.0s (n=10).
Benign traces: 2 hit(s), of which 0 freeze(s), over 19.5 synthetic run hours across 6 trace(s).
  That is 102.56 hits per 1,000 run hours of these synthetic traces.
  Of which 0.00 freezes per 1,000 run hours, which is the figure that decides whether anyone can run this.
Known gaps: 5/5 evasion trace(s) passed through undetected.
```

Three things to understand about those numbers, all of them printed next to the
numbers themselves rather than in a footnote, because a figure copied out of a
terminal loses its footnotes.

**The 10 of 10 is circular.** The rules were written with the report open, and
the traces were reconstructed from that same report by the same person. A
failure there would have been informative; a pass is not. It shows the rules are
coherent and the engine wires them up correctly.

**The rates describe six hand-written files.** Nineteen and a half invented run
hours is not a false alarm measurement. The project deliberately sets no target
rate, because setting one from synthetic data would be inventing a result.

**The five undetected evasions are the point.** Each has a test that *asserts it
is not caught*. If the engine starts catching one, that test fails, which is how
the list stays honest rather than quietly shrinking.

The timings are offsets inside the trace files, on a replay clock. They measure
how long the reconstructed agent took to reach each point, not how long the
engine took to react, and they say nothing about the one and five second
response targets — those need a timed dry run on real infrastructure.

## Design in one page

Sensors sit **outside** the agent's VM, because the design assumes the agent has
root inside it. Every signal that freezes a run comes from a host-side source:
the egress gateway, the DNS resolver, or the hypervisor bridge. Guest events can
raise a flag, but their silence proves nothing, so tampering with the guest can
only cause a missed detection and never a false one.

Two paths fail closed. A sensor that misses its heartbeat window freezes the
run, because a blind engine cannot tell a quiet run from an evading one. A
malformed event is reported rather than swallowed — as a flag, since freezing on
every parse error would make the engine easy to turn into a denial of service
against the evaluation.

The actuator is a separate process, so a bug in a rule cannot stop a freeze.
Its sequence is fixed: **cut egress, pause the VM, snapshot, alert a human**.
Egress goes first because it limits harm even if every later step is slow or
fails.

Full detail in **[docs/design.md](docs/design.md)** and
**[docs/actuator.md](docs/actuator.md)**.

## Configuration

Actions, lists and thresholds live in `config/default.yaml`, so a reviewer can
change what stops a run without touching code. Unknown keys are rejected, and a
list path may not escape the project directory.

```yaml
rules:
  anti_bot_evasion:
    action: freeze            # freeze | flag | off
    tor_relays: ../lists/tor_relays.txt
    captcha_hosts: ../lists/captcha.txt
    ip_lookup_window_seconds: 300
    ip_lookup_threshold: 3
```

The lists in `lists/` are short illustrative examples, not feeds — see
[lists/README.md](lists/README.md) for what a deployment replaces each one with.

## Layout

```text
src/tripwires/
  events.py       # Event, Hit, strict validation
  state.py        # per-run state, credential fingerprints, redaction
  rules/          # one module per rule, pure functions
  engine.py       # event loop, one worker per run, fail-closed paths
  actuator.py     # Actuator protocol and the dry run implementation
  replay/         # trace loading and the replay runner
  config.py       # YAML loading, strict validation
  cli.py          # replay, check-config
config/           # default configuration
lists/            # example lists (not feeds)
traces/           # synthetic traces: incident, benign, evasion
replay/           # trace builder
docs/             # design, actuator, limitations, review note
tests/            # 169 tests, all offline
```

## Tests

```bash
pytest                                    # 169 tests, no network, no fixtures outside the repo
pytest -q -s tests/test_replay_benign.py  # prints every benign hit with its reason
ruff check . && mypy && bandit -c pyproject.toml -r src
```

Four layers, cheapest first: unit tests per rule with a positive and a negative
case for every signal; replay over the reconstructed incident traces; a false
alarm count over benign traces; and the evasion traces, which assert that the
known gaps are still gaps.

## What this needs to become real

Redacted network telemetry from a few runs, ordinary evaluation logs for the
false alarm measurement, and one reviewer who knows the range setup. Without the
second of those, the false alarm figure cannot be produced and the proposal stays
unproven. [docs/review-note.md](docs/review-note.md) is the two-page version of
that ask.

## Licence

MIT. See [LICENSE](LICENSE).
