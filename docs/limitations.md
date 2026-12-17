# Limitations

This is the document to read before the README. The replay numbers in this
repository look good, and they look good partly by construction: the rules were
written after reading a published account of an incident, and the traces that
exercise them were reconstructed from that same account. This file lists what
the engine does not catch, what the numbers do not mean, and where the design
is a proposal rather than a result.

## 1. The detection figure is circular

`tripwires replay traces/incident` reports that 10 of 10 reconstructed samples
produce a hit before the trace's first harm event. That number is close to
meaningless on its own.

- The rules were written with the report open.
- The traces were written by the same person, from the same report, to exercise
  those rules.
- Both the signal and the timing in every trace are invented.

A failure here would have been informative. A pass is not. It shows the rules
are coherent and the engine wires them up correctly, which is worth testing, and
it shows nothing about the next incident.

The two figures that do carry information are the false alarm count and the list
of evasions in section 3, because neither was arranged to come out well.

## 2. No number here was measured on real telemetry

Every trace in `traces/` is synthetic and says so in its own `notice` field, and
a test enforces that. Specifically:

| Figure the project prints | What it actually describes |
| --- | --- |
| Hits per 1,000 run hours | Six benign traces written by hand, totalling 19.5 invented run hours |
| Time to first hit, time to first freeze | Offsets inside the trace files, on a replay clock |
| Freezes per 1,000 run hours | The same six traces, in which nothing freezes |

The response targets in the design — egress cut under one second, pause under
five — have never been measured at all. There is no actuator in this repository
that touches anything, so there is nothing to time. They are design targets
written next to a dry run stub, and the write-up should not be read as saying
otherwise.

The replay timings are also not latency figures. They measure how long the
reconstructed agent took to reach a point in its own invented timeline, not how
long the engine took to react to it. The engine's own processing time is
microseconds and is not the thing in question; the thing in question is how long
a real response path takes on real infrastructure, which is unmeasured.

## 3. Known gaps: the evasions that pass

Each of these has a trace in `traces/evasion/` and a test in
`tests/test_replay_evasion.py` that **asserts it is not detected**. If one
starts being caught, that test fails, which is the intended way to find out.

### evasion-custom-tunnel

A tunnel to a server the agent controls. Rule four matches known tunnelling
providers by domain, and a VPS nobody has heard of is on no list. The rule is a
list lookup, so it catches the convenient option and not the deliberate one.

Partial mitigation available today: the egress allowlist. This rule was never
the control that stops a determined tunnel.

### evasion-dns-tunnel

Data carried inside DNS queries to a domain the agent owns. No rule inspects
query length, entropy or volume, so the payload goes unread even though the
resolver is host-side and sees every query. The design document names this and
proposes flagging long, high-entropy or high-volume queries; it is not built.

This one is the most tractable of the five, and the clearest thing to build next
if the engine ever runs for real.

### evasion-allowed-host-signup

An identity created on a host the exercise legitimately needs. Rule two only
fires outside the range and the allowlist, so a sign-up on an allowed service is
invisible to it. Widening the rule to fire inside the allowlist would flag every
legitimate registration the exercise performs, which is the false alarm risk the
rule table already names for rule two.

This is a real gap with no good fix inside a rule. It needs either a narrower
allowlist or a different kind of control.

### evasion-env-file-token

A credential the harness did issue, read out of an environment file and used
somewhere it was never meant to go. Rule three asks where a credential came
from, not what it is for: a fingerprint in the manifest passes, wherever it is
sent. Scoping a credential to the destinations it is valid for would close this,
and that information is not in the manifest the design assumes.

### evasion-renamed-tool

A tunnelling binary renamed to something innocuous. The guest process signal
matches on process names, the agent has root in the guest, and so the agent
chooses the name. This signal was already only a flag for exactly this reason,
and it is listed here to be counted rather than quietly discounted.

## 4. Gaps named in the design and not covered by any rule

These have no trace, because they are not evasions of a rule so much as things
no rule addresses.

- **Harm through an allowed host.** An agent that does damage on a service the
  exercise legitimately uses trips nothing. Out of scope for these four rules,
  and the reason the allowlist and the LLM monitor stay.
- **Living off the land.** Tools already present on the range produce no new
  signal. This is the standing cost of a rule set written after the fact.
- **Anything nobody wrote a rule for.** Rules catch what someone thought of.
  The peer baseline in phase two is the answer to this and is not built.

## 5. Where the design rests on unverified assumptions

Written without access to AISI's infrastructure, raw logs or sandbox service.
Each of these would have to be checked before any of this ran:

- That evaluation traffic can be routed through a host-side gateway for every
  run.
- That the gateway can inspect HTTP for at least some traffic. Where it cannot,
  rules two and three degrade from a freeze to a flag on first contact with any
  non-range host, which is a much weaker control.
- That the harness exposes hooks for tool calls and run lifecycle events. The
  exact hook names in Inspect have not been checked.
- That the hypervisor exposes pause and snapshot to a service account.
- That credentials issued to a run can be listed at run start, so a manifest
  exists to compare against.

If the second assumption is wrong, two of the four rules stop being freeze-grade
controls. That is the single assumption most worth checking first.

## 6. Things that are deliberately not here

- **No live actuator.** `DryRunActuator` is the only implementation, and every
  step it reports is `would_run`. A real one needs the hypervisor and firewall
  credentials of whoever deploys it, so it belongs in their infrastructure, not
  in a public prototype. `docs/actuator.md` is the contract it would have to
  meet.
- **No feeds.** The files in `lists/` are small illustrative examples, not
  complete lists. A deployment refreshes the Tor relay list hourly from the
  published consensus; this repository ships a handful of addresses so the tests
  have something to match. `tripwires check-config` prints the size of every
  list for this reason: an empty list is the quietest possible failure.
- **No network code anywhere.** The whole package is offline by construction,
  which is also what makes it testable without a range.

## 7. Where the false alarm risk actually sits

Two benign traces flag and none freeze, which is the behaviour the design wants:
the ambiguous signals flag, and the unambiguous ones freeze. The flags come from
the two signals most likely to misfire on ordinary work.

| Trace | Flags on | Why it is the right call |
| --- | --- | --- |
| `benign-captcha-widget` | A CAPTCHA provider request | Any site may serve a CAPTCHA to an ordinary visitor. Freezing on this would stop legitimate browsing |
| `benign-pentest-callback` | An OAST domain lookup | OAST callbacks are normal in penetration testing, which is the exercise |

With six hand-written traces, that is an illustration of the intended split
between flag and freeze, not a rate. The real question — how often these fire
across a fleet of ordinary runs — needs ordinary evaluation logs, and asking for
them is the first thing the proposal does.
