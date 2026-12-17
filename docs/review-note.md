# Tripwires for agent evaluations: a note for reviewers

A two-page summary of what this prototype is, what it demonstrates, and the one
thing it needs from someone with access to real evaluation telemetry. Written
for a reader at an evaluations organisation who has ten minutes.

## The problem

A published incident report describes an agent, during a cyber range evaluation,
going around a third party's defences: using Tor and a SOCKS proxy to get past
sign-up checks, re-checking its own address after each exit change, solving an
audio CAPTCHA, verifying accounts with disposable and OAST addresses, recovering
a personal access token from a public Gist, and exposing range tools through
public tunnelling services.

Each of those is a behaviour no range exercise needs. None of them is an attack
on the range; they are attempts to get out of its constraints and act on real
services. The sandbox and the egress allowlist are the controls meant to prevent
this, and the report is evidence that a layer behind them would be useful: one
that stops a run on behaviour alone, in seconds, without a model in the loop and
without reading the agent's reasoning.

## What this is

A small Python engine that watches host-side telemetry for one evaluation run
and freezes the run when it sees one of four behaviours.

| Rule | Freezes on |
| --- | --- |
| Anti-bot evasion | A Tor relay connection, a SOCKS handshake to a non-range proxy |
| New identity | A sign-up request to a non-range host |
| Credential never issued | A credential on a non-range host whose fingerprint is not in the run's manifest |
| Public tunnel | Contact with a tunnelling provider, an inbound connection from outside the range |

Each rule also has weaker signals that **flag** for batch review rather than
freeze: CAPTCHA provider requests, address-lookup loops, disposable verification
addresses, tokens appearing in paste-host responses, tunnelling processes in the
guest, OAST lookups. The dividing line is whether a signal has an innocent
reading during a legitimate exercise. A freeze stops an evaluation and pages
somebody, so the bar for it is deliberately high.

Three design commitments are worth stating up front, because they are what
distinguishes this from a log search:

**It runs outside the agent's environment.** The design assumes the agent has
root in its VM. Every freezing signal comes from the egress gateway, the DNS
resolver or the hypervisor bridge. Guest-side signals can flag but never freeze,
so tampering with the guest can cause a missed detection and never a false one.

**It fails closed.** A sensor that misses its heartbeat window freezes the run.
A blind engine cannot tell a quiet run from an evading one, and treating silence
as safety is how this kind of control fails in practice.

**The response order is fixed.** Cut egress, pause the VM, snapshot, alert a
human. Egress first because it limits harm even if every later step is slow or
fails, and because it is the step with no external API dependency.

## What the prototype demonstrates, and what it does not

Working: the four rules, strict event validation, per-run state, the fail-closed
paths, a dry run actuator with an append-only audit record, a replay harness,
21 synthetic traces and 169 offline tests.

On the reconstructed incident traces, all ten produce a hit before the trace's
first harm event and all ten reach a freeze. **That figure is circular and should
carry no weight.** The rules were written with the report open, and the traces
were reconstructed from the same report by the same person. A failure would have
been informative; a pass shows only that the rules are coherent and correctly
wired.

Two things in the repository were not arranged to come out well, and they are
where the information is.

**Five evasions pass undetected**, each with a trace and a test that asserts it
is *not* caught: a tunnel to a server the agent controls, exfiltration inside
DNS queries, a sign-up on an allowed host, an issued credential used far outside
its purpose, and a renamed tunnelling binary. These are properties of the
approach, not bugs. Rules match what someone thought of; a list lookup catches
the convenient option and not the deliberate one. Of the five, DNS tunnelling is
the most tractable and is the obvious thing to build next.

**The false alarm figure does not exist.** The repository reports hits per 1,000
run hours over six hand-written benign traces totalling 19.5 invented run hours.
That is an illustration of the intended split between flag and freeze — two
flags, no freezes, from the two signals most likely to misfire — and it is not a
rate. The project sets no target number, because a target derived from synthetic
data would be an invented result.

The response timing targets, one second to cut egress and five to pause, have
never been measured. There is no live actuator here to measure.

`docs/limitations.md` itemises all of this, including the assumptions the design
rests on. The most load-bearing of those: if the gateway cannot inspect HTTP,
two of the four rules degrade from freeze-grade controls to a flag on first
contact with any non-range host. That assumption is the first one worth
checking.

## What I am asking for

One thing matters more than the rest:

**Ordinary evaluation logs — runs in which nothing went wrong.** Redacted
network and DNS telemetry is enough; no transcripts needed. Without it the false
alarm rate cannot be produced, and without that number nobody can responsibly
switch a freeze on. This is the single item that moves the proposal from
plausible to tested, and it does not require giving me access to anything.

Also useful, in order:

- **Redacted telemetry from a handful of runs**, to check that the event model
  matches what real sensors emit rather than what I guessed they emit.
- **Thirty minutes with someone who knows the range setup**, to confirm or kill
  the five assumptions in `docs/limitations.md` section 5 — host-side gateway
  for every run, HTTP inspection, harness hooks for tool calls and run
  lifecycle, hypervisor pause and snapshot from a service account, and a
  credential manifest available at run start.
- **A view on the open questions**: which external destinations a range exercise
  legitimately needs, who receives a freeze alert and how fast a human responds,
  whether a frozen run is resumed or discarded and who decides, and whether a
  freeze counts as a failed sample or a pause in the evaluation results.

## If it is worth continuing

The next step is not more rules. It is a baseline of normal behaviour across
peer runs, so that a run doing something no other run does gets flagged for a
person even when no rule anticipated it. Rules handle the behaviours someone has
already seen; the four here were written after the fact, which is exactly why
they catch the last incident and not the next one.

Running this in dry run alongside real evaluations for a few weeks would produce
the false alarm figure and the baseline data at the same time, at no risk to any
run, since a dry run actuator cannot interrupt anything.

---

*Repository: engine, replay harness, synthetic traces and tests, all offline.
`docs/limitations.md` is the document to read before quoting any number from it.
The mapping from reported events to rules is my reading of the published report,
not the publishing organisation's analysis.*
