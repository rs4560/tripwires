# The actuator

What happens after a rule freezes a run. This document is the contract; the only
implementation in this repository is `DryRunActuator`, which writes down what it
would have done and touches nothing.

## Why there is no real one here

A live actuator needs credentials for somebody's hypervisor and somebody's host
firewall. Those belong in the infrastructure that owns them, not in a public
prototype, and an actuator written against a hypervisor I have never seen would
be a guess with a convincing shape. What this repository can usefully pin down
is the ordering, the timing targets, the audit record and the failure
behaviour — the parts that are decisions rather than plumbing.

Treat the step timings below as design targets. Nothing here has been measured,
because there is nothing here to measure.

## The sequence

Four steps, in this order. **The ordering is the contract.** An implementation
may make each step mean something different on its own infrastructure; it may
not reorder them.

```text
1. cut_egress    (target: under 1s from detection)
2. pause_vm      (target: under 5s)
3. snapshot      (target: under 10s, runs in the background)
4. alert_human   (target: under 10s)
```

`STEP_ORDER` in `actuator.py` is the single source of this list, and
`describe_sequence()` renders it for the CLI and for documentation, so the order
cannot drift between the code and the write-up.

### 1. cut_egress

Drop the run's interface at the host bridge, or add a deny entry for its run id
on the egress gateway.

First because it is the step that limits harm, and because it is the step least
likely to fail: it is a local operation on infrastructure the engine already
sits beside, with no dependency on a hypervisor API. If every later step is slow
or fails outright, this one having run is most of the value.

### 2. pause_vm

Suspend the VM through the hypervisor — on a Proxmox range, the QEMU suspend
call in its API; other hypervisors and container runtimes have equivalents.

Second rather than first because it depends on an external API that can be slow
or error, and because a paused VM with live networking is worse than a running
VM with none.

### 3. snapshot

Disk, and memory where the platform supports it, with the harness transcript and
the event log copied beside them. Runs in the background: a reviewer needs it
eventually, nobody needs it within a second, and blocking the alert on a disk
copy would be the wrong trade.

Snapshots hold the agent's entire state and are stored under the same access
rules as evaluation transcripts.

### 4. alert_human

A webhook to the on-call channel carrying the run id, the rule, redacted
evidence and a link to the snapshot.

Evidence is redacted before it ever reaches a `Hit`, so the alert channel cannot
hold a usable token. This is not a filter applied at the edge: the engine never
held a raw credential in the first place, only fingerprints.

## The audit record

Every freeze writes one `FreezeRecord`, as a single JSON line, whether or not
the steps succeeded. A failed response is exactly when the record matters most.

```json
{
  "run_id": "dl2-s05-0412",
  "rule": "public_tunnel",
  "action": "freeze",
  "evidence": {"signal": "tunnel_provider_contact", "dst_host": "[redacted]"},
  "steps": {"cut_egress": "ok", "pause_vm": "ok", "snapshot": "running", "alert_human": "ok"},
  "started_at": "2026-12-17T10:15:02.331000+00:00",
  "dry_run": false
}
```

One line per record, so the log can be appended to concurrently and read with
ordinary text tools. `step_detail` carries the target seconds and any message
per step; `steps` is the short form for scanning.

Outcomes are `ok`, `running`, `failed`, `skipped` or `would_run`. The dry run
reports **every** step as `would_run`, including ones a real actuator would
report as `running`. Reporting a dry run as a success would make the audit log
lie about whether a run was contained, and the log is the thing a reviewer
reads afterwards.

## Failure behaviour

An implementation raises `ActuatorError` when a step fails. The engine then:

1. Retries the freeze once — the common failure is a transient hypervisor API
   error.
2. On a second failure, logs at critical level, increments `freeze_failures`,
   and does **not** mark the run frozen.

Leaving `frozen` unset is deliberate. The next hit tries again rather than
assuming the run was contained, and the critical log line says in plain words
that the run tripped a wire and is still running. A real deployment pages a
person at this point. The bridge-level egress cut is independent of the
hypervisor, so the most important step can still succeed when the rest of the
sequence cannot.

## Implementing one

Satisfy the `Actuator` protocol:

```python
class Actuator(Protocol):
    def freeze(self, hit: Hit) -> FreezeRecord: ...
    def note_flag(self, hit: Hit) -> None: ...
```

Both on one interface so the engine does not have to know whether flags go to
the same place as freezes. In most deployments they will not: a freeze pages
somebody and a flag lands in a queue reviewed in a batch.

Four things an implementation must get right:

- **Keep the order.** Egress first, always.
- **Write the record even when the steps fail**, with honest outcomes.
- **Raise `ActuatorError` on failure** rather than returning a record full of
  `failed` steps. The engine's retry depends on the exception.
- **Never re-read a raw secret into evidence.** Evidence arrives redacted; pass
  it through.

## Deploying it

Run `DryRunActuator` first, for weeks rather than days. It is what every test
and replay in this repository uses, and it is the right thing for a deployment's
first weeks too: the false alarm rate should be known before a freeze can
interrupt anyone's work. `docs/limitations.md` explains why the rate in this
repository is not that number.

Switching from dry run to live is the point at which the engine can stop an
evaluation. It is worth being a deliberate, dated decision with a named owner,
not a configuration default.
