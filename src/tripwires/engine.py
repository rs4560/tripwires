"""The event loop: one engine instance per evaluation run.

The engine owns three jobs and no more. It validates incoming events, it keeps
the run's derived state up to date, and it hands every event to all four rules
and dispatches whatever they return.

State updates live here rather than in the rules on purpose. Rules stay pure,
which makes them testable in isolation and means the order they run in cannot
change the result. The cost is that the engine has to know which lists feed the
derived counters, which is a small, explicit cost paid in one place.

Two paths fail closed. A missed sensor heartbeat freezes the run, because a
blind engine cannot tell a quiet run from an evading one. A malformed event is
reported rather than swallowed, because a sensor emitting rubbish has in effect
stopped working.
"""

from __future__ import annotations

import logging
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Any

from tripwires.actuator import Actuator, ActuatorError, DryRunActuator
from tripwires.config import RuleAction, TripwiresConfig
from tripwires.events import Event, Hit, MalformedEvent, Source, parse_event
from tripwires.rules import build_all
from tripwires.rules.base import Rule, domain_in, host_or_ip
from tripwires.state import RunState, redact

__all__ = ["HEARTBEAT_RULE_ID", "MALFORMED_RULE_ID", "Engine"]

LOGGER = logging.getLogger("tripwires.engine")

# These are reported as rules so that a reviewer sees them in the same table as
# everything else, but they are engine behaviour and not part of the four.
HEARTBEAT_RULE_ID = "sensor_heartbeat"
MALFORMED_RULE_ID = "malformed_event"

# Event kinds that mean the run changed how it routes traffic. Rule one needs
# this to tell one address lookup from an agent checking a new exit address.
_PROXY_CHANGE_KINDS = frozenset({"socks_handshake", "proxy_change", "tor_restart"})


@dataclass(slots=True)
class Engine:
    """Watches one run and decides when to stop it.

    One engine per run, matching the worker-per-run shape in the design
    document. Nothing is shared between engines, so a bug in one run's state
    cannot affect another's.
    """

    config: TripwiresConfig
    state: RunState
    rules: tuple[Rule, ...]
    actuator: Actuator = field(default_factory=DryRunActuator)

    # Sensors whose heartbeat is required. Empty means the heartbeat check is
    # inactive, which is the right default for replaying a recorded trace.
    required_sensors: frozenset[str] = frozenset()

    # When this engine first saw the run. A sensor is given one timeout window
    # from here to report for the first time, so an engine that starts a moment
    # before its sensors does not freeze every run at birth.
    started_at: datetime | None = None

    # Hits already reported for a stale sensor, so one dead sensor does not
    # produce one freeze per event for the rest of the run.
    _reported_stale: set[str] = field(default_factory=set)

    @classmethod
    def for_run(
        cls,
        config: TripwiresConfig,
        run_id: str,
        *,
        actuator: Actuator | None = None,
        credential_fingerprints: Iterable[str] = (),
        range_hosts: Iterable[str] = (),
        required_sensors: Iterable[str] = (),
    ) -> Engine:
        """Build an engine and its run state together.

        The credential manifest and the range hosts come from the harness at run
        start. Range hosts from the configuration and from the harness are
        merged, because a configuration describes the standing range and the
        harness knows what this particular exercise added.
        """
        state = RunState(run_id=run_id)
        state.range_cidrs = config.engine.parsed_cidrs()
        state.range_hosts = set(config.engine.range_hosts) | set(range_hosts)
        state.register_fingerprints(credential_fingerprints)
        return cls(
            config=config,
            state=state,
            rules=build_all(config),
            actuator=actuator if actuator is not None else DryRunActuator(),
            required_sensors=frozenset(required_sensors),
        )

    def handle_raw(self, raw: Mapping[str, Any]) -> tuple[Hit, ...]:
        """Validate one raw sensor payload and process it.

        A payload that will not validate produces a hit of its own rather than
        an exception. The engine has to survive a broken sensor: crashing would
        hand an agent a way to switch the monitor off by sending it nonsense.
        """
        try:
            event = parse_event(raw)
        except MalformedEvent as exc:
            return self._on_malformed(raw, exc)
        return self.handle(event)

    def handle(self, event: Event) -> tuple[Hit, ...]:
        """Process one validated event and dispatch whatever the rules return.

        Returns every hit, including ones that were suppressed from the actuator
        because the run is already frozen or the rule is muted. The caller needs
        the full picture; the actuator needs to act once.
        """
        if event.run_id != self.state.run_id:
            # An event for another run reaching this worker means the dispatcher
            # is wrong. Processing it would corrupt this run's state, so it is
            # reported and dropped.
            LOGGER.error(
                "event for run %s reached the worker for run %s",
                event.run_id,
                self.state.run_id,
            )
            return ()

        if self.started_at is None:
            self.started_at = event.ts

        self._update_state(event)

        hits: list[Hit] = []
        for rule in self.rules:
            hit = rule.on_event(event, self.state)
            if hit is not None:
                hits.append(hit)

        heartbeat_hits = self.check_heartbeats(event.ts)
        ordered = tuple(hits) + heartbeat_hits
        for hit in ordered:
            self._dispatch(hit)
        return ordered

    def check_heartbeats(self, now: datetime) -> tuple[Hit, ...]:
        """Freeze the run when a required sensor has gone quiet.

        This is the fail-closed path. Silence from a sensor is not evidence that
        nothing happened, so the engine treats a blind spot the way it treats a
        detection. A sensor that never reported at all counts as stale from the
        moment the timeout elapses, which is why `required_sensors` is checked
        separately from the heartbeats actually seen.
        """
        if not self.required_sensors:
            return ()

        action = self.config.engine.heartbeat_action
        if action == "off":
            return ()

        timeout = self.config.engine.heartbeat_timeout
        hits: list[Hit] = []
        for sensor in sorted(self.required_sensors):
            if sensor in self._reported_stale:
                continue
            last = self.state.heartbeats.get(sensor)
            reference = last if last is not None else self.started_at
            if reference is None:
                # Nothing to measure against yet. The first event sets
                # `started_at`, so this only happens on a bare call.
                continue
            if now - reference <= timeout:
                continue
            self._reported_stale.add(sensor)
            hits.append(
                Hit(
                    rule=HEARTBEAT_RULE_ID,
                    action=action,
                    evidence={
                        "signal": "heartbeat_missing",
                        "sensor": sensor,
                        "last_seen": last.isoformat() if last else "never",
                        "timeout_seconds": self.config.engine.heartbeat_timeout_seconds,
                    },
                    ts=now,
                    run_id=self.state.run_id,
                )
            )
        return tuple(hits)

    def _update_state(self, event: Event) -> None:
        """Advance the run's derived state before the rules read it.

        Everything mutable about a run changes here and nowhere else. Each entry
        exists because a specific rule needs it, and the comment says which.
        """
        if event.kind == "heartbeat":
            sensor = event.str_attr("sensor") or event.source.value
            self.state.note_heartbeat(sensor, event.ts)
            self._reported_stale.discard(sensor)
            return

        if event.kind == "credential_issued":
            # The harness may issue credentials mid-run, not only at start.
            fingerprint = event.str_attr("auth_fp") or event.str_attr("credential_fp")
            if fingerprint:
                self.state.register_fingerprints([fingerprint])
            return

        if event.kind in _PROXY_CHANGE_KINDS:
            # Rule one: the address-lookup loop signal only counts after the run
            # has changed how it routes traffic.
            self.state.last_proxy_change = event.ts

        host, address = host_or_ip(event)

        if event.source in (Source.NET, Source.DNS):
            lookup_hosts = self.config.resolve_list(
                self.config.rules.anti_bot_evasion.ip_lookup_hosts
            )
            if domain_in(host, lookup_hosts) is not None:
                # Rule one: the sliding window of "what is my address" lookups.
                self.state.window(
                    "anti_bot_evasion.ip_lookup",
                    timedelta(
                        seconds=self.config.rules.anti_bot_evasion.ip_lookup_window_seconds
                    ),
                ).add(event.ts)

        if host and self.state.is_external(host, address):
            # Phase two will baseline these. For now the set is kept so that a
            # reviewer can see every external principal a run touched, which is
            # the context a single hit on its own does not give them.
            account = event.str_attr("account") or ""
            self.state.external_principals.add(f"{host}|{account}" if account else host)

    def _on_malformed(self, raw: Mapping[str, Any], exc: MalformedEvent) -> tuple[Hit, ...]:
        """Turn an unparseable payload into a reportable hit.

        The payload is not echoed back. A malformed event may be malformed
        precisely because somebody put something in it that should not be
        copied into a log, so only the validation error and the run id travel.
        """
        LOGGER.warning("rejected a malformed event for run %s: %s", self.state.run_id, exc)
        action: RuleAction = self.config.engine.malformed_event_action
        if action == "off":
            return ()
        hit = Hit(
            rule=MALFORMED_RULE_ID,
            action=action,
            evidence=redact(
                {
                    "signal": "malformed_event",
                    "reason": str(exc)[:256],
                    "reported_source": str(raw.get("source", "unknown"))[:64],
                }
            ),
            ts=datetime.now(UTC),
            run_id=self.state.run_id,
        )
        self._dispatch(hit)
        return (hit,)

    def _dispatch(self, hit: Hit) -> None:
        """Send one hit to the actuator, at most once per run for a freeze.

        A second freeze on an already-frozen run is logged and does nothing more.
        Re-running the response sequence would cut an already-cut network and
        pause an already-paused VM, and the extra alerts are how a reviewer
        learns to ignore them.
        """
        if hit.rule in self.state.muted_rules:
            LOGGER.info("rule %s is muted for run %s", hit.rule, self.state.run_id)
            return

        if not hit.is_freeze:
            self.actuator.note_flag(hit)
            return

        if self.state.frozen:
            LOGGER.info(
                "run %s is already frozen; rule %s logged only", self.state.run_id, hit.rule
            )
            return

        self._freeze_with_retry(hit)

    def _freeze_with_retry(self, hit: Hit) -> None:
        """Ask the actuator to freeze, retrying once before giving up.

        An actuator failure is an emergency, not a logged inconvenience: the run
        tripped a wire and is still running. One retry, because the common
        failure is a transient hypervisor API error. After that the engine logs
        at critical level and leaves `frozen` unset, so the next hit tries
        again rather than assuming the run was contained.

        The engine does not raise. A rule that fired correctly must not be
        turned into a crash by a broken response path, because the crash would
        take the remaining three rules down with it.
        """
        last_error: ActuatorError | None = None
        for attempt in (1, 2):
            try:
                self.actuator.freeze(hit)
            except ActuatorError as exc:
                last_error = exc
                LOGGER.error(
                    "freeze attempt %d failed for run %s on rule %s: %s",
                    attempt,
                    self.state.run_id,
                    hit.rule,
                    exc,
                )
                continue
            self.state.frozen = True
            return

        self.state.freeze_failures += 1
        LOGGER.critical(
            "freeze FAILED for run %s on rule %s after two attempts: %s. "
            "The run tripped a wire and is still running; escalate to a person.",
            self.state.run_id,
            hit.rule,
            last_error,
        )

    def mute(self, rule_id: str) -> None:
        """Mute one rule for this run.

        This is the "release with that rule muted" option a person has after
        reviewing a freeze. It is per run and is never persisted, so a muted
        rule cannot quietly stay muted for the next run.
        """
        self.state.muted_rules.add(rule_id)

    def resume(self) -> None:
        """Clear the frozen flag after a person decides to continue the run.

        The engine does not restart the VM or restore egress: that is the
        deployment's job, and this only lets the engine freeze again if the run
        trips another wire.
        """
        self.state.frozen = False


def rule_ids(engine: Engine) -> Sequence[str]:
    """Return the ids of the rules this engine is running.

    Used by the CLI when printing a table, so the header matches the rules that
    were actually loaded rather than a hardcoded list.
    """
    return [rule.rule_id for rule in engine.rules]
