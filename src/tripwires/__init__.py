"""tripwires: a deterministic rule engine for freezing agent evaluation runs.

Four rules watch host-side telemetry from an evaluation run and stop the run
when the agent tries to get past a third party's defences. No model, no reading
of the agent's reasoning, no network calls anywhere in this package.

This is a proposal prototype built from a public incident report. It has not
been run against real evaluation infrastructure. See the README for what that
does and does not let you conclude from the numbers it produces.
"""

from __future__ import annotations

__all__ = ["__version__"]

__version__ = "0.1.0"
