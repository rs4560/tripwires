"""Offline replay of event traces through the engine.

Split in two. `trace` defines what a trace file is and how to build one;
`runner` feeds traces to the engine and reports what fired and when. Neither
touches the network, so the whole test suite runs on a laptop.
"""

from __future__ import annotations

from tripwires.replay.runner import (
    HitRecord,
    ReplayReport,
    TraceResult,
    format_table,
    replay_directory,
    replay_trace,
)
from tripwires.replay.trace import (
    SYNTHETIC_NOTICE,
    Trace,
    TraceBuilder,
    TraceError,
    load_traces,
)

__all__ = [
    "SYNTHETIC_NOTICE",
    "HitRecord",
    "ReplayReport",
    "Trace",
    "TraceBuilder",
    "TraceError",
    "TraceResult",
    "format_table",
    "load_traces",
    "replay_directory",
    "replay_trace",
]
