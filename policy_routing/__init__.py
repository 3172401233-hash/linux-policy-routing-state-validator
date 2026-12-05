"""Simulation-only Linux policy-routing state validator."""

from .engine import PolicyRoutingStateMachine, run_scenario
from .models import ConnectionCache, Route, Rule, RoutingTable, TrafficSample
from .report import build_report, build_report_from_run, plan_recovery
from .snapshot import SnapshotComparator, compare_snapshots, load_snapshot, save_snapshot

__version__ = "1.0.0"
__all__ = [
    "PolicyRoutingStateMachine",
    "run_scenario",
    "Rule",
    "Route",
    "RoutingTable",
    "TrafficSample",
    "ConnectionCache",
    "SnapshotComparator",
    "compare_snapshots",
    "load_snapshot",
    "save_snapshot",
    "build_report",
    "build_report_from_run",
    "plan_recovery",
    "__version__",
]
