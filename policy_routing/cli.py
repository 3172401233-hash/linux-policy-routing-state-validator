"""Command-line interface for offline policy-routing simulation."""

import argparse
import json
from pathlib import Path
from typing import Any, Dict, Optional, Sequence

from .engine import run_scenario
from .report import build_report_from_run
from .snapshot import compare_snapshots, load_snapshot, save_snapshot


def _dump_json(value: Dict[str, Any]) -> None:
    print(json.dumps(value, ensure_ascii=False, indent=2, default=str))


def _add_output_argument(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--output", help="write JSON result/report to this path instead of stdout")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python -m policy_routing",
        description="Offline state-machine and snapshot comparator for Linux policy routing.",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    validate_parser = subparsers.add_parser(
        "validate",
        help="replay a scenario JSON and print error paths, residual rules and recovery order",
    )
    validate_parser.add_argument("scenario", help="path to scenario JSON")
    _add_output_argument(validate_parser)

    compare_parser = subparsers.add_parser(
        "compare",
        help="compare two persisted routing snapshots",
    )
    compare_parser.add_argument("old_snapshot", help="before/persisted snapshot JSON")
    compare_parser.add_argument("new_snapshot", help="after/runtime snapshot JSON")
    _add_output_argument(compare_parser)

    demo_parser = subparsers.add_parser("demo", help="run the bundled migration scenario")
    _add_output_argument(demo_parser)
    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.command == "validate":
        scenario = load_snapshot(args.scenario)
        report = build_report_from_run(run_scenario(scenario))
        if args.output:
            output_path = save_snapshot(args.output, report)
            _dump_json(
                {
                    "report": output_path,
                    "status": report["status"],
                    "summary": report["summary"],
                }
            )
        else:
            _dump_json(report)
        return 0

    if args.command == "compare":
        old_snapshot = load_snapshot(args.old_snapshot)
        new_snapshot = load_snapshot(args.new_snapshot)
        diff = compare_snapshots(old_snapshot, new_snapshot)
        if args.output:
            output_path = save_snapshot(args.output, diff)
            _dump_json({"diff": output_path, "summary": diff["summary"]})
        else:
            _dump_json(diff)
        return 0

    if args.command == "demo":
        example_path = Path(__file__).resolve().parent.parent / "examples" / "migration_scenario.json"
        if not example_path.exists():
            parser.error(f"bundled example not found: {example_path}")
        scenario = load_snapshot(str(example_path))
        report = build_report_from_run(run_scenario(scenario))
        if args.output:
            output_path = save_snapshot(args.output, report)
            _dump_json({"report": output_path, "status": report["status"], "summary": report["summary"]})
        else:
            _dump_json(report)
        return 0

    parser.error(f"unsupported command: {args.command}")
    return 2
