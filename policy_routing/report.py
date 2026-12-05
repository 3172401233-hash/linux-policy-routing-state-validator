"""Aggregate simulation results into error paths, residuals and recovery order."""

from typing import Any, Dict, List, Optional

from .models import STATUS_ERROR, STATUS_WRONG_NEXT_HOP, STATUS_WRONG_TABLE
from .snapshot import SnapshotComparator


NON_OK_STATUSES = {
    STATUS_ERROR,
    STATUS_WRONG_TABLE,
    STATUS_WRONG_NEXT_HOP,
    "wrong_interface",
    "stale_cache",
}

HARD_FAILURE_STATUSES = {
    STATUS_ERROR,
    STATUS_WRONG_TABLE,
    STATUS_WRONG_NEXT_HOP,
    "wrong_interface",
}


def error_path_from_result(result: Dict[str, Any]) -> Dict[str, Any]:
    primary_issue = next((issue for issue in result.get("issues", []) if issue.get("severity") == "error"), None)
    failed_stage = None
    for stage in reversed(result.get("path", [])):
        if stage.get("error_code") or stage.get("error") or stage.get("decision") == "override_fresh_policy_for_established_connection":
            if stage.get("error_code") or stage.get("error"):
                failed_stage = stage.get("stage")
                break
    return {
        "sample_id": result.get("sample_id"),
        "connection_id": result.get("connection_id"),
        "status": result.get("status"),
        "error_code": result.get("error_code") or (primary_issue or {}).get("code"),
        "message": result.get("error_message") or (primary_issue or {}).get("message"),
        "effective_source": result.get("effective_source"),
        "effective_table": result.get("effective_table"),
        "effective_next_hop": result.get("effective_next_hop"),
        "effective_interface": result.get("effective_interface"),
        "failed_stage": failed_stage,
        "path": result.get("path", []),
        "issues": result.get("issues", []),
    }


def collect_residual_rules(
    machine: Any,
    desired_diff: Optional[Dict[str, Any]] = None,
    persisted_diff: Optional[Dict[str, Any]] = None,
    scenario: Optional[Dict[str, Any]] = None,
) -> List[Dict[str, Any]]:
    scenario = scenario or {}
    residuals: Dict[str, Dict[str, Any]] = {}

    def add_rule(rule_data: Dict[str, Any], reason: str, source: str) -> None:
        rule_id = str(rule_data.get("id") or rule_data.get("rule_id"))
        entry = residuals.setdefault(
            rule_id,
            {
                "rule_id": rule_id,
                "rule": rule_data,
                "reasons": [],
                "sources": [],
                "disposition": "delete",
            },
        )
        if reason not in entry["reasons"]:
            entry["reasons"].append(reason)
        if source not in entry["sources"]:
            entry["sources"].append(source)

    for rule in machine.rules.values():
        rule_data = rule.to_dict()
        if rule.table not in machine.tables:
            add_rule(rule_data, "references_missing_or_deleted_table", "runtime_state")
        if "legacy" in rule.tags or "migration" in rule.tags:
            add_rule(rule_data, "tagged_legacy_or_migration", "runtime_state")
        if rule.metadata.get("residual") is True or rule.metadata.get("legacy") is True:
            add_rule(rule_data, "marked_residual_in_metadata", "runtime_state")

    if desired_diff:
        for added in desired_diff.get("rules", {}).get("added", []):
            add_rule(added, "absent_from_desired_snapshot", "desired_snapshot_diff")
        for changed in desired_diff.get("rules", {}).get("changed", []):
            add_rule(changed.get("after", {}), "differs_from_desired_snapshot", "desired_snapshot_diff")

    persisted = scenario.get("persisted_snapshot") or {}
    desired_snapshot = scenario.get("desired_snapshot") or {}
    desired_rule_map = {
        str(rule.get("id") or rule.get("rule_id")): rule
        for rule in desired_snapshot.get("rules", []) or []
        if isinstance(rule, dict) and (rule.get("id") or rule.get("rule_id"))
    }
    persisted_rule_ids = {
        str(rule.get("id") or rule.get("rule_id"))
        for rule in persisted.get("rules", []) or []
        if isinstance(rule, dict)
    }
    for rule_id in persisted_rule_ids & set(machine.rules.keys()):
        if rule_id in desired_rule_map:
            continue
        add_rule(machine.rules[rule_id].to_dict(), "still_present_from_persisted_migration_snapshot", "persisted_snapshot")

    for rule_id in scenario.get("residual_rule_ids", []) or []:
        rule = machine.rules.get(str(rule_id))
        if rule is not None:
            add_rule(rule.to_dict(), "explicitly_listed_as_residual", "scenario_input")
        else:
            add_rule({"id": str(rule_id)}, "explicitly_listed_as_residual_but_not_active", "scenario_input")

    desired_rules = set(desired_rule_map.keys())
    for entry in residuals.values():
        if entry["rule_id"] in desired_rules:
            entry["disposition"] = "update_or_verify_desired"

    return sorted(residuals.values(), key=lambda entry: (entry["rule"].get("priority", 0), entry["rule_id"]))


def plan_recovery(
    machine: Any,
    results: List[Dict[str, Any]],
    residual_rules: List[Dict[str, Any]],
    desired_diff: Optional[Dict[str, Any]] = None,
    scenario: Optional[Dict[str, Any]] = None,
) -> List[Dict[str, Any]]:
    scenario = scenario or {}
    actions: List[Dict[str, Any]] = []

    def add(phase: str, action: str, target: str, reason: str, **details: Any) -> None:
        item = {
            "order": len(actions) + 1,
            "phase": phase,
            "action": action,
            "target": target,
            "reason": reason,
            "simulated": True,
        }
        item.update(details)
        actions.append(item)

    add(
        "backup",
        "persist_rollback_snapshot",
        "policy_state",
        "Save the current simulated rules, tables, routes and caches before mutation.",
        snapshot_schema="policy-routing-snapshot/v1",
    )

    affected_connection_ids = sorted(
        {
            result.get("connection_id")
            for result in results
            if result.get("connection_id") and result.get("status") in NON_OK_STATUSES
        }
    )
    add(
        "isolate",
        "identify_affected_flows",
        "traffic_samples",
        "Mark misrouted or stale-cached flows for validation and cache remediation.",
        sample_ids=[result.get("sample_id") for result in results if result.get("status") in HARD_FAILURE_STATUSES],
        connection_ids=affected_connection_ids,
    )

    desired = scenario.get("desired_snapshot") or {}
    if desired_diff:
        for table_change in desired_diff.get("tables", {}).get("removed", []):
            add(
                "reconcile_tables",
                "table_upsert",
                str(table_change.get("id") or table_change.get("table_id")),
                "Restore desired tables before installing rules that reference them.",
                table=table_change,
            )
        for route_change in desired_diff.get("routes", {}).get("removed", []):
            add(
                "reconcile_routes",
                "route_add",
                str(route_change.get("table_id")),
                "Restore desired routes before re-evaluating traffic.",
                route=route_change,
            )
        rule_reconciliations = []
        for rule_missing in desired_diff.get("rules", {}).get("removed", []):
            rule_reconciliations.append((int(rule_missing.get("priority", 0) or 0), rule_missing, None))
        for rule_change in desired_diff.get("rules", {}).get("changed", []):
            desired_rule = rule_change.get("before", {})
            rule_reconciliations.append(
                (
                    int(desired_rule.get("priority", 0) or 0),
                    desired_rule,
                    list((rule_change.get("changes") or {}).keys()),
                )
            )
        for _, desired_rule, field_changes in sorted(
            rule_reconciliations, key=lambda item: (item[0], str(item[1].get("id")))
        ):
            add(
                "reconcile_rules",
                "rule_upsert",
                str(desired_rule.get("id") or desired_rule.get("rule_id")),
                "Install the replacement rule before removing legacy rules to avoid a late-rule window.",
                rule=desired_rule,
                field_changes=field_changes,
            )

    delete_targets: List[Dict[str, Any]] = []
    for residual in residual_rules:
        if residual["disposition"] == "update_or_verify_desired" and desired_diff:
            continue
        rule_data = residual["rule"]
        delete_targets.append(residual)
        add(
            "remove_rules",
            "rule_delete",
            residual["rule_id"],
            "Remove residual policy rule before deleting its referenced table.",
            priority=rule_data.get("priority"),
            table=rule_data.get("table"),
            reasons=residual["reasons"],
        )

    cache_connection_ids = set(affected_connection_ids)
    stale_cache_codes = {
        "cached_rule_deleted",
        "mark_generation_mismatch",
        "cached_table_deleted",
        "cached_table_missing",
        "cached_route_drift",
        "connection_cache_invalidated",
    }
    for result in results:
        cache = result.get("cache") or {}
        if cache.get("connection_id") and any(issue.get("code") in stale_cache_codes for issue in result.get("issues", [])):
            cache_connection_ids.add(str(cache["connection_id"]))
    residual_rule_ids = {item["rule_id"] for item in delete_targets}
    residual_tables = {
        str(item["rule"].get("table"))
        for item in delete_targets
        if item["rule"].get("table") is not None
    }
    for connection_id, cache in machine.connections.items():
        if cache.rule_id in residual_rule_ids or cache.table_id in residual_tables:
            cache_connection_ids.add(connection_id)

    if cache_connection_ids or machine.connections:
        add(
            "invalidate_caches",
            "connection_cache_invalidate",
            "established_connections",
            "Drop cached old table IDs after corrected rules are active; otherwise established flows keep the old route.",
            connection_ids=sorted(cache_connection_ids),
            all_connections=not cache_connection_ids,
        )

    active_stale_tables = sorted(table_id for table_id in residual_tables if table_id in machine.tables)
    for table_id in active_stale_tables:
        table = machine.tables[table_id]
        if table.routes:
            add(
                "remove_routes",
                "table_flush_routes",
                table_id,
                "Flush stale routes after all referencing rules are scheduled for deletion.",
                route_count=len(table.routes),
            )
    for table_id in active_stale_tables:
        add(
            "remove_tables",
            "table_delete",
            table_id,
            "Delete the stale management/migration table only after rules and caches no longer reference it.",
        )

    for table_id in sorted(set(machine.deleted_tables) & residual_tables):
        race = machine.deleted_tables[table_id]
        add(
            "verify_race_state",
            "verify_table_deletion_race",
            table_id,
            "Table was deleted while rules/caches referenced it; confirm no rule or cache resurrects the table.",
            referencing_rules=race.get("referencing_rules", []),
            affected_connections=race.get("affected_connections", []),
        )

    add(
        "verify",
        "rerun_traffic_samples",
        "traffic_samples",
        "Replay every sample and require the expected table/next hop with no hard error path.",
        sample_ids=[result.get("sample_id") for result in results],
        required_hard_error_count=0,
    )
    add(
        "verify",
        "compare_persistent_snapshots",
        "snapshot",
        "Compare the final persistent snapshot with the desired snapshot and confirm residual set is empty.",
        comparator="SnapshotComparator",
    )
    add(
        "rollback_contingency",
        "rollback_to_backup_snapshot",
        "policy_state",
        "Use the backup if verification fails; restore tables/routes first and rules second, then invalidate caches.",
        condition="verification_failed",
        rollback_order=[
            {"order": 1, "action": "restore_tables_and_routes", "source": "persist_rollback_snapshot"},
            {"order": 2, "action": "restore_rules", "source": "persist_rollback_snapshot"},
            {"order": 3, "action": "invalidate_connection_caches", "reason": "avoid mixing generations after rollback"},
        ],
    )
    return actions


def build_report(
    machine: Any,
    results: List[Dict[str, Any]],
    scenario: Optional[Dict[str, Any]] = None,
    initial_snapshot: Optional[Dict[str, Any]] = None,
    final_snapshot: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    scenario = scenario or {}
    final_snapshot = final_snapshot or machine.export_snapshot()
    initial_snapshot = initial_snapshot or final_snapshot
    comparator = SnapshotComparator()
    state_transition_diff = comparator.compare(initial_snapshot, final_snapshot)
    desired_snapshot = scenario.get("desired_snapshot")
    desired_diff = comparator.compare(desired_snapshot, final_snapshot) if desired_snapshot else None
    persisted_snapshot = scenario.get("persisted_snapshot")
    persisted_diff = comparator.compare(persisted_snapshot, final_snapshot) if persisted_snapshot else None

    error_paths = [
        error_path_from_result(result)
        for result in results
        if result.get("status") in HARD_FAILURE_STATUSES
    ]
    stale_paths = [
        {
            "sample_id": result.get("sample_id"),
            "connection_id": result.get("connection_id"),
            "status": result.get("status"),
            "effective_table": result.get("effective_table"),
            "effective_next_hop": result.get("effective_next_hop"),
            "issues": result.get("issues", []),
        }
        for result in results
        if result.get("status") == "stale_cache"
    ]
    residual_rules = collect_residual_rules(machine, desired_diff, persisted_diff, scenario)
    recovery_order = plan_recovery(machine, results, residual_rules, desired_diff, scenario)

    counts = {status: 0 for status in ["ok", "stale_cache", "wrong_table", "wrong_next_hop", "wrong_interface", "error"]}
    for result in results:
        counts[result.get("status", "error")] = counts.get(result.get("status", "error"), 0) + 1

    healthy = not error_paths and not residual_rules
    return {
        "schema": "policy-routing-report/v1",
        "status": "healthy" if healthy else "degraded",
        "simulation_only": True,
        "summary": {
            "samples_total": len(results),
            "status_counts": counts,
            "error_paths": len(error_paths),
            "stale_cache_paths": len(stale_paths),
            "residual_rules": len(residual_rules),
            "recovery_actions": len(recovery_order),
            "active_rules": len(machine.rules),
            "active_tables": len(machine.tables),
            "cached_connections": len(machine.connections),
            "deleted_tables_with_races": len(machine.deleted_tables),
        },
        "sample_results": results,
        "error_paths": error_paths,
        "stale_cache_paths": stale_paths,
        "residual_rules": residual_rules,
        "recovery_order": recovery_order,
        "snapshot_diffs": {
            "initial_to_final": state_transition_diff,
            "desired_to_final": desired_diff,
            "persisted_to_final": persisted_diff,
        },
        "race_findings": machine.issues,
    }


def build_report_from_run(run: Dict[str, Any]) -> Dict[str, Any]:
    return build_report(
        run["machine"],
        run["results"],
        run.get("scenario"),
        run.get("initial_snapshot"),
        run.get("final_snapshot"),
    )
