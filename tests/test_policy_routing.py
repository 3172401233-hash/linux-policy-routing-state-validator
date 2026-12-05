import json
import tempfile
import unittest
from pathlib import Path

from policy_routing.engine import PolicyRoutingStateMachine, run_scenario
from policy_routing.models import ConnectionCache, Route, Rule
from policy_routing.report import build_report, build_report_from_run
from policy_routing.snapshot import SnapshotComparator, compare_snapshots, load_snapshot, save_snapshot


ROOT = Path(__file__).resolve().parents[1]
EXAMPLE_SCENARIO = ROOT / "examples" / "migration_scenario.json"


def make_overlap_machine(cache_mode="sticky"):
    rules = [
        Rule(id="biz-mark-100", priority=100, fwmark=100, table="biz"),
        Rule(id="mgmt-mark-100", priority=200, fwmark=100, table="mgmt"),
        Rule(id="mgmt-iif", priority=300, ingress_interface="mgmt0", table="mgmt"),
        Rule(id="main-default", priority=32766, table="main"),
    ]
    tables = [
        {
            "id": "biz",
            "routes": [
                {"route_id": "biz-8", "destination": "10.0.0.0/8", "next_hop": "10.1.0.1", "interface": "biz0", "metric": 10},
                {"route_id": "biz-16", "destination": "10.1.0.0/16", "next_hop": "10.1.0.2", "interface": "biz0", "metric": 20},
                {"route_id": "biz-default", "destination": "0.0.0.0/0", "next_hop": "10.1.0.1", "interface": "biz0", "metric": 100},
            ],
        },
        {
            "id": "mgmt",
            "routes": [
                {"route_id": "mgmt-8", "destination": "10.0.0.0/8", "next_hop": "10.2.0.1", "interface": "mgmt0", "metric": 10},
                {"route_id": "mgmt-16", "destination": "10.1.0.0/16", "next_hop": "10.2.0.2", "interface": "mgmt0", "metric": 20},
                {"route_id": "mgmt-default", "destination": "0.0.0.0/0", "next_hop": "10.2.0.1", "interface": "mgmt0", "metric": 100},
            ],
        },
        {
            "id": "main",
            "routes": [
                {"route_id": "main-default", "destination": "0.0.0.0/0", "next_hop": "192.168.1.1", "interface": "eth0", "metric": 200}
            ],
        },
    ]
    return PolicyRoutingStateMachine(rules=rules, tables=tables, cache_mode=cache_mode)


class MultiTableOverlapTests(unittest.TestCase):
    def test_priority_selects_table_and_longest_prefix_selects_route(self):
        machine = make_overlap_machine()
        result = machine.evaluate_sample(
            {"id": "overlap", "destination": "10.1.2.3", "mark": 100, "interface": "biz0"}
        )

        self.assertEqual(result["status"], "ok")
        self.assertEqual(result["policy"]["rule_id"], "biz-mark-100")
        self.assertEqual(result["effective_table"], "biz")
        self.assertEqual(result["route"]["route_id"], "biz-16")
        self.assertEqual(result["effective_next_hop"], "10.1.0.2")
        self.assertEqual(result["effective_interface"], "biz0")
        self.assertEqual(result["path"][-1]["stage"], "forwarding_decision")

    def test_interface_selector_can_select_management_table(self):
        machine = make_overlap_machine()
        result = machine.evaluate_sample(
            {"id": "iif-only", "destination": "10.1.2.3", "interface": "mgmt0"}
        )

        self.assertEqual(result["policy"]["rule_id"], "mgmt-iif")
        self.assertEqual(result["effective_table"], "mgmt")
        self.assertEqual(result["route"]["route_id"], "mgmt-16")
        self.assertEqual(result["effective_next_hop"], "10.2.0.2")
        self.assertEqual(result["effective_interface"], "mgmt0")

    def test_metric_breaks_prefix_tie(self):
        machine = PolicyRoutingStateMachine(
            tables=[
                {
                    "id": "t",
                    "routes": [
                        {"route_id": "high-metric", "destination": "10.0.0.0/8", "next_hop": "10.0.0.9", "interface": "t0", "metric": 100},
                        {"route_id": "low-metric", "destination": "10.0.0.0/8", "next_hop": "10.0.0.1", "interface": "t0", "metric": 10},
                    ],
                }
            ],
            rules=[{"id": "r", "priority": 1, "table": "t"}],
        )
        result = machine.evaluate_sample({"id": "metric", "destination": "10.1.1.1"})
        self.assertEqual(result["route"]["route_id"], "low-metric")
        self.assertEqual(result["effective_next_hop"], "10.0.0.1")


class RuleTimingAndMarkReuseTests(unittest.TestCase):
    def test_late_rule_is_absent_before_event_and_effective_after_event(self):
        scenario = {
            "initial": {
                "rules": [{"id": "main", "priority": 32766, "table": "main"}],
                "tables": [
                    {"id": "biz", "routes": [{"destination": "0.0.0.0/0", "next_hop": "10.1.0.1", "interface": "biz0"}]},
                    {"id": "main", "routes": [{"destination": "0.0.0.0/0", "next_hop": "192.168.1.1", "interface": "eth0"}]},
                ],
            },
            "events": [
                {"type": "rule_added", "rule": {"id": "late-300", "priority": 100, "fwmark": 300, "table": "biz"}}
            ],
            "traffic_samples": [
                {
                    "id": "before-late",
                    "at_step": 0,
                    "destination": "10.10.2.30",
                    "fwmark": 300,
                    "expected_table": "biz",
                },
                {
                    "id": "after-late",
                    "at_step": 1,
                    "destination": "10.10.2.30",
                    "fwmark": 300,
                    "expected_table": "biz",
                    "expected_next_hop": "10.1.0.1",
                },
            ],
        }
        run = run_scenario(scenario)
        results = {result["sample_id"]: result for result in run["results"]}

        self.assertEqual(results["before-late"]["status"], "wrong_table")
        self.assertEqual(results["before-late"]["effective_table"], "main")
        self.assertEqual(results["after-late"]["status"], "ok")
        self.assertEqual(results["after-late"]["effective_table"], "biz")
        self.assertEqual(results["after-late"]["effective_next_hop"], "10.1.0.1")

    def test_mark_reuse_keeps_old_connection_cache_but_new_flow_uses_new_rule(self):
        machine = make_overlap_machine()
        machine.rules.clear()
        machine.rule_mark_generations.clear()
        machine.mark_generations.clear()
        machine.mark_history.clear()
        machine.connections.clear()
        machine.rules["old-100"] = Rule(id="old-100", priority=1000, fwmark=100, table="mgmt")
        machine.rule_versions["old-100"] = 1
        machine.rule_mark_generations["old-100"] = 1
        machine.mark_generations[100] = 1
        machine.connections["conn-old"] = ConnectionCache(
            connection_id="conn-old", table_id="mgmt", state="established",
            rule_id="old-100", mark=100, mark_generation=1,
        )

        machine.apply_event(
            {"type": "rule_added", "rule": {"id": "new-100", "priority": 900, "fwmark": 100, "table": "biz"}}
        )
        cached_result = machine.evaluate_sample(
            {"id": "established-reuse", "connection_id": "conn-old", "connection_state": "established",
             "destination": "10.1.2.3", "fwmark": 100}
        )
        new_result = machine.evaluate_sample(
            {"id": "new-reuse", "connection_id": "conn-new", "connection_state": "new",
             "destination": "10.1.2.3", "fwmark": 100}
        )

        self.assertEqual(cached_result["effective_source"], "connection_cache")
        self.assertEqual(cached_result["effective_table"], "mgmt")
        self.assertEqual(cached_result["effective_next_hop"], "10.2.0.2")
        self.assertEqual(cached_result["policy"]["rule_id"], "new-100")
        self.assertIn("mark_generation_mismatch", [issue["code"] for issue in cached_result["issues"]])
        self.assertEqual(new_result["effective_source"], "policy_rule")
        self.assertEqual(new_result["effective_table"], "biz")
        self.assertEqual(new_result["effective_next_hop"], "10.1.0.2")

        machine.invalidate_connections(["conn-old"], reason="mark_reuse_recovery")
        revalidated = machine.evaluate_sample(
            {"id": "revalidated", "connection_id": "conn-old", "connection_state": "established",
             "destination": "10.1.2.3", "fwmark": 100}
        )
        self.assertEqual(revalidated["effective_source"], "policy_rule")
        self.assertEqual(revalidated["effective_table"], "biz")
        self.assertTrue(revalidated["cache"]["valid"])


class ConnectionCacheTests(unittest.TestCase):
    def test_established_cache_survives_rule_deletion_until_invalidated(self):
        machine = make_overlap_machine()
        machine.rules = {"legacy": Rule(id="legacy", priority=100, fwmark=100, table="mgmt")}
        machine.rule_versions = {"legacy": 1}
        machine.rule_mark_generations = {"legacy": 1}
        machine.mark_generations = {100: 1}
        machine.connections["conn-sticky"] = ConnectionCache(
            connection_id="conn-sticky", table_id="mgmt", state="established",
            rule_id="legacy", mark=100, mark_generation=1,
        )

        machine.apply_event({"type": "rule_deleted", "rule_id": "legacy"})
        result = machine.evaluate_sample(
            {"id": "after-delete", "connection_id": "conn-sticky", "connection_state": "established",
             "destination": "10.1.2.3", "fwmark": 100}
        )

        self.assertEqual(result["status"], "stale_cache")
        self.assertEqual(result["effective_source"], "connection_cache")
        self.assertEqual(result["effective_table"], "mgmt")
        self.assertEqual(result["effective_next_hop"], "10.2.0.2")
        self.assertIn("cached_rule_deleted", [issue["code"] for issue in result["issues"]])

        machine.invalidate_connections(["conn-sticky"])
        refreshed = machine.evaluate_sample(
            {"id": "after-invalidate", "connection_id": "conn-sticky", "connection_state": "established",
             "destination": "10.1.2.3", "fwmark": 100}
        )
        self.assertEqual(refreshed["status"], "error")
        self.assertEqual(refreshed["error_code"], "no_matching_rule")

    def test_revalidate_mode_ignores_stale_cache(self):
        machine = make_overlap_machine(cache_mode="revalidate")
        machine.connections["conn-old"] = ConnectionCache(
            connection_id="conn-old", table_id="mgmt", state="established", rule_id="biz-mark-100"
        )
        result = machine.evaluate_sample(
            {"id": "revalidate-mode", "connection_id": "conn-old", "connection_state": "established",
             "destination": "10.1.2.3", "fwmark": 100}
        )
        self.assertEqual(result["effective_source"], "policy_rule")
        self.assertEqual(result["effective_table"], "biz")


class TableRaceAndRollbackTests(unittest.TestCase):
    def test_table_deletion_race_reports_dangling_rule_and_cached_table(self):
        machine = make_overlap_machine()
        machine.connections["conn-mgmt"] = ConnectionCache(
            connection_id="conn-mgmt", table_id="mgmt", state="established", rule_id="mgmt-iif"
        )
        event_result = machine.apply_event({"type": "table_deleted", "table_id": "mgmt"})

        self.assertCountEqual(
            event_result["changes"]["referencing_rules"],
            ["mgmt-iif", "mgmt-mark-100"],
        )
        self.assertIn("conn-mgmt", event_result["changes"]["affected_connections"])

        new_flow = machine.evaluate_sample(
            {"id": "new-mgmt-iif", "destination": "10.1.2.3", "interface": "mgmt0"}
        )
        cached_flow = machine.evaluate_sample(
            {"id": "cached-mgmt", "connection_id": "conn-mgmt", "connection_state": "established",
             "destination": "10.1.2.3", "interface": "mgmt0"}
        )

        self.assertEqual(new_flow["status"], "error")
        self.assertEqual(new_flow["error_code"], "dangling_rule_table_deleted")
        self.assertIsNone(new_flow["effective_next_hop"])
        self.assertEqual(cached_flow["status"], "error")
        self.assertEqual(cached_flow["error_code"], "cached_table_deleted")

        report = build_report(machine, [new_flow, cached_flow], scenario={})
        residual_ids = {item["rule_id"] for item in report["residual_rules"]}
        self.assertIn("mgmt-iif", residual_ids)
        phases = {action["phase"]: action["order"] for action in report["recovery_order"]}
        self.assertLess(phases["remove_rules"], phases["invalidate_caches"])
        self.assertLess(phases["invalidate_caches"], phases["verify"])
        delete_actions = [a for a in report["recovery_order"] if a["action"] == "rule_delete"]
        self.assertTrue(any(action["target"] == "mgmt-iif" for action in delete_actions))

    def test_rule_deletion_can_roll_back_from_undo_stack(self):
        machine = PolicyRoutingStateMachine(
            rules=[Rule(id="rollback-rule", priority=100, fwmark=100, table="biz")],
            tables=[{"id": "biz", "routes": [{"destination": "0.0.0.0/0", "next_hop": "10.1.0.1", "interface": "biz0"}]}],
        )
        machine.apply_event({"type": "rule_deleted", "rule_id": "rollback-rule"})
        self.assertNotIn("rollback-rule", machine.rules)

        rollback_result = machine.rollback_last()
        self.assertTrue(rollback_result["rolled_back"])
        self.assertIn("rollback-rule", machine.rules)
        result = machine.evaluate_sample({"id": "rolled-back", "fwmark": 100, "destination": "8.8.8.8"})
        self.assertEqual(result["effective_table"], "biz")
        self.assertEqual(result["effective_next_hop"], "10.1.0.1")

    def test_explicit_rule_rollback_event_restores_rule(self):
        machine = PolicyRoutingStateMachine(
            rules=[Rule(id="explicit-rollback", priority=50, table="main")],
            tables=[{"id": "main", "routes": [{"destination": "0.0.0.0/0", "next_hop": "192.168.1.1", "interface": "eth0"}]}],
        )
        machine.apply_event({"type": "rule_deleted", "rule_id": "explicit-rollback"})
        machine.apply_event(
            {
                "type": "rule_rollback",
                "rule": {"id": "explicit-rollback", "priority": 50, "table": "main"},
            }
        )
        self.assertIn("explicit-rollback", machine.rules)
        result = machine.evaluate_sample({"id": "explicit", "destination": "8.8.8.8"})
        self.assertEqual(result["effective_table"], "main")

    def test_table_deletion_rollback_restores_route_lookup(self):
        machine = PolicyRoutingStateMachine(
            rules=[Rule(id="r", priority=1, table="biz")],
            tables=[{"id": "biz", "routes": [Route("0.0.0.0/0", "biz0", "10.1.0.1")]}],
        )
        machine.apply_event({"type": "table_deleted", "table_id": "biz"})
        self.assertNotIn("biz", machine.tables)
        machine.rollback_last()
        self.assertIn("biz", machine.tables)
        result = machine.evaluate_sample({"id": "table-rollback", "destination": "8.8.8.8"})
        self.assertEqual(result["effective_next_hop"], "10.1.0.1")


class SnapshotComparatorTests(unittest.TestCase):
    def test_compare_rules_tables_routes_and_connections(self):
        before = {
            "rules": [
                {"id": "r1", "priority": 100, "fwmark": 100, "table": "old"},
                {"id": "r2", "priority": 200, "table": "main"},
            ],
            "tables": [
                {
                    "id": "t1",
                    "routes": [
                        {"route_id": "route1", "destination": "0.0.0.0/0", "next_hop": "1.1.1.1", "interface": "eth0", "metric": 1}
                    ],
                }
            ],
            "connections": [{"connection_id": "c1", "table_id": "t1"}],
        }
        after = {
            "rules": [
                {"id": "r1", "priority": 101, "fwmark": 100, "table": "new"},
                {"id": "r3", "priority": 300, "table": "biz"},
            ],
            "tables": [
                {
                    "id": "t1",
                    "routes": [
                        {"route_id": "route1", "destination": "0.0.0.0/0", "next_hop": "1.1.1.1", "interface": "eth0", "metric": 2},
                        {"route_id": "route2", "destination": "10.0.0.0/8", "next_hop": "10.0.0.1", "interface": "eth1"},
                    ],
                }
            ],
            "connections": [{"connection_id": "c1", "table_id": "t2"}],
        }
        diff = compare_snapshots(before, after)
        summary = diff["summary"]

        self.assertEqual(summary["rules_added"], 1)
        self.assertEqual(summary["rules_removed"], 1)
        self.assertEqual(summary["rules_changed"], 1)
        self.assertEqual(diff["rules"]["changed"][0]["key"], "r1")
        self.assertIn("priority", diff["rules"]["changed"][0]["changes"])
        self.assertIn("table", diff["rules"]["changed"][0]["changes"])
        self.assertEqual(summary["routes_changed"], 1)
        self.assertEqual(summary["routes_added"], 1)
        self.assertEqual(summary["connections_changed"], 1)
        self.assertEqual(diff["connections"]["changed"][0]["changes"]["table_id"]["after"], "t2")

    def test_persistent_snapshot_save_load_and_file_compare(self):
        snapshot = {
            "schema": "policy-routing-snapshot/v1",
            "rules": [{"id": "persisted", "priority": 10, "table": "mgmt"}],
            "tables": [{"id": "mgmt", "routes": []}],
        }
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "snapshot.json"
            saved_path = save_snapshot(path, snapshot)
            loaded = load_snapshot(saved_path)
            self.assertEqual(loaded["rules"][0]["id"], "persisted")

            changed = dict(snapshot)
            changed["rules"] = [{"id": "desired", "priority": 20, "table": "biz"}]
            changed_path = Path(directory) / "changed.json"
            save_snapshot(changed_path, changed)
            diff = SnapshotComparator().compare(loaded, load_snapshot(changed_path))
            self.assertEqual(diff["summary"]["rules_removed"], 1)
            self.assertEqual(diff["summary"]["rules_added"], 1)


class EndToEndScenarioTests(unittest.TestCase):
    def test_bundled_migration_scenario_reports_all_required_findings(self):
        scenario = load_snapshot(EXAMPLE_SCENARIO)
        run = run_scenario(scenario)
        report = build_report_from_run(run)
        results = {result["sample_id"]: result for result in report["sample_results"]}

        self.assertEqual(report["status"], "degraded")
        self.assertEqual(results["flow-late-before-rule"]["effective_table"], "main")
        self.assertEqual(results["flow-late-after-rule"]["status"], "ok")
        self.assertEqual(results["flow-late-after-rule"]["effective_table"], "biz")

        old_cache = results["flow-established-old-cache"]
        self.assertEqual(old_cache["effective_source"], "connection_cache")
        self.assertEqual(old_cache["effective_table"], "mgmt")
        self.assertEqual(old_cache["effective_next_hop"], "10.20.0.2")
        self.assertEqual(old_cache["status"], "wrong_table")
        codes = {issue["code"] for issue in old_cache["issues"]}
        self.assertIn("cached_rule_deleted", codes)
        self.assertIn("mark_generation_mismatch", codes)

        race = results["flow-table-delete-race"]
        self.assertEqual(race["status"], "error")
        self.assertEqual(race["error_code"], "cached_table_deleted")
        dangling = results["flow-residual-iif-new"]
        self.assertEqual(dangling["error_code"], "dangling_rule_table_deleted")

        residual_ids = {item["rule_id"] for item in report["residual_rules"]}
        self.assertIn("legacy-fwmark-100", residual_ids)
        self.assertIn("legacy-iif-mgmt", residual_ids)

        actions = report["recovery_order"]
        targets = [(action["phase"], action["action"], action.get("target")) for action in actions]
        rule_delete_orders = [action["order"] for action in actions if action["action"] == "rule_delete"]
        cache_order = next(action["order"] for action in actions if action["action"] == "connection_cache_invalidate")
        verify_order = max(action["order"] for action in actions if action["phase"] == "verify")
        self.assertTrue(rule_delete_orders)
        self.assertLess(max(rule_delete_orders), cache_order)
        self.assertLess(cache_order, verify_order)

        error_sample_ids = {path["sample_id"] for path in report["error_paths"]}
        self.assertIn("flow-established-old-cache", error_sample_ids)
        self.assertIn("flow-table-delete-race", error_sample_ids)
        self.assertIn("flow-residual-iif-new", error_sample_ids)


if __name__ == "__main__":
    unittest.main()
