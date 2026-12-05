"""Deterministic in-memory policy-routing state machine.

This module simulates Linux-style ``ip rule`` / ``ip route`` behavior.  It never
executes ``ip``, Netlink, socket, or system configuration calls.
"""

from collections import defaultdict
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple

from .ipmath import RoutingInputError, best_route_for_destination, coerce_int, route_signature
from .models import (
    CACHE_REVALIDATE,
    CACHE_STICKY,
    CONNECTION_ESTABLISHED,
    CONNECTION_NEW,
    ConnectionCache,
    RoutingTable,
    Rule,
    Route,
    STATUS_ERROR,
    STATUS_OK,
    STATUS_STALE_CACHE,
    STATUS_WRONG_NEXT_HOP,
    STATUS_WRONG_TABLE,
    TrafficSample,
)


RULE_EVENT_TYPES = {
    "rule_added": "upsert",
    "rule_created": "upsert",
    "rule_upserted": "upsert",
    "rule_updated": "upsert",
    "rule_replaced": "upsert",
    "add_rule": "upsert",
    "update_rule": "upsert",
    "rule_deleted": "delete",
    "rule_removed": "delete",
    "delete_rule": "delete",
    "remove_rule": "delete",
    "rule_rollback": "rollback",
    "rollback_rule": "rollback",
}

TABLE_EVENT_TYPES = {
    "table_added": "upsert",
    "table_created": "upsert",
    "table_upserted": "upsert",
    "table_updated": "upsert",
    "add_table": "upsert",
    "table_deleted": "delete",
    "table_removed": "delete",
    "delete_table": "delete",
    "remove_table": "delete",
}

ROUTE_EVENT_TYPES = {
    "route_added": "add",
    "route_upserted": "add",
    "route_updated": "add",
    "add_route": "add",
    "route_removed": "remove",
    "route_deleted": "remove",
    "remove_route": "remove",
    "delete_route": "remove",
}

CONNECTION_EVENT_TYPES = {
    "connection_seen": "upsert",
    "connection_established": "upsert",
    "connection_cached": "upsert",
    "connection_upserted": "upsert",
    "connection_cache": "upsert",
    "connection_invalidated": "invalidate",
    "connection_cache_invalidated": "invalidate",
    "cache_invalidated": "invalidate",
    "cache_flushed": "invalidate_all",
}


class PolicyRoutingStateMachine:
    """Apply routing events and evaluate traffic samples against current state."""

    def __init__(
        self,
        rules: Optional[List[Any]] = None,
        tables: Optional[List[Any]] = None,
        connections: Optional[List[Any]] = None,
        cache_mode: str = CACHE_STICKY,
    ):
        self.rules: Dict[str, Rule] = {}
        self.tables: Dict[str, RoutingTable] = {}
        self.connections: Dict[str, ConnectionCache] = {}
        self.rule_versions: Dict[str, int] = {}
        self.rule_mark_generations: Dict[str, int] = {}
        self.mark_generations: Dict[int, int] = {}
        self.mark_history: Dict[int, List[Dict[str, Any]]] = defaultdict(list)
        self.deleted_tables: Dict[str, Dict[str, Any]] = {}
        self.deleted_rules: Dict[str, Dict[str, Any]] = {}
        self.event_log: List[Dict[str, Any]] = []
        self.undo_stack: List[Dict[str, Any]] = []
        self.issues: List[Dict[str, Any]] = []
        self.step = 0
        self.cache_mode = cache_mode

        if rules:
            self.load_rules(rules)
        if tables:
            self.load_tables(tables)
        if connections:
            self.load_connections(connections)

    @classmethod
    def from_dict(cls, data: Optional[Dict[str, Any]], cache_mode: Optional[str] = None):
        if data is None:
            data = {}
        if isinstance(data, PolicyRoutingStateMachine):
            return data
        state = data.get("initial", data) if isinstance(data, dict) else {}
        mode = cache_mode or (data.get("cache_mode", CACHE_STICKY) if isinstance(data, dict) else CACHE_STICKY)
        machine = cls(cache_mode=mode)
        machine.load_rules(state.get("rules", []) or [])
        machine.load_tables(state.get("tables", []) or [])
        machine.load_connections(state.get("connections", []) or [])
        return machine

    def load_rules(self, rules: List[Any]) -> None:
        for raw_rule in rules:
            rule = Rule.from_dict(raw_rule)
            self._store_rule(rule, step=0)

    def load_tables(self, tables: List[Any]) -> None:
        for raw_table in tables:
            table = RoutingTable.from_dict(raw_table)
            self.tables[table.id] = table
            self.deleted_tables.pop(table.id, None)

    def load_connections(self, connections: List[Any]) -> None:
        for raw_connection in connections:
            cache = ConnectionCache.from_dict(raw_connection)
            if cache.mark_generation is None:
                if cache.rule_id and cache.rule_id in self.rule_mark_generations:
                    cache.mark_generation = self.rule_mark_generations[cache.rule_id]
                elif cache.mark is not None and cache.mark in self.mark_generations:
                    cache.mark_generation = self.mark_generations[cache.mark]
            self.connections[cache.connection_id] = cache

    def export_snapshot(self) -> Dict[str, Any]:
        return {
            "schema": "policy-routing-snapshot/v1",
            "captured_at": datetime.now(timezone.utc).isoformat(),
            "event_count": self.step,
            "rules": [rule.to_dict() for rule in sorted(self.rules.values(), key=lambda r: (r.priority, r.id))],
            "tables": [table.to_dict() for table in sorted(self.tables.values(), key=lambda t: t.id)],
            "connections": [
                cache.to_dict()
                for cache in sorted(self.connections.values(), key=lambda c: c.connection_id)
            ],
            "mark_generations": {str(mark): generation for mark, generation in sorted(self.mark_generations.items())},
            "deleted_tables": self.deleted_tables,
        }

    def apply_event(self, event: Dict[str, Any]) -> Dict[str, Any]:
        if not isinstance(event, dict):
            raise RoutingInputError("event must be a JSON object")
        self.step += 1
        event_type = str(event.get("type") or event.get("event") or "").strip().lower()
        normalized_type = event_type.replace("-", "_")
        self.event_log.append({"step": self.step, "seq": event.get("seq", self.step), "type": event_type})

        if normalized_type in RULE_EVENT_TYPES:
            kind = RULE_EVENT_TYPES[normalized_type]
            if kind == "upsert":
                changes = self._apply_rule_upsert(event)
            elif kind == "delete":
                changes = self._apply_rule_delete(event)
            else:
                changes = self._apply_rule_rollback(event)
        elif normalized_type in TABLE_EVENT_TYPES:
            kind = TABLE_EVENT_TYPES[normalized_type]
            if kind == "upsert":
                changes = self._apply_table_upsert(event)
            else:
                changes = self._apply_table_delete(event)
        elif normalized_type in ROUTE_EVENT_TYPES:
            kind = ROUTE_EVENT_TYPES[normalized_type]
            if kind == "add":
                changes = self._apply_route_add(event)
            else:
                changes = self._apply_route_remove(event)
        elif normalized_type in CONNECTION_EVENT_TYPES:
            kind = CONNECTION_EVENT_TYPES[normalized_type]
            if kind == "upsert":
                changes = self._apply_connection_upsert(event)
            else:
                changes = self._apply_connection_invalidate(event, all_connections=(kind == "invalidate_all"))
        elif normalized_type in {"rollback_last", "rollback"}:
            changes = self.rollback_last()
        else:
            raise RoutingInputError(f"unknown event type: {event_type!r}")

        return {"step": self.step, "seq": event.get("seq", self.step), "type": event_type, "applied": True, "changes": changes}

    def rollback_last(self) -> Dict[str, Any]:
        if not self.undo_stack:
            return {"rolled_back": False, "reason": "empty_undo_stack"}
        action = self.undo_stack.pop()
        kind = action.get("kind")
        if kind == "delete_rule":
            self.rules.pop(action["rule_id"], None)
        elif kind == "restore_rule":
            rule = Rule.from_dict(action["rule"])
            self._store_rule(rule, self.step)
        elif kind == "delete_table":
            self.tables.pop(action["table_id"], None)
        elif kind == "restore_table":
            table = RoutingTable.from_dict(action["table"])
            self.tables[table.id] = table
            self.deleted_tables.pop(table.id, None)
        elif kind == "add_route":
            table = self.tables.get(action["table_id"])
            if table is not None:
                self._remove_route(table, route_id=action.get("route_id"), signature=action.get("signature"))
        elif kind == "restore_route":
            table = self.tables.get(action["table_id"])
            if table is not None:
                table.routes.append(Route.from_dict(action["route"]))
        elif kind == "delete_connection":
            self.connections.pop(action["connection_id"], None)
        elif kind == "restore_connection":
            cache = ConnectionCache.from_dict(action["connection"])
            self.connections[cache.connection_id] = cache
        else:
            raise RoutingInputError(f"unknown undo action: {kind!r}")
        return {"rolled_back": True, "undo_kind": kind}

    def invalidate_connections(self, connection_ids: Optional[List[str]] = None,
                               reason: str = "manual_invalidation") -> List[str]:
        if connection_ids is None:
            connection_ids = list(self.connections.keys())
        invalidated = []
        for connection_id in connection_ids:
            cache = self.connections.get(str(connection_id))
            if cache is None:
                continue
            cache.valid = False
            cache.invalidation_reason = reason
            invalidated.append(cache.connection_id)
        return invalidated

    def select_rule(self, sample: TrafficSample) -> Optional[Tuple[Rule, List[str]]]:
        mark = sample.effective_mark
        candidates: List[Tuple[Rule, List[str]]] = []
        for rule in self.rules.values():
            if not rule.enabled:
                continue
            matched_selectors: List[str] = []
            if rule.mark_value is not None:
                if mark is None or rule.mark_value != mark:
                    continue
                matched_selectors.append("fwmark")
            if rule.ingress_interface is not None:
                if sample.effective_ingress_interface != rule.ingress_interface:
                    continue
                matched_selectors.append("iif")
            if rule.egress_interface is not None:
                if sample.egress_interface != rule.egress_interface:
                    continue
                matched_selectors.append("oif")
            if rule.source_prefix is not None:
                if sample.source is None or not self._prefix_contains(rule.source_prefix, sample.source):
                    continue
                matched_selectors.append("source")
            if rule.destination_prefix is not None:
                if not self._prefix_contains(rule.destination_prefix, sample.destination):
                    continue
                matched_selectors.append("destination")
            candidates.append((rule, matched_selectors))
        if not candidates:
            return None
        candidates.sort(key=lambda item: (item[0].priority, item[0].id))
        return candidates[0]

    def lookup_route(self, table_id: str, destination: str) -> Tuple[Optional[Tuple[Route, Any, int]], Optional[str]]:
        table = self.tables.get(str(table_id))
        if table is None:
            return None, "table_missing"
        try:
            match = best_route_for_destination(table.routes, destination)
        except RoutingInputError as exc:
            return None, str(exc)
        if match is None:
            return None, "no_route"
        return match, None

    def evaluate_sample(self, sample_data: Any) -> Dict[str, Any]:
        sample = TrafficSample.from_dict(sample_data)
        result: Dict[str, Any] = {
            "sample_id": sample.id,
            "connection_id": sample.connection_id,
            "input": sample.to_dict(),
            "mark": sample.mark,
            "fwmark": sample.fwmark,
            "effective_mark": sample.effective_mark,
            "status": STATUS_OK,
            "effective_source": "none",
            "effective_table": None,
            "effective_next_hop": None,
            "effective_interface": None,
            "policy": None,
            "cache": None,
            "route": None,
            "path": [],
            "issues": [],
            "error_code": None,
            "error_message": None,
        }
        result["path"].append(
            {
                "stage": "input",
                "sample_id": sample.id,
                "destination": sample.destination,
                "source": sample.source,
                "mark": sample.mark,
                "fwmark": sample.fwmark,
                "interface": sample.effective_ingress_interface,
            }
        )
        if sample.mark is not None and sample.fwmark is not None and sample.mark != sample.fwmark:
            self._add_issue(
                result,
                "mark_fwmark_conflict",
                "warning",
                f"mark={sample.mark} and fwmark={sample.fwmark} differ; kernel fwmark is authoritative.",
            )

        policy = self._evaluate_policy(sample)
        result["policy"] = policy
        result["path"].append(
            {
                "stage": "policy_rule_lookup",
                "matched": policy["matched"],
                "rule_id": policy.get("rule_id"),
                "priority": policy.get("priority"),
                "table": policy.get("table"),
                "matched_selectors": policy.get("matched_selectors"),
                "error_code": policy.get("error_code"),
            }
        )

        cache = self._get_cache_for_sample(sample)
        result["cache"] = cache.to_dict() if cache is not None else None
        cache_usable = (
            cache is not None
            and cache.valid
            and cache.state == CONNECTION_ESTABLISHED
            and self.cache_mode == CACHE_STICKY
            and sample.use_connection_cache is not False
        )
        if cache is not None and not cache.valid:
            self._add_issue(
                result,
                "connection_cache_invalidated",
                "info",
                f"Connection cache {cache.connection_id} is invalid: {cache.invalidation_reason or 'unknown'}",
            )

        if cache_usable:
            result["effective_source"] = "connection_cache"
            result["effective_table"] = cache.table_id
            result["path"].append(
                {
                    "stage": "connection_cache",
                    "connection_id": cache.connection_id,
                    "cached_table": cache.table_id,
                    "cached_rule_id": cache.rule_id,
                    "mark_generation": cache.mark_generation,
                    "decision": "override_fresh_policy_for_established_connection",
                }
            )
            route_match, lookup_error = self.lookup_route(cache.table_id, sample.destination)
            if route_match is not None:
                route, network, prefix_length = route_match
                result["route"] = route.to_dict()
                result["effective_next_hop"] = route.next_hop
                result["effective_interface"] = route.interface
                result["path"].append(
                    {
                        "stage": "table_route_lookup",
                        "table_id": cache.table_id,
                        "prefix_length": prefix_length,
                        "network": str(network),
                        "route": route.to_dict(),
                    }
                )
            else:
                error_code = "cached_table_deleted" if cache.table_id in self.deleted_tables else "cached_route_lookup_failed"
                if lookup_error == "table_missing":
                    error_code = "cached_table_deleted" if cache.table_id in self.deleted_tables else "cached_table_missing"
                result["error_code"] = error_code
                result["error_message"] = f"Cached table {cache.table_id} cannot provide a route: {lookup_error}"
                self._add_issue(result, error_code, "error", result["error_message"], table_id=cache.table_id)
                result["path"].append(
                    {"stage": "table_route_lookup", "table_id": cache.table_id, "error": lookup_error}
                )
            self._add_cache_staleness_issues(cache, policy, result)
            cache.last_used_step = self.step
            self._append_forwarding_stage(result)
        else:
            if policy["matched"] and policy.get("route") is not None:
                result["effective_source"] = "policy_rule"
                result["effective_table"] = policy["table"]
                result["effective_next_hop"] = policy["next_hop"]
                result["effective_interface"] = policy["interface"]
                result["route"] = policy["route"]
                result["path"].append(
                    {
                        "stage": "table_route_lookup",
                        "table_id": policy["table"],
                        "prefix_length": policy.get("prefix_length"),
                        "network": policy.get("network"),
                        "route": policy["route"],
                    }
                )
            elif policy["matched"]:
                result["error_code"] = policy.get("error_code") or "policy_route_failed"
                result["error_message"] = policy.get("error_message")
                self._add_issue(
                    result,
                    result["error_code"],
                    "error",
                    result["error_message"] or "policy rule did not yield a route",
                    rule_id=policy.get("rule_id"),
                    table_id=policy.get("table"),
                )
            else:
                result["error_code"] = policy.get("error_code") or "no_matching_rule"
                result["error_message"] = policy.get("error_message")
                self._add_issue(result, result["error_code"], "error", result["error_message"])

            refreshed_cache = self._refresh_cache_from_policy(sample, policy)
            if refreshed_cache is not None:
                result["cache"] = refreshed_cache.to_dict()
            self._append_forwarding_stage(result)

        self._classify_result(sample, result)
        return result

    def evaluate_samples(self, samples: List[Any]) -> List[Dict[str, Any]]:
        return [self.evaluate_sample(sample) for sample in samples]

    def _evaluate_policy(self, sample: TrafficSample) -> Dict[str, Any]:
        match = self.select_rule(sample)
        if match is None:
            return {
                "matched": False,
                "rule_id": None,
                "priority": None,
                "table": None,
                "matched_selectors": [],
                "rule": None,
                "route": None,
                "next_hop": None,
                "interface": None,
                "prefix_length": None,
                "network": None,
                "error_code": "no_matching_rule",
                "error_message": "No enabled policy rule matches the sample.",
            }
        rule, matched_selectors = match
        policy: Dict[str, Any] = {
            "matched": True,
            "rule_id": rule.id,
            "priority": rule.priority,
            "table": rule.table,
            "matched_selectors": matched_selectors,
            "rule": rule.to_dict(),
            "route": None,
            "next_hop": None,
            "interface": None,
            "prefix_length": None,
            "network": None,
            "error_code": None,
            "error_message": None,
        }
        if rule.action != "lookup":
            policy["error_code"] = f"rule_action_{rule.action}"
            policy["error_message"] = f"Rule {rule.id} has unsupported non-lookup action {rule.action!r}."
            return policy
        table = self.tables.get(rule.table)
        if table is None:
            policy["error_code"] = "dangling_rule_table_deleted" if rule.table in self.deleted_tables else "rule_table_missing"
            policy["error_message"] = (
                f"Rule {rule.id} points to table {rule.table!r}, but that table is absent."
            )
            return policy
        route_match, lookup_error = self.lookup_route(rule.table, sample.destination)
        if route_match is None:
            policy["error_code"] = "no_route_in_table" if lookup_error == "no_route" else "invalid_route"
            policy["error_message"] = f"Table {rule.table!r} has no matching route for {sample.destination}: {lookup_error}"
            return policy
        route, network, prefix_length = route_match
        policy["route"] = route.to_dict()
        policy["next_hop"] = route.next_hop
        policy["interface"] = route.interface
        policy["prefix_length"] = prefix_length
        policy["network"] = str(network)
        return policy

    def _get_cache_for_sample(self, sample: TrafficSample) -> Optional[ConnectionCache]:
        if sample.connection_id and sample.connection_id in self.connections:
            return self.connections[sample.connection_id]
        if sample.cached_table is not None:
            return ConnectionCache(
                connection_id=sample.connection_id or sample.id,
                table_id=str(sample.cached_table),
                state=sample.connection_state,
                rule_id=sample.cached_rule_id,
                mark=sample.mark,
                fwmark=sample.fwmark,
                mark_generation=sample.cached_mark_generation,
                next_hop=sample.cached_next_hop,
                interface=sample.cached_interface,
                route_signature=sample.cached_route_signature,
                updated_step=self.step,
                last_used_step=self.step,
            )
        return None

    def _refresh_cache_from_policy(self, sample: TrafficSample, policy: Dict[str, Any]) -> Optional[ConnectionCache]:
        if not sample.connection_id or not policy.get("table"):
            return None
        cache = self.connections.get(sample.connection_id)
        if cache is None:
            cache = ConnectionCache(
                connection_id=sample.connection_id,
                table_id=policy["table"],
                state=sample.connection_state,
                updated_step=self.step,
                last_used_step=self.step,
            )
        cache.table_id = policy["table"]
        cache.rule_id = policy.get("rule_id")
        cache.mark = sample.mark
        cache.fwmark = sample.fwmark
        cache.destination = sample.destination
        cache.next_hop = policy.get("next_hop")
        cache.interface = policy.get("interface")
        cache.route_signature = route_signature(policy["route"]) if policy.get("route") else None
        winner = self.rules.get(policy["rule_id"]) if policy.get("rule_id") else None
        if winner is not None:
            cache.mark_generation = self.rule_mark_generations.get(winner.id, cache.mark_generation)
        cache.valid = True
        cache.invalidation_reason = None
        cache.updated_step = self.step
        cache.last_used_step = self.step
        self.connections[cache.connection_id] = cache
        return cache

    def _add_cache_staleness_issues(
        self, cache: ConnectionCache, policy: Dict[str, Any], result: Dict[str, Any]
    ) -> None:
        if cache.rule_id and cache.rule_id not in self.rules:
            self._add_issue(
                result,
                "cached_rule_deleted",
                "warning",
                f"Cached rule {cache.rule_id} was deleted; established connection {cache.connection_id} still uses table {cache.table_id}.",
                connection_id=cache.connection_id,
                rule_id=cache.rule_id,
            )
        if cache.table_id not in self.tables and not any(
            issue.get("code") in {"cached_table_deleted", "cached_table_missing"} for issue in result["issues"]
        ):
            self._add_issue(
                result,
                "cached_table_unavailable",
                "error",
                f"Cached table {cache.table_id} is no longer active.",
                table_id=cache.table_id,
            )
        if cache.mark_generation is not None and policy.get("matched") and policy.get("rule_id"):
            fresh_generation = self.rule_mark_generations.get(policy["rule_id"])
            if fresh_generation is not None and cache.mark_generation != fresh_generation:
                self._add_issue(
                    result,
                    "mark_generation_mismatch",
                    "warning",
                    f"Mark generation changed from {cache.mark_generation} to {fresh_generation}; mark may have been reused.",
                    cached_generation=cache.mark_generation,
                    current_generation=fresh_generation,
                    fresh_rule_id=policy["rule_id"],
                )
        if cache.route_signature and result.get("route"):
            current_signature = route_signature(result["route"])
            if cache.route_signature != current_signature:
                self._add_issue(
                    result,
                    "cached_route_drift",
                    "warning",
                    "Cached route signature differs from the route currently selected in the cached table.",
                    cached_signature=cache.route_signature,
                    current_signature=current_signature,
                )

    @staticmethod
    def _append_forwarding_stage(result: Dict[str, Any]) -> None:
        result["path"].append(
            {
                "stage": "forwarding_decision",
                "effective_source": result["effective_source"],
                "effective_table": result["effective_table"],
                "next_hop": result["effective_next_hop"],
                "interface": result["effective_interface"],
            }
        )

    @staticmethod
    def _add_issue(result: Dict[str, Any], code: str, severity: str, message: str, **extra: Any) -> None:
        issue = {"code": code, "severity": severity, "message": message}
        issue.update(extra)
        result["issues"].append(issue)

    @staticmethod
    def _classify_result(sample: TrafficSample, result: Dict[str, Any]) -> None:
        if result["error_code"] or any(issue["severity"] == "error" for issue in result["issues"]):
            result["status"] = STATUS_ERROR
            return
        expected_table = str(sample.expected_table) if sample.expected_table is not None else None
        if expected_table is not None and result["effective_table"] != expected_table:
            result["status"] = STATUS_WRONG_TABLE
            PolicyRoutingStateMachine._add_issue(
                result,
                "wrong_effective_table",
                "error",
                f"Expected table {expected_table!r}, but effective table is {result['effective_table']!r}.",
                expected_table=expected_table,
                actual_table=result["effective_table"],
            )
            return
        if sample.expected_next_hop is not None and result["effective_next_hop"] != sample.expected_next_hop:
            result["status"] = STATUS_WRONG_NEXT_HOP
            PolicyRoutingStateMachine._add_issue(
                result,
                "wrong_next_hop",
                "error",
                f"Expected next hop {sample.expected_next_hop!r}, got {result['effective_next_hop']!r}.",
                expected_next_hop=sample.expected_next_hop,
                actual_next_hop=result["effective_next_hop"],
            )
            return
        if sample.expected_interface is not None and result["effective_interface"] != sample.expected_interface:
            result["status"] = "wrong_interface"
            PolicyRoutingStateMachine._add_issue(
                result,
                "wrong_interface",
                "error",
                f"Expected interface {sample.expected_interface!r}, got {result['effective_interface']!r}.",
                expected_interface=sample.expected_interface,
                actual_interface=result["effective_interface"],
            )
            return
        if any(issue["severity"] == "warning" for issue in result["issues"]):
            result["status"] = STATUS_STALE_CACHE
        else:
            result["status"] = STATUS_OK

    @staticmethod
    def _prefix_contains(prefix_value: str, address_value: str) -> bool:
        from .ipmath import destination_matches_network

        try:
            return destination_matches_network(address_value, prefix_value)
        except RoutingInputError:
            return False

    def _store_rule(self, rule: Rule, step: int) -> None:
        self.rules[rule.id] = rule
        self.rule_versions[rule.id] = self.rule_versions.get(rule.id, 0) + 1
        mark = rule.mark_value
        if mark is not None:
            generation = self.mark_generations.get(mark, 0) + 1
            self.mark_generations[mark] = generation
            self.rule_mark_generations[rule.id] = generation
            self.mark_history[mark].append(
                {
                    "step": step,
                    "rule_id": rule.id,
                    "table": rule.table,
                    "generation": generation,
                }
            )

    def _apply_rule_upsert(self, event: Dict[str, Any]) -> Dict[str, Any]:
        rule = self._rule_from_event(event)
        old = self.rules.get(rule.id)
        if old is None:
            self.undo_stack.append({"kind": "delete_rule", "rule_id": rule.id})
        else:
            self.undo_stack.append({"kind": "restore_rule", "rule": old.to_dict()})
        self._store_rule(rule, self.step)
        overlapping = [
            other.id
            for other in self.rules.values()
            if other.id != rule.id and other.mark_value is not None and other.mark_value == rule.mark_value
        ]
        if rule.mark_value is not None and overlapping:
            self.issues.append(
                {
                    "code": "mark_overlap",
                    "severity": "warning",
                    "step": self.step,
                    "mark": rule.mark_value,
                    "rule_id": rule.id,
                    "overlapping_rules": overlapping,
                }
            )
        return {
            "rule_id": rule.id,
            "priority": rule.priority,
            "table": rule.table,
            "mark": rule.mark_value,
            "replaced": old is not None,
            "mark_overlaps": overlapping,
        }

    def _apply_rule_delete(self, event: Dict[str, Any]) -> Dict[str, Any]:
        rule_id = event.get("rule_id") or event.get("id")
        nested_rule = event.get("rule")
        if rule_id is None and isinstance(nested_rule, dict):
            rule_id = nested_rule.get("id") or nested_rule.get("rule_id")
        if rule_id is None:
            raise RoutingInputError("rule deletion requires rule_id/id")
        rule_id = str(rule_id)
        rule = self.rules.pop(rule_id, None)
        if rule is None:
            self.issues.append(
                {"code": "rule_not_found", "severity": "warning", "step": self.step, "rule_id": rule_id}
            )
            return {"rule_id": rule_id, "removed": False}
        self.deleted_rules[rule_id] = {"step": self.step, "rule": rule.to_dict()}
        self.undo_stack.append({"kind": "restore_rule", "rule": rule.to_dict()})
        return {"rule_id": rule_id, "removed": True, "table": rule.table, "priority": rule.priority}

    def _apply_rule_rollback(self, event: Dict[str, Any]) -> Dict[str, Any]:
        raw_rule = event.get("previous_rule") or event.get("rule")
        if raw_rule is None and event.get("rule_id") in self.deleted_rules:
            raw_rule = self.deleted_rules[event["rule_id"]]["rule"]
        if raw_rule is None:
            return self.rollback_last()
        rule = Rule.from_dict(raw_rule)
        old = self.rules.get(rule.id)
        if old is None:
            self.undo_stack.append({"kind": "delete_rule", "rule_id": rule.id})
        else:
            self.undo_stack.append({"kind": "restore_rule", "rule": old.to_dict()})
        self._store_rule(rule, self.step)
        return {"restored_rule_id": rule.id, "table": rule.table, "priority": rule.priority}

    def _apply_table_upsert(self, event: Dict[str, Any]) -> Dict[str, Any]:
        table = self._table_from_event(event)
        old = self.tables.get(table.id)
        if old is None:
            self.undo_stack.append({"kind": "delete_table", "table_id": table.id})
        else:
            self.undo_stack.append({"kind": "restore_table", "table": old.to_dict()})
        self.tables[table.id] = table
        self.deleted_tables.pop(table.id, None)
        return {"table_id": table.id, "route_count": len(table.routes), "replaced": old is not None}

    def _apply_table_delete(self, event: Dict[str, Any]) -> Dict[str, Any]:
        table_id = event.get("table_id") or event.get("id")
        nested_table = event.get("table")
        if table_id is None and isinstance(nested_table, dict):
            table_id = nested_table.get("id") or nested_table.get("table_id") or nested_table.get("name")
        if table_id is None:
            raise RoutingInputError("table deletion requires table_id/id")
        table_id = str(table_id)
        table = self.tables.pop(table_id, None)
        referencing_rules = sorted(
            (rule.id for rule in self.rules.values() if rule.table == table_id),
            key=lambda rule_id: (self.rules[rule_id].priority, rule_id),
        )
        affected_connections = sorted(
            cache.connection_id for cache in self.connections.values() if cache.table_id == table_id
        )
        self.deleted_tables[table_id] = {
            "step": self.step,
            "table": table.to_dict() if table is not None else None,
            "referencing_rules": referencing_rules,
            "affected_connections": affected_connections,
        }
        self.undo_stack.append(
            {
                "kind": "restore_table",
                "table": table.to_dict() if table is not None else {"id": table_id, "routes": []},
            }
        )
        if referencing_rules or affected_connections:
            self.issues.append(
                {
                    "code": "table_delete_race",
                    "severity": "error",
                    "step": self.step,
                    "table_id": table_id,
                    "referencing_rules": referencing_rules,
                    "affected_connections": affected_connections,
                }
            )
        return {
            "table_id": table_id,
            "removed": table is not None,
            "referencing_rules": referencing_rules,
            "affected_connections": affected_connections,
        }

    def _apply_route_add(self, event: Dict[str, Any]) -> Dict[str, Any]:
        table_id = self._table_id_from_event(event)
        route = self._route_from_event(event)
        table = self.tables.get(table_id)
        if table is None:
            table = RoutingTable(id=table_id)
            self.tables[table_id] = table
            self.issues.append(
                {"code": "implicit_table_created", "severity": "info", "step": self.step, "table_id": table_id}
            )
        table.routes.append(route)
        self.undo_stack.append(
            {"kind": "add_route", "table_id": table_id, "route_id": route.route_id, "signature": route_signature(route)}
        )
        return {"table_id": table_id, "route_id": route.route_id, "destination": route.destination}

    def _apply_route_remove(self, event: Dict[str, Any]) -> Dict[str, Any]:
        table_id = self._table_id_from_event(event)
        route = self._route_from_event(event)
        table = self.tables.get(table_id)
        if table is None:
            return {"table_id": table_id, "removed": False}
        removed = self._remove_route(table, route.route_id, route_signature(route))
        if removed is not None:
            self.undo_stack.append({"kind": "restore_route", "table_id": table_id, "route": removed.to_dict()})
        return {"table_id": table_id, "removed": removed is not None, "route_id": removed.route_id if removed else None}

    def _apply_connection_upsert(self, event: Dict[str, Any]) -> Dict[str, Any]:
        raw_connection = event.get("connection") if isinstance(event.get("connection"), dict) else event
        cache = ConnectionCache.from_dict(raw_connection)
        old = self.connections.get(cache.connection_id)
        if old is None:
            self.undo_stack.append({"kind": "delete_connection", "connection_id": cache.connection_id})
        else:
            self.undo_stack.append({"kind": "restore_connection", "connection": old.to_dict()})
        self.connections[cache.connection_id] = cache
        return {"connection_id": cache.connection_id, "table_id": cache.table_id, "state": cache.state}

    def _apply_connection_invalidate(self, event: Dict[str, Any], all_connections: bool) -> Dict[str, Any]:
        connection_ids = event.get("connection_ids")
        if connection_ids is None and event.get("connection_id") is not None:
            connection_ids = [event["connection_id"]]
        if all_connections or event.get("all"):
            connection_ids = list(self.connections.keys())
        invalidated = self.invalidate_connections(connection_ids, reason=str(event.get("reason", "event_invalidation")))
        return {"invalidated": invalidated}

    @staticmethod
    def _rule_from_event(event: Dict[str, Any]) -> Rule:
        nested = event.get("rule")
        return Rule.from_dict(nested if isinstance(nested, dict) else event)

    @staticmethod
    def _table_from_event(event: Dict[str, Any]) -> RoutingTable:
        nested = event.get("table")
        return RoutingTable.from_dict(nested if isinstance(nested, dict) else event)

    @staticmethod
    def _route_from_event(event: Dict[str, Any]) -> Route:
        nested = event.get("route")
        return Route.from_dict(nested if isinstance(nested, dict) else event)

    @staticmethod
    def _table_id_from_event(event: Dict[str, Any]) -> str:
        nested_route = event.get("route") if isinstance(event.get("route"), dict) else {}
        nested_table = event.get("table") if isinstance(event.get("table"), dict) else {}
        table_id = (
            event.get("table_id")
            or nested_route.get("table_id")
            or nested_table.get("id")
            or nested_table.get("table_id")
            or (event.get("table") if isinstance(event.get("table"), (str, int)) else None)
        )
        if table_id is None or not isinstance(table_id, str) and not isinstance(table_id, int):
            raise RoutingInputError("route event requires table_id")
        return str(table_id)

    @staticmethod
    def _remove_route(table: RoutingTable, route_id: Optional[str], signature: Optional[str] = None) -> Optional[Route]:
        for index, route in enumerate(table.routes):
            if route_id is not None and route.route_id == route_id:
                return table.routes.pop(index)
            if route_id is None and signature is not None and route_signature(route) == signature:
                return table.routes.pop(index)
        return None


def sample_at_step(sample: Dict[str, Any], event_count: int) -> int:
    if sample.get("at_step") is not None:
        step = coerce_int(sample["at_step"], "at_step")
        if step is None or step < 0 or step > event_count:
            raise RoutingInputError(f"sample at_step must be between 0 and {event_count}")
        return step
    if sample.get("at_event") is not None:
        key = str(sample["at_event"])
        return event_count  # replaced by runner with event index when events are available
    return event_count


def run_scenario(scenario: Dict[str, Any]) -> Dict[str, Any]:
    """Replay events and evaluate samples at their declared ``at_step``.

    ``at_step=0`` evaluates before any event; ``at_step=N`` evaluates after
    all N events.  Samples without ``at_step`` are evaluated after the timeline.
    """
    machine = PolicyRoutingStateMachine.from_dict(scenario)
    initial_snapshot = machine.export_snapshot()
    events = scenario.get("events", []) or []
    samples = scenario.get("traffic_samples", scenario.get("samples", [])) or []
    if not isinstance(events, list) or not isinstance(samples, list):
        raise RoutingInputError("scenario events and traffic_samples must be lists")

    pending: Dict[int, List[Tuple[int, Dict[str, Any]]]] = defaultdict(list)
    for sample_index, sample in enumerate(samples):
        step = sample_at_step(sample, len(events))
        if sample.get("at_event") is not None and sample.get("at_step") is None:
            key = str(sample["at_event"])
            matched_step = None
            for event_index, event in enumerate(events, start=1):
                if str(event.get("id", "")) == key or str(event.get("seq", event_index)) == key or str(event_index) == key:
                    matched_step = event_index
                    break
            if matched_step is None:
                raise RoutingInputError(f"sample references unknown at_event {key!r}")
            step = matched_step
        pending[step].append((sample_index, sample))

    results_by_index: Dict[int, Dict[str, Any]] = {}
    event_results: List[Dict[str, Any]] = []

    for sample_index, sample in pending.get(0, []):
        results_by_index[sample_index] = machine.evaluate_sample(sample)

    for event_index, event in enumerate(events, start=1):
        event_results.append(machine.apply_event(event))
        for sample_index, sample in pending.get(event_index, []):
            results_by_index[sample_index] = machine.evaluate_sample(sample)

    for sample_index, sample in pending.get(len(events), []):
        results_by_index[sample_index] = machine.evaluate_sample(sample)

    results = [results_by_index[index] for index in range(len(samples)) if index in results_by_index]
    final_snapshot = machine.export_snapshot()
    return {
        "machine": machine,
        "results": results,
        "event_results": event_results,
        "initial_snapshot": initial_snapshot,
        "final_snapshot": final_snapshot,
        "scenario": scenario,
    }
