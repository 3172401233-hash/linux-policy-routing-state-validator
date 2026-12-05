"""Persistent routing snapshots and deterministic snapshot comparison."""

import json
import os
import tempfile
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Tuple

from .models import SCHEMA_VERSION, ConnectionCache, Route, Rule, RoutingTable


def canonical_json(value: Any) -> str:
    return json.dumps(
        value,
        sort_keys=True,
        ensure_ascii=False,
        separators=(",", ":"),
        default=str,
    )


def _as_dict(value: Any) -> Dict[str, Any]:
    if hasattr(value, "to_dict"):
        value = value.to_dict()
    if not isinstance(value, dict):
        raise TypeError(f"expected snapshot object/dict, got {type(value).__name__}")
    return value


def _normalize_record(value: Any, model_cls: type) -> Dict[str, Any]:
    data = _as_dict(value)
    try:
        normalized = model_cls.from_dict(data).to_dict()
    except Exception:
        return data
    merged = dict(data)
    merged.update(normalized)
    return merged


def load_snapshot(path: Any) -> Dict[str, Any]:
    with open(str(path), "r", encoding="utf-8") as handle:
        data = json.load(handle)
    if not isinstance(data, dict):
        raise ValueError(f"snapshot {path!r} must contain a JSON object")
    return data


def save_snapshot(path: Any, snapshot: Dict[str, Any]) -> str:
    """Atomically write a JSON snapshot; this never touches the kernel."""
    target = Path(str(path))
    target.parent.mkdir(parents=True, exist_ok=True)
    payload = json.dumps(snapshot, ensure_ascii=False, indent=2, sort_keys=False, default=str)
    descriptor, temporary_name = tempfile.mkstemp(
        prefix=f".{target.name}.", suffix=".tmp", dir=str(target.parent)
    )
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
            handle.write(payload)
            handle.write("\n")
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temporary_name, target)
    except Exception:
        try:
            os.unlink(temporary_name)
        except OSError:
            pass
        raise
    return str(target)


def _index_keyed(items: Iterable[Any], key_names: Tuple[str, ...]) -> Dict[str, Dict[str, Any]]:
    indexed: Dict[str, Dict[str, Any]] = {}
    for position, item in enumerate(items or []):
        data = _as_dict(item)
        key_value = None
        for key_name in key_names:
            if data.get(key_name) is not None:
                key_value = str(data[key_name])
                break
        if key_value is None:
            key_value = f"__natural_{position}_{canonical_json(data)}"
        indexed[key_value] = data
    return indexed


def _diff_fields(before: Dict[str, Any], after: Dict[str, Any], ignore_fields: set) -> Dict[str, Dict[str, Any]]:
    changes: Dict[str, Dict[str, Any]] = {}
    for key in sorted(set(before) | set(after)):
        if key in ignore_fields:
            continue
        old_value = before.get(key)
        new_value = after.get(key)
        if canonical_json(old_value) != canonical_json(new_value):
            changes[key] = {"before": old_value, "after": new_value}
    return changes


def _compare_keyed(
    before_items: Iterable[Any],
    after_items: Iterable[Any],
    key_names: Tuple[str, ...],
    ignore_fields: Optional[set] = None,
) -> Dict[str, Any]:
    ignore = set(ignore_fields or set())
    before = _index_keyed(before_items, key_names)
    after = _index_keyed(after_items, key_names)
    added = [after[key] for key in sorted(set(after) - set(before))]
    removed = [before[key] for key in sorted(set(before) - set(after))]
    changed: List[Dict[str, Any]] = []
    for key in sorted(set(before) & set(after)):
        changes = _diff_fields(before[key], after[key], ignore)
        if changes:
            changed.append(
                {
                    "key": key,
                    "before": before[key],
                    "after": after[key],
                    "changes": changes,
                }
            )
    return {"added": added, "removed": removed, "changed": changed}


def _flatten_routes(snapshot: Dict[str, Any]) -> List[Dict[str, Any]]:
    routes: List[Dict[str, Any]] = []
    for table in snapshot.get("tables", []) or []:
        table_data = _as_dict(table)
        table_id = str(table_data.get("id") or table_data.get("table_id") or table_data.get("name"))
        for route in table_data.get("routes", []) or []:
            route_data = _as_dict(route)
            route_data = dict(route_data)
            route_data["table_id"] = table_id
            routes.append(route_data)
    for route in snapshot.get("routes", []) or []:
        route_data = dict(_as_dict(route))
        route_data.setdefault("table_id", route_data.get("table_id", "unknown"))
        routes.append(route_data)
    return routes


class SnapshotComparator:
    """Compare persisted and runtime policy-routing snapshots."""

    def __init__(self, ignore_fields: Optional[Iterable[str]] = None):
        self.ignore_fields = set(ignore_fields or [])
        self.ignore_fields.update({"captured_at", "generated_at", "snapshot_time"})

    def compare(self, before: Dict[str, Any], after: Dict[str, Any]) -> Dict[str, Any]:
        before = _as_dict(before)
        after = _as_dict(after)
        before_rules = [_normalize_record(item, Rule) for item in before.get("rules", []) or []]
        after_rules = [_normalize_record(item, Rule) for item in after.get("rules", []) or []]
        before_tables = [_normalize_record(item, RoutingTable) for item in before.get("tables", []) or []]
        after_tables = [_normalize_record(item, RoutingTable) for item in after.get("tables", []) or []]
        before_connections = [
            _normalize_record(item, ConnectionCache) for item in before.get("connections", []) or []
        ]
        after_connections = [
            _normalize_record(item, ConnectionCache) for item in after.get("connections", []) or []
        ]
        rules = _compare_keyed(
            before_rules,
            after_rules,
            ("id", "rule_id"),
            self.ignore_fields,
        )
        tables = _compare_keyed(
            before_tables,
            after_tables,
            ("id", "table_id", "name"),
            self.ignore_fields | {"routes"},
        )
        connections = _compare_keyed(
            before_connections,
            after_connections,
            ("connection_id", "conn_id", "id"),
            self.ignore_fields,
        )
        before_routes = [
            self._with_route_key(_normalize_record(route, Route)) for route in _flatten_routes(before)
        ]
        after_routes = [
            self._with_route_key(_normalize_record(route, Route)) for route in _flatten_routes(after)
        ]
        routes = _compare_keyed(
            before_routes,
            after_routes,
            ("_comparison_key", "route_id", "id"),
            self.ignore_fields,
        )
        summary = {
            "rules_added": len(rules["added"]),
            "rules_removed": len(rules["removed"]),
            "rules_changed": len(rules["changed"]),
            "tables_added": len(tables["added"]),
            "tables_removed": len(tables["removed"]),
            "tables_changed": len(tables["changed"]),
            "routes_added": len(routes["added"]),
            "routes_removed": len(routes["removed"]),
            "routes_changed": len(routes["changed"]),
            "connections_added": len(connections["added"]),
            "connections_removed": len(connections["removed"]),
            "connections_changed": len(connections["changed"]),
        }
        return {
            "schema": SCHEMA_VERSION,
            "summary": summary,
            "rules": rules,
            "tables": tables,
            "routes": routes,
            "connections": connections,
        }

    @staticmethod
    def _with_route_key(route: Dict[str, Any]) -> Dict[str, Any]:
        result = dict(route)
        route_id = result.get("route_id") or result.get("id")
        if route_id is not None:
            result["_comparison_key"] = f"route-id:{result.get('table_id', 'unknown')}:{route_id}"
        else:
            identity = "|".join(
                str(result.get(key) if result.get(key) is not None else "")
                for key in ("table_id", "destination", "next_hop", "interface")
            )
            result["_comparison_key"] = f"route-natural:{identity}"
        return result


def compare_snapshots(before: Dict[str, Any], after: Dict[str, Any],
                      ignore_fields: Optional[Iterable[str]] = None) -> Dict[str, Any]:
    return SnapshotComparator(ignore_fields=ignore_fields).compare(before, after)


def compare_snapshot_files(old_path: Any, new_path: Any,
                           output_path: Optional[Any] = None) -> Dict[str, Any]:
    diff = compare_snapshots(load_snapshot(old_path), load_snapshot(new_path))
    if output_path is not None:
        save_snapshot(output_path, diff)
    return diff
