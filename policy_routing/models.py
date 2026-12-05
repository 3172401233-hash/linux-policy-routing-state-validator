"""Serializable domain models for the policy-routing simulator."""

from dataclasses import asdict, dataclass, field
from typing import Any, Dict, List, Optional

from .ipmath import RoutingInputError, coerce_int


SCHEMA_VERSION = "policy-routing-snapshot/v1"

STATUS_OK = "ok"
STATUS_STALE_CACHE = "stale_cache"
STATUS_WRONG_TABLE = "wrong_table"
STATUS_WRONG_NEXT_HOP = "wrong_next_hop"
STATUS_ERROR = "error"

CONNECTION_NEW = "new"
CONNECTION_ESTABLISHED = "established"
CONNECTION_CLOSING = "closing"

CACHE_STICKY = "sticky"
CACHE_REVALIDATE = "revalidate"


@dataclass
class Route:
    destination: str
    interface: str
    next_hop: Optional[str] = None
    metric: int = 0
    route_id: Optional[str] = None
    tags: List[str] = field(default_factory=list)
    metadata: Dict[str, Any] = field(default_factory=dict)

    @classmethod
    def from_dict(cls, data: Any) -> "Route":
        if isinstance(data, Route):
            return data
        if not isinstance(data, dict):
            raise RoutingInputError("route must be an object")
        interface = data.get("interface", data.get("dev", data.get("device")))
        if interface is None or str(interface).strip() == "":
            raise RoutingInputError("route requires an interface/dev")
        metric = coerce_int(data.get("metric", 0), "route metric")
        return cls(
            route_id=data.get("route_id") or data.get("id"),
            destination=str(data.get("destination", data.get("cidr", "0.0.0.0/0"))),
            next_hop=data.get("next_hop", data.get("via", data.get("gateway"))),
            interface=str(interface),
            metric=metric or 0,
            tags=list(data.get("tags", []) or []),
            metadata=dict(data.get("metadata", {}) or {}),
        )

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class Rule:
    id: str
    priority: int
    table: str
    fwmark: Optional[int] = None
    mark: Optional[int] = None
    ingress_interface: Optional[str] = None
    egress_interface: Optional[str] = None
    source_prefix: Optional[str] = None
    destination_prefix: Optional[str] = None
    action: str = "lookup"
    enabled: bool = True
    tags: List[str] = field(default_factory=list)
    metadata: Dict[str, Any] = field(default_factory=dict)

    @property
    def mark_value(self) -> Optional[int]:
        """Kernel ``fwmark`` is authoritative; ``mark`` is a compatible alias."""
        return self.fwmark if self.fwmark is not None else self.mark

    @classmethod
    def from_dict(cls, data: Any) -> "Rule":
        if isinstance(data, Rule):
            return data
        if not isinstance(data, dict):
            raise RoutingInputError("rule must be an object")
        rule_id = data.get("id") or data.get("rule_id")
        if rule_id is None:
            raise RoutingInputError("rule requires id/rule_id")
        priority = coerce_int(data.get("priority", data.get("prio")), "rule priority")
        if priority is None:
            raise RoutingInputError(f"rule {rule_id!r} requires priority")
        table = data.get("table", data.get("table_id", data.get("lookup")))
        if table is None or str(table).strip() == "":
            raise RoutingInputError(f"rule {rule_id!r} requires table")
        fwmark = coerce_int(data.get("fwmark"), "fwmark")
        mark = coerce_int(data.get("mark"), "mark")
        return cls(
            id=str(rule_id),
            priority=priority,
            table=str(table),
            fwmark=fwmark,
            mark=mark,
            ingress_interface=data.get(
                "ingress_interface", data.get("iif", data.get("input_interface", data.get("interface")))
            ),
            egress_interface=data.get("egress_interface", data.get("oif", data.get("output_interface"))),
            source_prefix=data.get("source_prefix", data.get("source")),
            destination_prefix=data.get("destination_prefix", data.get("dst")),
            action=str(data.get("action", "lookup")),
            enabled=bool(data.get("enabled", True)),
            tags=list(data.get("tags", []) or []),
            metadata=dict(data.get("metadata", {}) or {}),
        )

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class RoutingTable:
    id: str
    name: Optional[str] = None
    routes: List[Route] = field(default_factory=list)
    tags: List[str] = field(default_factory=list)
    metadata: Dict[str, Any] = field(default_factory=dict)

    @classmethod
    def from_dict(cls, data: Any) -> "RoutingTable":
        if isinstance(data, RoutingTable):
            return data
        if not isinstance(data, dict):
            raise RoutingInputError("table must be an object")
        table_id = data.get("id") or data.get("table_id") or data.get("name")
        if table_id is None:
            raise RoutingInputError("table requires id/table_id/name")
        return cls(
            id=str(table_id),
            name=data.get("name") if isinstance(data.get("name"), str) else None,
            routes=[Route.from_dict(route) for route in data.get("routes", []) or []],
            tags=list(data.get("tags", []) or []),
            metadata=dict(data.get("metadata", {}) or {}),
        )

    def to_dict(self) -> Dict[str, Any]:
        result = asdict(self)
        result["routes"] = [route.to_dict() if isinstance(route, Route) else route for route in self.routes]
        return result


@dataclass
class TrafficSample:
    id: str
    destination: str = "0.0.0.0"
    source: Optional[str] = None
    mark: Optional[int] = None
    fwmark: Optional[int] = None
    interface: Optional[str] = None
    ingress_interface: Optional[str] = None
    egress_interface: Optional[str] = None
    connection_id: Optional[str] = None
    connection_state: str = CONNECTION_NEW
    cached_table: Optional[str] = None
    cached_rule_id: Optional[str] = None
    cached_mark_generation: Optional[int] = None
    cached_next_hop: Optional[str] = None
    cached_interface: Optional[str] = None
    cached_route_signature: Optional[str] = None
    expected_table: Optional[str] = None
    expected_next_hop: Optional[str] = None
    expected_interface: Optional[str] = None
    use_connection_cache: Optional[bool] = None
    tags: List[str] = field(default_factory=list)
    metadata: Dict[str, Any] = field(default_factory=dict)

    @property
    def effective_mark(self) -> Optional[int]:
        return self.fwmark if self.fwmark is not None else self.mark

    @property
    def effective_ingress_interface(self) -> Optional[str]:
        return self.ingress_interface or self.interface

    @classmethod
    def from_dict(cls, data: Any) -> "TrafficSample":
        if isinstance(data, TrafficSample):
            return data
        if not isinstance(data, dict):
            raise RoutingInputError("traffic sample must be an object")
        sample_id = data.get("id") or data.get("sample_id") or data.get("flow_id")
        if sample_id is None:
            raise RoutingInputError("traffic sample requires id/sample_id/flow_id")
        return cls(
            id=str(sample_id),
            destination=str(data.get("destination", data.get("dst", "0.0.0.0"))),
            source=data.get("source", data.get("src")),
            mark=coerce_int(data.get("mark"), "sample mark"),
            fwmark=coerce_int(data.get("fwmark"), "sample fwmark"),
            interface=data.get("interface", data.get("dev")),
            ingress_interface=data.get("ingress_interface", data.get("iif")),
            egress_interface=data.get("egress_interface", data.get("oif")),
            connection_id=data.get("connection_id", data.get("conn_id")),
            connection_state=str(data.get("connection_state", CONNECTION_NEW)),
            cached_table=data.get("cached_table", data.get("cache_table")),
            cached_rule_id=data.get("cached_rule_id"),
            cached_mark_generation=coerce_int(
                data.get("cached_mark_generation", data.get("cache_generation")),
                "cached mark generation",
            ),
            cached_next_hop=data.get("cached_next_hop"),
            cached_interface=data.get("cached_interface"),
            cached_route_signature=data.get("cached_route_signature"),
            expected_table=data.get("expected_table"),
            expected_next_hop=data.get("expected_next_hop"),
            expected_interface=data.get("expected_interface"),
            use_connection_cache=data.get("use_connection_cache"),
            tags=list(data.get("tags", []) or []),
            metadata=dict(data.get("metadata", {}) or {}),
        )

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class ConnectionCache:
    connection_id: str
    table_id: str
    state: str = CONNECTION_ESTABLISHED
    rule_id: Optional[str] = None
    mark: Optional[int] = None
    fwmark: Optional[int] = None
    mark_generation: Optional[int] = None
    destination: Optional[str] = None
    next_hop: Optional[str] = None
    interface: Optional[str] = None
    route_signature: Optional[str] = None
    updated_step: int = 0
    last_used_step: int = 0
    valid: bool = True
    invalidation_reason: Optional[str] = None
    tags: List[str] = field(default_factory=list)
    metadata: Dict[str, Any] = field(default_factory=dict)

    @classmethod
    def from_dict(cls, data: Any) -> "ConnectionCache":
        if isinstance(data, ConnectionCache):
            return data
        if not isinstance(data, dict):
            raise RoutingInputError("connection cache must be an object")
        connection_id = data.get("connection_id") or data.get("conn_id") or data.get("id")
        table_id = data.get("table_id") or data.get("table") or data.get("cached_table")
        if connection_id is None or table_id is None:
            raise RoutingInputError("connection cache requires connection_id and table_id")
        return cls(
            connection_id=str(connection_id),
            table_id=str(table_id),
            state=str(data.get("state", CONNECTION_ESTABLISHED)),
            rule_id=data.get("rule_id", data.get("cached_rule_id")),
            mark=coerce_int(data.get("mark"), "connection mark"),
            fwmark=coerce_int(data.get("fwmark"), "connection fwmark"),
            mark_generation=coerce_int(
                data.get("mark_generation", data.get("generation")), "mark generation"
            ),
            destination=data.get("destination"),
            next_hop=data.get("next_hop", data.get("cached_next_hop")),
            interface=data.get("interface", data.get("cached_interface")),
            route_signature=data.get("route_signature", data.get("cached_route_signature")),
            updated_step=coerce_int(data.get("updated_step", 0), "updated_step") or 0,
            last_used_step=coerce_int(data.get("last_used_step", 0), "last_used_step") or 0,
            valid=bool(data.get("valid", True)),
            invalidation_reason=data.get("invalidation_reason"),
            tags=list(data.get("tags", []) or []),
            metadata=dict(data.get("metadata", {}) or {}),
        )

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)
