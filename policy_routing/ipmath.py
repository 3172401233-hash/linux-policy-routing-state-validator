"""IP/CIDR and numeric helpers used by the simulated routing engine."""

from ipaddress import ip_address, ip_network
from typing import Any, Optional, Tuple


class RoutingInputError(ValueError):
    """Raised when scenario data cannot be interpreted as routing state."""


def coerce_int(value: Any, field_name: str = "value") -> Optional[int]:
    """Coerce decimal or ``0x`` integer strings while preserving ``None``."""
    if value is None:
        return None
    if isinstance(value, bool):
        raise RoutingInputError(f"{field_name} must be an integer, got boolean")
    if isinstance(value, int):
        return value
    if isinstance(value, str):
        text = value.strip()
        if not text:
            return None
        try:
            return int(text, 0) if text.lower().startswith(("0x", "-0x", "+0x")) else int(text)
        except ValueError as exc:
            raise RoutingInputError(f"{field_name} is not an integer: {value!r}") from exc
    raise RoutingInputError(f"{field_name} must be an integer, got {type(value).__name__}")


def parse_network(value: Any):
    if value is None or str(value).strip() == "":
        raise RoutingInputError("route destination CIDR is required")
    try:
        return ip_network(str(value), strict=False)
    except ValueError as exc:
        raise RoutingInputError(f"invalid CIDR {value!r}: {exc}") from exc


def parse_ip(value: Any):
    try:
        return ip_address(str(value))
    except ValueError as exc:
        raise RoutingInputError(f"invalid IP address {value!r}: {exc}") from exc


def destination_matches_network(destination: str, network_value: str) -> bool:
    network = parse_network(network_value)
    address = parse_ip(destination)
    if address.version != network.version:
        return False
    return address in network


def best_route_for_destination(routes, destination: str):
    """Return ``(route, network, prefix_length)`` using longest-prefix then metric."""
    candidates = []
    address = parse_ip(destination)
    for index, route in enumerate(routes):
        network = parse_network(route.destination)
        if address.version != network.version or address not in network:
            continue
        metric = int(route.metric or 0)
        candidates.append((-network.prefixlen, metric, index, route, network))
    if not candidates:
        return None
    candidates.sort(key=lambda item: (item[0], item[1], item[2]))
    _, _, _, route, network = candidates[0]
    return route, network, network.prefixlen


def route_signature(route: Any) -> str:
    if hasattr(route, "to_dict"):
        route = route.to_dict()
    if not isinstance(route, dict):
        return str(route)
    return "|".join(
        str(route.get(key) if route.get(key) is not None else "")
        for key in ("route_id", "destination", "next_hop", "interface", "metric")
    )
