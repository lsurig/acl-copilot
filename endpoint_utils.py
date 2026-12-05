"""Canonical endpoint handling for the configured PoC network segments."""

from __future__ import annotations

import ipaddress
from typing import Any

from inventory import SEGMENTS


class EndpointError(ValueError):
    """Raised when an endpoint is malformed or outside the configured network."""


def endpoint_for_segment(vlan_id: int) -> dict:
    """Represent an entire configured L3 segment as a subnet endpoint."""
    try:
        segment = SEGMENTS[int(vlan_id)]
    except (KeyError, TypeError, ValueError) as exc:
        raise EndpointError(f"VLAN {vlan_id!r} is not a configured network segment.") from exc

    return {
        "type": "subnet",
        "address": segment.subnet,
        "match_cidr": segment.subnet,
        "segment_vlan": segment.vlan_id,
        "segment_name": segment.label,
        "segment_subnet": segment.subnet,
        "acl_name": segment.acl_name,
    }


def endpoint_for_ip(value: str) -> dict:
    """Resolve an IP, /32 host, or exact configured subnet to a canonical endpoint.

    This PoC intentionally permits only the known department and server segments.
    It does not accept arbitrary CIDRs or addresses outside those segments.
    """
    raw = str(value).strip()
    if not raw:
        raise EndpointError("An endpoint IP address or subnet is required.")

    if "/" in raw:
        try:
            network = ipaddress.ip_network(raw, strict=True)
        except ValueError as exc:
            raise EndpointError(f"Invalid IP network: {raw}") from exc
        if network.version != 4:
            raise EndpointError("This PoC currently supports IPv4 endpoints only.")

        for segment in SEGMENTS.values():
            configured = ipaddress.ip_network(segment.subnet)
            if network == configured:
                return endpoint_for_segment(segment.vlan_id)

        if network.prefixlen == 32:
            return endpoint_for_ip(str(network.network_address))
        raise EndpointError(
            f"Subnet {network.with_prefixlen} is not one of the configured network segments."
        )

    try:
        address = ipaddress.ip_address(raw)
    except ValueError as exc:
        raise EndpointError(f"Invalid IP address: {raw}") from exc

    if address.version != 4:
        raise EndpointError("This PoC currently supports IPv4 endpoints only.")

    for segment in SEGMENTS.values():
        network = ipaddress.ip_network(segment.subnet)
        if address in network:
            if address in {network.network_address, network.broadcast_address}:
                raise EndpointError(f"{address} is not a usable host address in {network}.")

            # SVI/default-gateway addresses belong to the Layer-3 device, not
            # to an ordinary endpoint. An ingress ACL on that SVI does not mean
            # the interface's own address should be modelled as a protected host.
            if segment.gateway and address == ipaddress.ip_address(segment.gateway):
                raise EndpointError(
                    f"{address} is the configured default gateway for {segment.label} "
                    f"(VLAN {segment.vlan_id}), not an end host. Specify a host address "
                    f"within {segment.subnet}, or use the complete subnet {segment.subnet} "
                    "to target the whole segment."
                )

            return {
                "type": "host",
                "address": str(address),
                "match_cidr": f"{address}/32",
                "segment_vlan": segment.vlan_id,
                "segment_name": segment.label,
                "segment_subnet": segment.subnet,
                "acl_name": segment.acl_name,
            }

    raise EndpointError(
        f"Host {address} is outside the configured department and server subnets."
    )


def normalize_endpoint(value: Any) -> dict:
    """Rebuild an endpoint from type/address; discard any caller-supplied metadata."""
    if not isinstance(value, dict):
        raise EndpointError("Each endpoint must be a JSON object.")

    kind = str(value.get("type", "")).strip().lower()
    address = str(value.get("address", "")).strip()
    endpoint = endpoint_for_ip(address)
    if endpoint["type"] != kind:
        raise EndpointError(
            f"Endpoint {address} resolves to type '{endpoint['type']}', not '{kind}'."
        )
    return endpoint


def same_segment(first: dict, second: dict) -> bool:
    return int(first["segment_vlan"]) == int(second["segment_vlan"])


def endpoint_identity(endpoint: dict) -> tuple[str, str, int]:
    return (
        str(endpoint["type"]),
        str(endpoint["address"]),
        int(endpoint["segment_vlan"]),
    )


def endpoint_label(endpoint: dict) -> str:
    if endpoint["type"] == "host":
        return (
            f"Host {endpoint['address']} ({endpoint['segment_name']}, "
            f"VLAN {endpoint['segment_vlan']})"
        )
    return f"{endpoint['segment_name']} subnet ({endpoint['address']})"


def acl_address(endpoint: dict) -> str:
    """Return EOS ACL operand syntax for a canonical endpoint."""
    if endpoint["type"] == "host":
        return f"host {endpoint['address']}"
    return endpoint["address"]
