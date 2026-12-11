#!/usr/bin/env python3
"""Reference compiler for the IPv4 stateless NPU policy PoC."""

from dataclasses import dataclass
from ipaddress import IPv4Address, IPv4Network
from typing import Any


IFC_DIP_PAGE = 2
IFC_IPV4_VALID_PAGE = 8
IFC_IPV4_VALID_KEY = 0x42
IFC_IPV4_VALID_MASK = 0xC2


@dataclass(frozen=True)
class Policy:
    enabled: bool
    ingress: str
    source: IPv4Network
    destination: IPv4Network
    protocol: str
    dst_port_min: int
    dst_port_max: int
    mark: int
    egress: str
    next_hop: IPv4Address
    dec_ttl: bool


@dataclass(frozen=True)
class IfcPrefix:
    page: int
    key: int
    mask: int
    page8_key: int
    page8_mask: int

    def matches(self, address: int) -> bool:
        return address & self.mask == self.key


def _network(value: Any, field: str) -> IPv4Network:
    if not isinstance(value, str):
        raise ValueError(f"{field} must be an IPv4 CIDR")
    try:
        return IPv4Network(value, strict=False)
    except ValueError as error:
        raise ValueError(f"{field} must be an IPv4 CIDR: {error}") from error


def _ifname(value: Any, field: str) -> str:
    if not isinstance(value, str) or not value or len(value) > 15:
        raise ValueError(f"{field} must be a non-empty interface name")
    return value


def parse_policy(raw: dict[str, Any]) -> Policy:
    if raw.get("enabled", True) is not True:
        raise ValueError("PoC policy must be enabled")

    protocol = raw.get("protocol", "any")
    if protocol not in {"any", "tcp", "udp"}:
        raise ValueError("protocol must be any, tcp, or udp")

    dst_port_min = int(raw.get("dst_port_min", 0))
    dst_port_max = int(raw.get("dst_port_max", 65535))
    if not 0 <= dst_port_min <= dst_port_max <= 65535:
        raise ValueError("destination port range is invalid")
    if protocol == "any" and (dst_port_min or dst_port_max != 65535):
        raise ValueError("destination ports require tcp or udp protocol")

    mark = int(raw.get("mark", 0))
    if not 1 <= mark <= 0xFFFFFFFF:
        raise ValueError("mark must be in 1..0xffffffff")

    try:
        next_hop = IPv4Address(str(raw["next_hop"]))
    except (KeyError, ValueError) as error:
        raise ValueError("next_hop must be an IPv4 address") from error

    return Policy(
        enabled=True,
        ingress=_ifname(raw.get("ingress"), "ingress"),
        source=_network(raw.get("source"), "source"),
        destination=_network(raw.get("destination"), "destination"),
        protocol=protocol,
        dst_port_min=dst_port_min,
        dst_port_max=dst_port_max,
        mark=mark,
        egress=_ifname(raw.get("egress"), "egress"),
        next_hop=next_hop,
        dec_ttl=bool(raw.get("dec_ttl", True)),
    )


def compile_ifc_prefix(policy: Policy) -> IfcPrefix:
    network = policy.destination
    return IfcPrefix(
        page=IFC_DIP_PAGE,
        key=int(network.network_address),
        mask=int(network.netmask),
        page8_key=IFC_IPV4_VALID_KEY,
        page8_mask=IFC_IPV4_VALID_MASK,
    )


def _protocol_match(policy: Policy) -> str:
    if policy.protocol == "any":
        return ""
    if policy.dst_port_min == 0 and policy.dst_port_max == 65535:
        return f" meta l4proto {policy.protocol}"
    if policy.dst_port_min == policy.dst_port_max:
        return f" {policy.protocol} dport {policy.dst_port_min}"
    return f" {policy.protocol} dport {policy.dst_port_min}-{policy.dst_port_max}"


def compile_nft_fallback(policy: Policy) -> str:
    match = (
        f'iifname "{policy.ingress}" '
        f"ip saddr {policy.source.with_prefixlen} "
        f"ip daddr {policy.destination.with_prefixlen}"
        f"{_protocol_match(policy)}"
    )
    return "\n".join([
        "table inet npu_policy {",
        "    chain raw {",
        "        type filter hook prerouting priority raw; policy accept;",
        f"        {match} notrack",
        "    }",
        "",
        "    chain mangle {",
        "        type filter hook prerouting priority mangle; policy accept;",
        f"        {match} meta mark set 0x{policy.mark:x}",
        "    }",
        "}",
        "",
    ])
