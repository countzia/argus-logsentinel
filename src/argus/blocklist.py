"""Suggest block-list entries without touching private or allowlisted addresses."""

from __future__ import annotations

import ipaddress

from argus.models import BlockSuggestion, Incident, severity_at_least

# RFC 1918, loopback, link-local, CGNAT, multicast, unspecified, IPv6 ULA.
_INTERNAL_NETWORKS = tuple(
    ipaddress.ip_network(item)
    for item in (
        "0.0.0.0/8",
        "10.0.0.0/8",
        "100.64.0.0/10",
        "127.0.0.0/8",
        "169.254.0.0/16",
        "172.16.0.0/12",
        "192.168.0.0/16",
        "224.0.0.0/4",
        "::/128",
        "::1/128",
        "fc00::/7",
        "fe80::/10",
        "ff00::/8",
    )
)


def parse_ip(value: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    try:
        return ipaddress.ip_address(value)
    except ValueError:
        return None


def is_internal_ip(value: str) -> bool:
    address = parse_ip(value)
    if address is None:
        return True
    return any(address in network for network in _INTERNAL_NETWORKS)


def ip_in_allowlist(value: str, allowlist: list[str]) -> bool:
    address = parse_ip(value)
    if address is None:
        return False
    for item in allowlist:
        try:
            network = ipaddress.ip_network(item, strict=False)
        except ValueError:
            continue
        if address in network:
            return True
    return False


def suggest_blocks(
    incidents: list[Incident],
    allowlist: list[str],
    min_severity: str,
) -> list[BlockSuggestion]:
    chosen: dict[str, BlockSuggestion] = {}
    for incident in incidents:
        if not severity_at_least(incident.severity, min_severity):
            continue
        ip = incident.source_ip
        if is_internal_ip(ip) or ip_in_allowlist(ip, allowlist):
            continue
        current = chosen.get(ip)
        suggestion = BlockSuggestion(
            ip=ip,
            severity=incident.severity,
            rule_ids=incident.rule_ids,
            reason=incident.summary,
        )
        if current is None or severity_at_least(incident.severity, current.severity):
            if current is not None:
                merged_rules = sorted(set(current.rule_ids) | set(incident.rule_ids))
                suggestion = BlockSuggestion(
                    ip=ip,
                    severity=incident.severity
                    if severity_at_least(incident.severity, current.severity)
                    else current.severity,
                    rule_ids=merged_rules,
                    reason=incident.summary,
                )
            chosen[ip] = suggestion
    return [chosen[ip] for ip in sorted(chosen)]
