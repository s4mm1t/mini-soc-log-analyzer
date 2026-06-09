from __future__ import annotations

import ipaddress
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import urlparse

from analyzer.config import load_yaml_file
from analyzer.models import Alert, LogEvent


@dataclass(frozen=True)
class IocSet:
    bad_ip_networks: list[ipaddress._BaseNetwork] = field(default_factory=list)
    bad_domains: set[str] = field(default_factory=set)


def load_iocs(path: str | Path) -> IocSet:
    data = load_yaml_file(path)
    bad_ips = data.get("bad_ips", [])
    bad_domains = data.get("bad_domains", [])

    networks: list[ipaddress._BaseNetwork] = []
    if isinstance(bad_ips, list):
        for item in bad_ips:
            try:
                networks.append(ipaddress.ip_network(str(item), strict=False))
            except ValueError:
                continue

    domains: set[str] = set()
    if isinstance(bad_domains, list):
        domains = {_normalize_domain(str(domain)) for domain in bad_domains if str(domain).strip()}

    return IocSet(bad_ip_networks=networks, bad_domains=domains)


def detect_iocs(events: list[LogEvent], iocs: IocSet) -> list[Alert]:
    alerts: list[Alert] = []

    for event in sorted(events, key=lambda item: item.timestamp):
        reasons: list[str] = []
        if _ip_matches(event.ip, iocs.bad_ip_networks):
            reasons.append("source_ip")

        matched_domains = _matching_domains(event, iocs.bad_domains)
        if matched_domains:
            reasons.append("domain")

        if not reasons:
            continue

        alerts.append(
            Alert(
                type="ioc_match",
                severity="HIGH",
                ip=event.ip,
                count=1,
                first_seen=event.timestamp,
                last_seen=event.timestamp,
                details={
                    "matched_on": reasons,
                    "domains": matched_domains,
                    "path": event.path,
                },
            )
        )

    return alerts


def _ip_matches(ip: str, networks: list[ipaddress._BaseNetwork]) -> bool:
    try:
        address = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return any(address in network for network in networks)


def _matching_domains(event: LogEvent, bad_domains: set[str]) -> list[str]:
    candidates = {
        _normalize_domain(event.host),
        _normalize_domain(_host_from_url(event.referrer)),
        _normalize_domain(_host_from_url(event.path)),
    }
    candidates.discard("")
    return sorted(domain for domain in candidates if _domain_is_bad(domain, bad_domains))


def _domain_is_bad(domain: str, bad_domains: set[str]) -> bool:
    return any(domain == bad or domain.endswith(f".{bad}") for bad in bad_domains)


def _host_from_url(value: str) -> str:
    if not value or value == "-":
        return ""
    try:
        return urlparse(value).hostname or ""
    except ValueError:
        return ""


def _normalize_domain(value: str) -> str:
    return value.strip().lower().rstrip(".")
