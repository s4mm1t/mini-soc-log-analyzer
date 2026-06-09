from __future__ import annotations

from analyzer.config import DEFAULT_SUSPICIOUS_UA
from analyzer.models import Alert, LogEvent


def detect_suspicious_user_agents(
    events: list[LogEvent], signatures: list[str] | None = None
) -> list[Alert]:
    needles = [signature.lower() for signature in (signatures or DEFAULT_SUSPICIOUS_UA)]
    alerts: list[Alert] = []
    seen: set[tuple[str, str, str]] = set()

    for event in sorted(events, key=lambda item: item.timestamp):
        if event.action != "http_request" or not event.user_agent:
            continue

        ua_lower = event.user_agent.lower()
        matched = next((signature for signature in needles if signature in ua_lower), "")
        if not matched:
            continue

        key = (event.ip, event.user_agent, matched)
        if key in seen:
            continue
        seen.add(key)
        alerts.append(
            Alert(
                type="suspicious_ua",
                severity=_severity(matched),
                ip=event.ip,
                count=1,
                first_seen=event.timestamp,
                last_seen=event.timestamp,
                details={
                    "signature": matched,
                    "user_agent": event.user_agent,
                    "path": event.path,
                },
            )
        )

    return alerts


def _severity(signature: str) -> str:
    if signature in {"sqlmap", "nikto", "masscan", "zgrab"}:
        return "HIGH"
    return "LOW"
