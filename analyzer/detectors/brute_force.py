from __future__ import annotations

from collections import defaultdict, deque
from datetime import timedelta

from analyzer.config import BruteForceConfig
from analyzer.models import Alert, LogEvent


def detect_brute_force(events: list[LogEvent], config: BruteForceConfig | None = None) -> list[Alert]:
    cfg = config or BruteForceConfig()
    window = timedelta(minutes=cfg.window_minutes)
    attempts: dict[str, deque[LogEvent]] = defaultdict(deque)
    alerts: list[Alert] = []

    for event in sorted(events, key=lambda item: item.timestamp):
        if event.action not in {"ssh_failed", "ssh_invalid_user"}:
            continue

        queue = attempts[event.ip]
        queue.append(event)
        while queue and event.timestamp - queue[0].timestamp > window:
            queue.popleft()

        if len(queue) >= cfg.threshold:
            severity = _severity(len(queue), cfg.critical_threshold)
            alerts.append(
                Alert(
                    type="brute_force",
                    severity=severity,
                    ip=event.ip,
                    count=len(queue),
                    first_seen=queue[0].timestamp,
                    last_seen=queue[-1].timestamp,
                    details={
                        "users": sorted({attempt.user for attempt in queue if attempt.user}),
                        "window_minutes": cfg.window_minutes,
                        "reason": f"{len(queue)} SSH failures from one IP",
                    },
                )
            )
            queue.clear()

    return alerts


def _severity(count: int, critical_threshold: int) -> str:
    if count >= critical_threshold:
        return "CRITICAL"
    if count >= 20:
        return "HIGH"
    if count >= 5:
        return "MEDIUM"
    return "LOW"
