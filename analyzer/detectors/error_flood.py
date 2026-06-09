from __future__ import annotations

from collections import defaultdict, deque
from datetime import timedelta

from analyzer.config import ErrorFloodConfig
from analyzer.models import Alert, LogEvent


def detect_error_flood(events: list[LogEvent], config: ErrorFloodConfig | None = None) -> list[Alert]:
    cfg = config or ErrorFloodConfig()
    window = timedelta(minutes=cfg.window_minutes)
    hits: dict[str, deque[LogEvent]] = defaultdict(deque)
    alert_statuses = set(cfg.statuses)
    alerts: list[Alert] = []

    for event in sorted(events, key=lambda item: item.timestamp):
        if event.action != "http_request" or event.status_code not in alert_statuses:
            continue

        queue = hits[event.ip]
        queue.append(event)
        while queue and event.timestamp - queue[0].timestamp > window:
            queue.popleft()

        if len(queue) >= cfg.threshold:
            alerts.append(
                Alert(
                    type="error_flood",
                    severity=_severity(len(queue)),
                    ip=event.ip,
                    count=len(queue),
                    first_seen=queue[0].timestamp,
                    last_seen=queue[-1].timestamp,
                    details={
                        "statuses": sorted({hit.status_code for hit in queue}),
                        "sample_paths": [hit.path for hit in list(queue)[:5]],
                        "window_minutes": cfg.window_minutes,
                    },
                )
            )
            queue.clear()

    return alerts


def _severity(count: int) -> str:
    if count >= 200:
        return "CRITICAL"
    if count >= 50:
        return "HIGH"
    if count >= 20:
        return "MEDIUM"
    return "LOW"
