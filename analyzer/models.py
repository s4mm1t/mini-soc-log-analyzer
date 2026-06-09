from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from typing import Any


@dataclass(frozen=True)
class LogEvent:
    timestamp: datetime
    ip: str
    action: str
    user: str = ""
    status_code: int = 0
    user_agent: str = ""
    method: str = ""
    path: str = ""
    referrer: str = ""
    host: str = ""
    bytes_sent: int = 0
    raw_line: str = ""


@dataclass(frozen=True)
class Alert:
    type: str
    severity: str
    ip: str
    count: int
    first_seen: datetime
    last_seen: datetime
    details: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class AnalysisResult:
    events: list[LogEvent]
    alerts: list[Alert]
    stats: dict[str, Any] = field(default_factory=dict)
