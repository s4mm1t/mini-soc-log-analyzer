from datetime import datetime, timedelta

from analyzer.config import BruteForceConfig
from analyzer.detectors.brute_force import detect_brute_force
from analyzer.models import LogEvent


def _event(minute: int, ip: str = "203.0.113.10") -> LogEvent:
    return LogEvent(
        timestamp=datetime(2026, 1, 14, 12, 0, 0) + timedelta(minutes=minute),
        ip=ip,
        action="ssh_failed",
        user="root",
    )


def test_brute_force_alerts_at_threshold():
    alerts = detect_brute_force([_event(0), _event(1), _event(2)], BruteForceConfig(threshold=3, window_minutes=5))

    assert len(alerts) == 1
    assert alerts[0].type == "brute_force"
    assert alerts[0].count == 3


def test_brute_force_does_not_alert_below_threshold():
    alerts = detect_brute_force([_event(0), _event(1)], BruteForceConfig(threshold=3, window_minutes=5))

    assert alerts == []


def test_brute_force_ignores_attempts_outside_window():
    alerts = detect_brute_force([_event(0), _event(10), _event(20)], BruteForceConfig(threshold=3, window_minutes=5))

    assert alerts == []
