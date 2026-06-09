from datetime import datetime, timedelta

from analyzer.config import ErrorFloodConfig
from analyzer.detectors.error_flood import detect_error_flood
from analyzer.models import LogEvent


def _event(second: int, status_code: int = 404) -> LogEvent:
    return LogEvent(
        timestamp=datetime(2026, 1, 14, 12, 0, 0) + timedelta(seconds=second),
        ip="198.51.100.50",
        action="http_request",
        status_code=status_code,
        path=f"/missing-{second}",
    )


def test_error_flood_alerts_on_404_and_403():
    events = [_event(0, 404), _event(5, 403), _event(10, 404)]

    alerts = detect_error_flood(events, ErrorFloodConfig(threshold=3, window_minutes=1, statuses=(403, 404)))

    assert len(alerts) == 1
    assert alerts[0].type == "error_flood"


def test_error_flood_ignores_success_statuses():
    events = [_event(0, 404), _event(5, 200), _event(10, 404)]

    alerts = detect_error_flood(events, ErrorFloodConfig(threshold=3, window_minutes=1, statuses=(403, 404)))

    assert alerts == []
