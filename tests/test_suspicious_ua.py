from datetime import datetime

from analyzer.detectors.suspicious_ua import detect_suspicious_user_agents
from analyzer.models import LogEvent


def test_detects_suspicious_user_agent_case_insensitive():
    events = [
        LogEvent(
            timestamp=datetime(2026, 1, 14, 12, 0, 0),
            ip="192.0.2.10",
            action="http_request",
            user_agent="Nikto/2.5.0",
            path="/phpmyadmin",
        )
    ]

    alerts = detect_suspicious_user_agents(events, ["nikto"])

    assert len(alerts) == 1
    assert alerts[0].severity == "HIGH"


def test_deduplicates_same_ip_same_user_agent():
    events = [
        LogEvent(datetime(2026, 1, 14, 12, 0, 0), "192.0.2.10", "http_request", user_agent="sqlmap/1"),
        LogEvent(datetime(2026, 1, 14, 12, 0, 1), "192.0.2.10", "http_request", user_agent="sqlmap/1"),
    ]

    alerts = detect_suspicious_user_agents(events, ["sqlmap"])

    assert len(alerts) == 1
