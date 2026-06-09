from analyze import analyze_events, parse_log
from analyzer.config import load_config


def test_parse_sample_auth_log():
    events = parse_log(__import__("pathlib").Path("samples/auth.log"), "auth")

    assert any(event.action == "ssh_failed" for event in events)
    assert any(event.action == "ssh_accepted" for event in events)


def test_analyze_sample_nginx_log():
    events = parse_log(__import__("pathlib").Path("samples/nginx_access.log"), "nginx")
    result = analyze_events(events, load_config("config.yaml"), __import__("pathlib").Path("."))

    alert_types = {alert.type for alert in result.alerts}
    assert {"suspicious_ua", "error_flood", "ioc_match"}.issubset(alert_types)
