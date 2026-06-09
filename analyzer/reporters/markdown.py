from __future__ import annotations

from collections import Counter

from analyzer.models import Alert, AnalysisResult, LogEvent


def render_markdown_report(result: AnalysisResult) -> str:
    lines = [
        "# Mini SOC Log Analyzer Report",
        "",
        "## Summary",
        "",
        f"- Total events: {len(result.events)}",
        f"- Total alerts: {len(result.alerts)}",
        f"- Unique source IPs: {len({event.ip for event in result.events if event.ip})}",
        "",
        "## Top Source IPs",
        "",
        _table(["IP", "Events"], [(ip, str(count)) for ip, count in _top_ips(result.events)]),
        "",
        "## Alerts",
        "",
        _alerts_table(result.alerts),
        "",
        "## Timeline",
        "",
        _timeline_table(result.alerts),
        "",
    ]
    return "\n".join(lines)


def _top_ips(events: list[LogEvent]) -> list[tuple[str, int]]:
    return Counter(event.ip for event in events if event.ip).most_common(5)


def _alerts_table(alerts: list[Alert]) -> str:
    rows = [
        (
            alert.severity,
            alert.type,
            alert.ip,
            str(alert.count),
            alert.first_seen.isoformat(sep=" "),
            alert.last_seen.isoformat(sep=" "),
            _details(alert),
        )
        for alert in alerts
    ]
    return _table(["Severity", "Type", "IP", "Count", "First seen", "Last seen", "Details"], rows)


def _timeline_table(alerts: list[Alert]) -> str:
    rows = [
        (alert.first_seen.isoformat(sep=" "), alert.ip, alert.type, alert.severity)
        for alert in sorted(alerts, key=lambda item: item.first_seen)
    ]
    return _table(["Time", "IP", "Type", "Severity"], rows)


def _table(headers: list[str], rows: list[tuple[str, ...]]) -> str:
    if not rows:
        return "_No data._"
    header = "| " + " | ".join(headers) + " |"
    separator = "| " + " | ".join("---" for _ in headers) + " |"
    body = ["| " + " | ".join(_escape_cell(str(cell)) for cell in row) + " |" for row in rows]
    return "\n".join([header, separator, *body])


def _escape_cell(value: str) -> str:
    return value.replace("|", "\\|").replace("\n", " ")


def _details(alert: Alert) -> str:
    parts = []
    for key, value in alert.details.items():
        parts.append(f"{key}={value}")
    return "; ".join(parts)
