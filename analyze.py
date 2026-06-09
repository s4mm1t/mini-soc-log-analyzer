from __future__ import annotations

import argparse
from pathlib import Path

from analyzer.config import AnalyzerConfig, load_config
from analyzer.detectors import (
    detect_brute_force,
    detect_error_flood,
    detect_iocs,
    detect_suspicious_user_agents,
    load_iocs,
)
from analyzer.models import AnalysisResult, LogEvent
from analyzer.parsers import parse_apache_lines, parse_auth_lines, parse_nginx_lines
from analyzer.reporters import render_html_report, render_markdown_report


def main() -> int:
    args = _parse_args()
    config = load_config(args.config)
    log_path = Path(args.log)

    events = parse_log(log_path, args.type)
    result = analyze_events(events, config, Path(args.config).parent if args.config else Path.cwd())
    report = render_report(result, args.format, args.output)

    output_path = Path(args.output)
    output_path.write_text(report, encoding="utf-8")
    print(f"Wrote {len(result.alerts)} alerts from {len(result.events)} events to {output_path}")
    return 0


def parse_log(path: Path, log_type: str = "auto") -> list[LogEvent]:
    text = path.read_text(encoding="utf-8", errors="replace").splitlines()
    chosen_type = infer_log_type(path, text) if log_type == "auto" else log_type

    if chosen_type == "auth":
        return parse_auth_lines(text)
    if chosen_type == "nginx":
        return parse_nginx_lines(text)
    if chosen_type == "apache":
        return parse_apache_lines(text)
    raise ValueError(f"Unsupported log type: {chosen_type}")


def infer_log_type(path: Path, lines: list[str]) -> str:
    name = path.name.lower()
    if "auth" in name or "secure" in name:
        return "auth"
    if "apache" in name:
        return "apache"
    if "nginx" in name or "access" in name:
        return "nginx"

    sample = "\n".join(lines[:10]).lower()
    if "sshd" in sample:
        return "auth"
    if '"get ' in sample or '"post ' in sample:
        return "nginx"
    return "auth"


def analyze_events(events: list[LogEvent], config: AnalyzerConfig, config_dir: Path | None = None) -> AnalysisResult:
    ioc_path = Path(config.iocs_path)
    if not ioc_path.is_absolute() and config_dir is not None:
        ioc_path = config_dir / ioc_path

    alerts = []
    alerts.extend(detect_brute_force(events, config.brute_force))
    alerts.extend(detect_suspicious_user_agents(events, config.suspicious_user_agents))
    alerts.extend(detect_error_flood(events, config.error_flood))
    if ioc_path.exists():
        alerts.extend(detect_iocs(events, load_iocs(ioc_path)))

    alerts.sort(key=lambda item: (item.first_seen, item.severity, item.type))
    return AnalysisResult(
        events=events,
        alerts=alerts,
        stats={
            "log_events": len(events),
            "alert_count": len(alerts),
        },
    )


def render_report(result: AnalysisResult, report_format: str, output: str) -> str:
    chosen_format = report_format
    if chosen_format == "auto":
        chosen_format = "html" if output.lower().endswith(".html") else "md"
    if chosen_format == "html":
        return render_html_report(result)
    return render_markdown_report(result)


def _parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Analyze defensive security logs and render attack reports.")
    parser.add_argument("--log", required=True, help="Path to auth, nginx, or apache log file.")
    parser.add_argument("--type", choices=["auto", "auth", "nginx", "apache"], default="auto")
    parser.add_argument("--output", required=True, help="Report output path, for example report.md or report.html.")
    parser.add_argument("--format", choices=["auto", "md", "html"], default="auto")
    parser.add_argument("--config", default="config.yaml", help="Analyzer config YAML path.")
    return parser.parse_args()


if __name__ == "__main__":
    raise SystemExit(main())
