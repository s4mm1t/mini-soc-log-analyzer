from __future__ import annotations

import html

from analyzer.models import AnalysisResult
from analyzer.reporters.markdown import render_markdown_report


def render_html_report(result: AnalysisResult) -> str:
    alert_rows = "\n".join(
        "<tr>"
        f"<td>{html.escape(alert.severity)}</td>"
        f"<td>{html.escape(alert.type)}</td>"
        f"<td>{html.escape(alert.ip)}</td>"
        f"<td>{alert.count}</td>"
        f"<td>{html.escape(alert.first_seen.isoformat(sep=' '))}</td>"
        f"<td>{html.escape(alert.last_seen.isoformat(sep=' '))}</td>"
        f"<td>{html.escape(str(alert.details))}</td>"
        "</tr>"
        for alert in result.alerts
    )
    if not alert_rows:
        alert_rows = '<tr><td colspan="7">No alerts.</td></tr>'

    markdown = html.escape(render_markdown_report(result))
    return f"""<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>Mini SOC Log Analyzer Report</title>
  <style>
    body {{ font-family: system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif; margin: 32px; color: #17202a; }}
    h1, h2 {{ margin-bottom: 0.4rem; }}
    .summary {{ display: flex; gap: 16px; flex-wrap: wrap; margin: 20px 0; }}
    .metric {{ border: 1px solid #d8dee4; border-radius: 8px; padding: 12px 16px; min-width: 150px; }}
    .metric strong {{ display: block; font-size: 1.8rem; }}
    table {{ border-collapse: collapse; width: 100%; margin-top: 12px; }}
    th, td {{ border: 1px solid #d8dee4; padding: 8px 10px; text-align: left; vertical-align: top; }}
    th {{ background: #f6f8fa; cursor: pointer; }}
    .HIGH, .CRITICAL {{ font-weight: 700; color: #a40e26; }}
    .MEDIUM {{ font-weight: 700; color: #9a6700; }}
    details {{ margin-top: 32px; }}
    pre {{ white-space: pre-wrap; background: #f6f8fa; border: 1px solid #d8dee4; padding: 16px; border-radius: 8px; }}
  </style>
</head>
<body>
  <h1>Mini SOC Log Analyzer Report</h1>
  <section class="summary">
    <div class="metric"><span>Total events</span><strong>{len(result.events)}</strong></div>
    <div class="metric"><span>Total alerts</span><strong>{len(result.alerts)}</strong></div>
    <div class="metric"><span>Unique IPs</span><strong>{len({event.ip for event in result.events if event.ip})}</strong></div>
  </section>
  <h2>Alerts</h2>
  <table id="alerts">
    <thead>
      <tr>
        <th>Severity</th><th>Type</th><th>IP</th><th>Count</th><th>First seen</th><th>Last seen</th><th>Details</th>
      </tr>
    </thead>
    <tbody>{alert_rows}</tbody>
  </table>
  <details>
    <summary>Markdown source</summary>
    <pre>{markdown}</pre>
  </details>
  <script>
    document.querySelectorAll("th").forEach((th, index) => {{
      th.addEventListener("click", () => {{
        const table = th.closest("table");
        const rows = Array.from(table.querySelectorAll("tbody tr"));
        rows.sort((a, b) => a.children[index].innerText.localeCompare(b.children[index].innerText));
        rows.forEach(row => table.querySelector("tbody").appendChild(row));
      }});
    }});
  </script>
</body>
</html>
"""
