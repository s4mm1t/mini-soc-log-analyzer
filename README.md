# Mini SOC Log Analyzer

Defensive security CLI for parsing Linux auth logs and web access logs, detecting common blue-team signals, and producing readable Markdown or HTML reports.

## Preview

```text
$ python analyze.py --log samples/auth.log --type auth --output report.md

[+] Parsed 8 events
[!] MEDIUM    Brute force: 203.0.113.10 - 5 failed attempts in 10 min
[+] Report saved -> report.md

$ python analyze.py --log samples/nginx_access.log --type nginx --output report.html --format html

[+] Parsed 25 events
[!] HIGH      Suspicious UA: 198.51.100.23 - Nikto/2.5.0
[!] HIGH      IOC match: 203.0.113.66 (known bad IP)
[!] MEDIUM    Error flood: 198.51.100.50 - 20 HTTP 403/404 hits in 5 min
[+] Report saved -> report.html
```

## Features

- SSH auth parser for failed passwords, accepted logins, and invalid users.
- Nginx and Apache combined access log parser without naive `split()` parsing.
- Brute-force detector with sliding-window thresholds.
- Suspicious user-agent detector for tools such as Nikto, sqlmap, masscan, zgrab, curl, and python-requests.
- 403/404 flood detector.
- IOC matcher for bad IPs, CIDR ranges, and domains from YAML.
- Markdown and HTML reports with summary, alert table, and timeline.
- Synthetic logs and unit tests.

## Quick Start

```bash
python analyze.py --log samples/auth.log --type auth --output report.md
python analyze.py --log samples/nginx_access.log --type nginx --output report.html --format html
```

With dependencies installed:

```bash
python -m pip install -r requirements.txt
pytest
```

The tool also works without PyYAML for the included simple YAML files.

## Configuration

Thresholds and signatures live in `config.yaml`.

```yaml
brute_force:
  threshold: 5
  window_minutes: 10

error_flood:
  threshold: 20
  window_minutes: 5
```

IOCs live in `iocs.yaml`.

```yaml
bad_ips:
  - 203.0.113.66
  - 198.51.100.23/32
bad_domains:
  - evil.example.com
```

## Architecture

Parsers convert raw log lines into `LogEvent` objects. Detectors consume `LogEvent` objects and emit `Alert` objects. Reporters render the final `AnalysisResult`.

```text
raw logs -> parsers -> LogEvent[] -> detectors -> Alert[] -> reporters
```

This separation keeps detector logic independent from the original log format.
