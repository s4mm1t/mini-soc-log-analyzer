from __future__ import annotations

import re
from datetime import datetime
from typing import Iterable

from analyzer.models import LogEvent


COMBINED_LOG_RE = re.compile(
    r'^(?P<ip>\S+)\s+\S+\s+\S+\s+\[(?P<ts>[^\]]+)\]\s+'
    r'"(?P<method>[A-Z]+)\s+(?P<path>\S+)\s+(?P<protocol>[^"]+)"\s+'
    r'(?P<status>\d{3})\s+(?P<bytes>\S+)\s+'
    r'"(?P<referrer>(?:\\.|[^"\\])*)"\s+'
    r'"(?P<ua>(?:\\.|[^"\\])*)"(?:\s+(?P<extra>.*))?$'
)


def parse_nginx_line(line: str) -> LogEvent | None:
    match = COMBINED_LOG_RE.match(line.rstrip("\n"))
    if not match:
        return None

    timestamp = datetime.strptime(match.group("ts").split()[0], "%d/%b/%Y:%H:%M:%S")
    bytes_value = match.group("bytes")
    return LogEvent(
        timestamp=timestamp,
        ip=match.group("ip"),
        action="http_request",
        status_code=int(match.group("status")),
        bytes_sent=int(bytes_value) if bytes_value.isdigit() else 0,
        user_agent=_unescape_quoted(match.group("ua")),
        method=match.group("method"),
        path=match.group("path"),
        referrer=_unescape_quoted(match.group("referrer")),
        host=_extract_host(match.group("referrer")),
        raw_line=line.rstrip("\n"),
    )


def parse_nginx_lines(lines: Iterable[str]) -> list[LogEvent]:
    return [event for line in lines if (event := parse_nginx_line(line)) is not None]


def _unescape_quoted(value: str) -> str:
    return value.replace(r"\"", '"')


def _extract_host(referrer: str) -> str:
    if referrer in {"", "-"}:
        return ""
    try:
        from urllib.parse import urlparse

        return urlparse(referrer).hostname or ""
    except ValueError:
        return ""
