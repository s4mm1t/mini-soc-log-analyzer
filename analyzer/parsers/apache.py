from __future__ import annotations

from typing import Iterable

from analyzer.models import LogEvent
from analyzer.parsers.nginx import parse_nginx_line


def parse_apache_line(line: str) -> LogEvent | None:
    return parse_nginx_line(line)


def parse_apache_lines(lines: Iterable[str]) -> list[LogEvent]:
    return [event for line in lines if (event := parse_apache_line(line)) is not None]
