from __future__ import annotations

import re
from datetime import datetime
from typing import Iterable

from analyzer.models import LogEvent


SYSLOG_PREFIX_RE = re.compile(r"^(?P<ts>[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+")
FAILED_RE = re.compile(
    r"Failed password for (?:invalid user )?(?P<user>\S+) from (?P<ip>\d{1,3}(?:\.\d{1,3}){3}) port (?P<port>\d+)"
)
ACCEPTED_RE = re.compile(
    r"Accepted (?P<method>\S+) for (?P<user>\S+) from (?P<ip>\d{1,3}(?:\.\d{1,3}){3}) port (?P<port>\d+)"
)
INVALID_RE = re.compile(r"Invalid user (?P<user>\S+) from (?P<ip>\d{1,3}(?:\.\d{1,3}){3})")


def parse_auth_line(line: str, year: int | None = None) -> LogEvent | None:
    timestamp = _parse_syslog_timestamp(line, year)
    if timestamp is None:
        return None

    failed = FAILED_RE.search(line)
    if failed:
        return LogEvent(
            timestamp=timestamp,
            ip=failed.group("ip"),
            user=failed.group("user"),
            action="ssh_failed",
            raw_line=line.rstrip("\n"),
        )

    accepted = ACCEPTED_RE.search(line)
    if accepted:
        return LogEvent(
            timestamp=timestamp,
            ip=accepted.group("ip"),
            user=accepted.group("user"),
            action="ssh_accepted",
            raw_line=line.rstrip("\n"),
        )

    invalid = INVALID_RE.search(line)
    if invalid:
        return LogEvent(
            timestamp=timestamp,
            ip=invalid.group("ip"),
            user=invalid.group("user"),
            action="ssh_invalid_user",
            raw_line=line.rstrip("\n"),
        )

    return None


def parse_auth_lines(lines: Iterable[str], year: int | None = None) -> list[LogEvent]:
    return [event for line in lines if (event := parse_auth_line(line, year)) is not None]


def _parse_syslog_timestamp(line: str, year: int | None) -> datetime | None:
    match = SYSLOG_PREFIX_RE.match(line)
    if not match:
        return None

    chosen_year = year if year is not None else datetime.now().year
    return datetime.strptime(f"{chosen_year} {match.group('ts')}", "%Y %b %d %H:%M:%S")
