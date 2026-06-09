from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any


DEFAULT_SUSPICIOUS_UA = [
    "nikto",
    "sqlmap",
    "masscan",
    "zgrab",
    "python-requests",
    "go-http-client",
    "curl/",
    "curl-scan",
]


@dataclass(frozen=True)
class BruteForceConfig:
    threshold: int = 5
    window_minutes: int = 10
    critical_threshold: int = 100


@dataclass(frozen=True)
class ErrorFloodConfig:
    threshold: int = 20
    window_minutes: int = 5
    statuses: tuple[int, ...] = (403, 404)


@dataclass(frozen=True)
class AnalyzerConfig:
    brute_force: BruteForceConfig = field(default_factory=BruteForceConfig)
    error_flood: ErrorFloodConfig = field(default_factory=ErrorFloodConfig)
    suspicious_user_agents: list[str] = field(default_factory=lambda: list(DEFAULT_SUSPICIOUS_UA))
    iocs_path: str = "iocs.yaml"


def load_yaml_file(path: str | Path) -> dict[str, Any]:
    yaml_path = Path(path)
    if not yaml_path.exists():
        return {}

    text = yaml_path.read_text(encoding="utf-8")
    try:
        import yaml  # type: ignore

        loaded = yaml.safe_load(text)
        return loaded if isinstance(loaded, dict) else {}
    except ModuleNotFoundError:
        return _parse_minimal_yaml(text)


def _parse_minimal_yaml(text: str) -> dict[str, Any]:
    data: dict[str, Any] = {}
    stack: list[tuple[int, dict[str, Any] | list[Any]]] = [(-1, data)]

    for raw_line in text.splitlines():
        line = raw_line.split("#", 1)[0].rstrip()
        if not line.strip():
            continue

        indent = len(line) - len(line.lstrip(" "))
        stripped = line.strip()
        while stack and indent <= stack[-1][0]:
            stack.pop()
        parent = stack[-1][1]

        if stripped.startswith("- "):
            if isinstance(parent, list):
                parent.append(_coerce_scalar(stripped[2:].strip()))
            continue

        if ":" not in stripped or not isinstance(parent, dict):
            continue

        key, value = stripped.split(":", 1)
        key = key.strip()
        value = value.strip()
        if value == "":
            next_container: dict[str, Any] | list[Any] = []
            parent[key] = next_container
            stack.append((indent, next_container))
        else:
            parent[key] = _coerce_scalar(value)

    return data


def _coerce_scalar(value: str) -> Any:
    if value.lower() in {"true", "false"}:
        return value.lower() == "true"
    try:
        return int(value)
    except ValueError:
        return value.strip("'\"")


def load_config(path: str | Path | None = None) -> AnalyzerConfig:
    if path is None:
        data: dict[str, Any] = {}
    else:
        data = load_yaml_file(path)

    brute_data = data.get("brute_force", {}) if isinstance(data.get("brute_force", {}), dict) else {}
    flood_data = data.get("error_flood", {}) if isinstance(data.get("error_flood", {}), dict) else {}

    statuses = flood_data.get("statuses", (403, 404))
    if isinstance(statuses, list):
        statuses_tuple = tuple(int(status) for status in statuses)
    else:
        statuses_tuple = (403, 404)

    uas = data.get("suspicious_user_agents", DEFAULT_SUSPICIOUS_UA)
    if not isinstance(uas, list):
        uas = DEFAULT_SUSPICIOUS_UA

    return AnalyzerConfig(
        brute_force=BruteForceConfig(
            threshold=int(brute_data.get("threshold", 5)),
            window_minutes=int(brute_data.get("window_minutes", 10)),
            critical_threshold=int(brute_data.get("critical_threshold", 100)),
        ),
        error_flood=ErrorFloodConfig(
            threshold=int(flood_data.get("threshold", 20)),
            window_minutes=int(flood_data.get("window_minutes", 5)),
            statuses=statuses_tuple,
        ),
        suspicious_user_agents=[str(item) for item in uas],
        iocs_path=str(data.get("iocs_path", "iocs.yaml")),
    )
