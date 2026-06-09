from datetime import datetime

from analyzer.detectors.ioc_matcher import detect_iocs, load_iocs
from analyzer.models import LogEvent


def test_detects_bad_ip_cidr(tmp_path):
    ioc_path = tmp_path / "iocs.yaml"
    ioc_path.write_text("bad_ips:\n  - 198.51.100.0/24\nbad_domains:\n  - evil.example.com\n", encoding="utf-8")
    events = [LogEvent(datetime(2026, 1, 14, 12, 0, 0), "198.51.100.42", "http_request")]

    alerts = detect_iocs(events, load_iocs(ioc_path))

    assert len(alerts) == 1
    assert alerts[0].details["matched_on"] == ["source_ip"]


def test_detects_bad_referrer_domain(tmp_path):
    ioc_path = tmp_path / "iocs.yaml"
    ioc_path.write_text("bad_ips: []\nbad_domains:\n  - evil.example.com\n", encoding="utf-8")
    events = [
        LogEvent(
            datetime(2026, 1, 14, 12, 0, 0),
            "192.0.2.42",
            "http_request",
            referrer="https://track.evil.example.com/a",
            host="track.evil.example.com",
        )
    ]

    alerts = detect_iocs(events, load_iocs(ioc_path))

    assert len(alerts) == 1
    assert alerts[0].details["domains"] == ["track.evil.example.com"]
