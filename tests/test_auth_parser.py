from analyzer.parsers.auth_log import parse_auth_line


def test_parse_failed_password():
    event = parse_auth_line(
        "Jan 14 12:34:56 host sshd[1]: Failed password for root from 203.0.113.10 port 2222 ssh2",
        year=2026,
    )

    assert event is not None
    assert event.action == "ssh_failed"
    assert event.user == "root"
    assert event.ip == "203.0.113.10"
    assert event.timestamp.year == 2026


def test_parse_accepted_publickey():
    event = parse_auth_line(
        "Jan 14 12:34:56 host sshd[1]: Accepted publickey for deploy from 203.0.113.10 port 2222 ssh2",
        year=2026,
    )

    assert event is not None
    assert event.action == "ssh_accepted"
    assert event.user == "deploy"
