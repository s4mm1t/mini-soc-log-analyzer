from analyzer.parsers.nginx import parse_nginx_line


def test_parse_combined_log_with_quoted_user_agent():
    event = parse_nginx_line(
        '192.0.2.10 - - [14/Jan/2026:12:00:00 +0000] "GET / HTTP/1.1" 200 512 "-" "Mozilla \\"quoted\\" UA"'
    )

    assert event is not None
    assert event.ip == "192.0.2.10"
    assert event.status_code == 200
    assert event.user_agent == 'Mozilla "quoted" UA'
    assert event.path == "/"


def test_parse_referrer_host():
    event = parse_nginx_line(
        '192.0.2.10 - - [14/Jan/2026:12:00:00 +0000] "GET / HTTP/1.1" 200 512 "https://evil.example.com/a" "Mozilla/5.0"'
    )

    assert event is not None
    assert event.host == "evil.example.com"
