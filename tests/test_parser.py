from sentinel.parser import parse_line


def test_parse_auth_failure_line():
    line = "2026-07-09T06:01:00Z prod-web01 sshd[1234]: Failed password for root from 203.0.113.44 port 51322 ssh2"
    event = parse_line(line)
    assert event is not None
    assert event.source == "auth"
    assert event.outcome == "failure"
    assert event.ip == "203.0.113.44"
    assert event.user == "root"
    assert event.port == 51322


def test_parse_firewall_block_line():
    line = "2026-07-09T06:05:00Z prod-web01 kernel: [UFW BLOCK] IN=eth0 OUT= SRC=198.51.100.9 DST=10.0.0.5 LEN=40 PROTO=TCP DPT=8080"
    event = parse_line(line)
    assert event is not None
    assert event.source == "firewall"
    assert event.ip == "198.51.100.9"
    assert event.port == 8080


def test_parse_line_ignores_garbage():
    assert parse_line("not a real log line") is None
    assert parse_line("") is None
