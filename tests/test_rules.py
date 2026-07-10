from sentinel.generator import generate_log
from sentinel.parser import parse_log
from sentinel.rules import detect_brute_force, detect_off_hours, detect_port_scan


def _events():
    return parse_log(generate_log(minutes=180, seed=7))


def test_detect_brute_force_flags_injected_ip():
    findings = detect_brute_force(_events())
    ips = {f.ip for f in findings}
    assert "203.0.113.44" in ips


def test_detect_port_scan_flags_injected_ip():
    findings = detect_port_scan(_events())
    ips = {f.ip for f in findings}
    assert "198.51.100.9" in ips


def test_detect_off_hours_flags_injected_ip():
    findings = detect_off_hours(_events())
    ips = {f.ip for f in findings}
    assert "203.0.113.201" in ips


def test_no_false_positive_on_benign_ip():
    findings = detect_brute_force(_events())
    ips = {f.ip for f in findings}
    assert "10.0.1.10" not in ips
