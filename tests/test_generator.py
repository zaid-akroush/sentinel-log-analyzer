from sentinel.generator import generate_log


def test_generate_log_contains_injected_attacks():
    lines = generate_log(minutes=180, seed=7)
    assert len(lines) > 50

    brute_force_ip = "203.0.113.44"
    fail_count = sum(1 for ln in lines if brute_force_ip in ln and "Failed password" in ln)
    assert fail_count >= 12

    scan_ip = "198.51.100.9"
    scan_count = sum(1 for ln in lines if scan_ip in ln and "UFW BLOCK" in ln)
    assert scan_count >= 20


def test_generate_log_is_time_ordered():
    lines = generate_log(minutes=60, seed=1)
    timestamps = [ln.split(" ", 1)[0] for ln in lines]
    assert timestamps == sorted(timestamps)
