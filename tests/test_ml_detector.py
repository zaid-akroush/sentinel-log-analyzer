from sentinel.features import build_features
from sentinel.generator import generate_log
from sentinel.ml_detector import score_anomalies
from sentinel.parser import parse_log


def test_score_anomalies_flags_injected_attacks():
    events = parse_log(generate_log(minutes=180, seed=7))
    features = build_features(events, window_minutes=10)
    results = score_anomalies(features)

    anomalous_ips = {r.ip for r in results if r.is_anomaly}
    # At least one of the injected attack IPs should stand out from
    # benign background traffic.
    assert anomalous_ips & {"203.0.113.44", "198.51.100.9", "203.0.113.201"}


def test_score_anomalies_handles_small_input():
    results = score_anomalies([])
    assert results == []
