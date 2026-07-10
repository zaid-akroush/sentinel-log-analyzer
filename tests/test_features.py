from sentinel.features import FEATURE_NAMES, build_features
from sentinel.generator import generate_log
from sentinel.parser import parse_log


def test_build_features_shape():
    events = parse_log(generate_log(minutes=180, seed=7))
    features = build_features(events, window_minutes=10)
    assert len(features) > 0
    for f in features:
        assert len(f.values) == len(FEATURE_NAMES)


def test_build_features_empty_input():
    assert build_features([]) == []
