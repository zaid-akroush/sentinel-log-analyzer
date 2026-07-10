"""Unsupervised anomaly scoring on top of the engineered window features.

Uses scikit-learn's IsolationForest: it isolates points via random
recursive splits, and points that isolate in fewer splits (shorter path
length) are scored as more anomalous. No labeled attack data is required,
which mirrors how this technique is used for real-world intrusion / fraud
detection where labeled attacks are scarce.
"""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime

import numpy as np
from sklearn.ensemble import IsolationForest

from .features import WindowFeatures


@dataclass
class AnomalyResult:
    ip: str
    window_start: datetime
    window_end: datetime
    score: float  # higher = more anomalous
    is_anomaly: bool


def score_anomalies(
    features: list[WindowFeatures],
    contamination: float = 0.15,
    random_state: int = 42,
) -> list[AnomalyResult]:
    if len(features) < 4:
        # Not enough windows to fit a meaningful model.
        return [
            AnomalyResult(f.ip, f.window_start, f.window_end, score=0.0, is_anomaly=False)
            for f in features
        ]

    matrix = np.array([f.values for f in features])
    model = IsolationForest(contamination=contamination, random_state=random_state)
    model.fit(matrix)

    raw_scores = model.decision_function(matrix)  # higher = more normal
    predictions = model.predict(matrix)  # -1 = anomaly, 1 = normal

    results = []
    for f, raw_score, pred in zip(features, raw_scores, predictions):
        results.append(
            AnomalyResult(
                ip=f.ip,
                window_start=f.window_start,
                window_end=f.window_end,
                score=round(float(-raw_score), 4),
                is_anomaly=bool(pred == -1),
            )
        )
    return results
