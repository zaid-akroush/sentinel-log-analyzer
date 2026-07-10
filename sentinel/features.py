"""Turn raw events into per-(IP, time-window) numeric feature vectors
suitable for the Isolation Forest model in ml_detector.py.
"""
from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass
from datetime import datetime, timedelta

from .parser import LogEvent

FEATURE_NAMES = [
    "failed_logins",
    "successful_logins",
    "distinct_ports",
    "distinct_users",
    "firewall_blocks",
    "hour_of_day",
    "events_per_minute",
]


@dataclass
class WindowFeatures:
    ip: str
    window_start: datetime
    window_end: datetime
    values: list[float]


def build_features(events: list[LogEvent], window_minutes: int = 10) -> list[WindowFeatures]:
    if not events:
        return []

    events = sorted(events, key=lambda e: e.timestamp)
    start = events[0].timestamp.replace(second=0, microsecond=0)
    end = events[-1].timestamp

    buckets: dict[tuple[str, datetime], list[LogEvent]] = defaultdict(list)
    window = timedelta(minutes=window_minutes)
    for e in events:
        bucket_index = int((e.timestamp - start) / window)
        bucket_start = start + bucket_index * window
        buckets[(e.ip, bucket_start)].append(e)

    features = []
    for (ip, bucket_start), bucket_events in buckets.items():
        bucket_end = bucket_start + window
        failed = sum(1 for e in bucket_events if e.source == "auth" and e.outcome == "failure")
        success = sum(1 for e in bucket_events if e.source == "auth" and e.outcome == "success")
        blocked = sum(1 for e in bucket_events if e.source == "firewall")
        ports = len({e.port for e in bucket_events})
        users = len({e.user for e in bucket_events if e.user})
        minutes_span = max(window_minutes, 1)
        rate = len(bucket_events) / minutes_span

        values = [
            float(failed),
            float(success),
            float(ports),
            float(users),
            float(blocked),
            float(bucket_start.hour),
            float(rate),
        ]
        features.append(
            WindowFeatures(ip=ip, window_start=bucket_start, window_end=bucket_end, values=values)
        )

    return features
