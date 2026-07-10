"""Classic rule-based intrusion heuristics over parsed LogEvents.

Each detector operates on a sliding time window per source IP -- the same
approach used by real IDS tools like fail2ban, just simplified for a
portfolio-scale project.
"""
from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass, field
from datetime import datetime

from .parser import LogEvent


@dataclass
class Finding:
    ip: str
    kind: str
    detail: str
    window_start: datetime
    window_end: datetime
    severity: str = "medium"


def _group_by_ip(events: list[LogEvent]) -> dict[str, list[LogEvent]]:
    groups: dict[str, list[LogEvent]] = defaultdict(list)
    for e in events:
        groups[e.ip].append(e)
    for ip in groups:
        groups[ip].sort(key=lambda e: e.timestamp)
    return groups


def detect_brute_force(
    events: list[LogEvent], window_seconds: int = 60, threshold: int = 5
) -> list[Finding]:
    findings = []
    for ip, ip_events in _group_by_ip(events).items():
        fails = [e for e in ip_events if e.source == "auth" and e.outcome == "failure"]
        i = 0
        for j in range(len(fails)):
            while (fails[j].timestamp - fails[i].timestamp).total_seconds() > window_seconds:
                i += 1
            count = j - i + 1
            if count >= threshold:
                findings.append(
                    Finding(
                        ip=ip,
                        kind="brute_force",
                        detail=f"{count} failed SSH logins within {window_seconds}s",
                        window_start=fails[i].timestamp,
                        window_end=fails[j].timestamp,
                        severity="high",
                    )
                )
                break
    return findings


def detect_port_scan(
    events: list[LogEvent], window_seconds: int = 30, threshold: int = 15
) -> list[Finding]:
    findings = []
    for ip, ip_events in _group_by_ip(events).items():
        fw = [e for e in ip_events if e.source == "firewall"]
        i = 0
        for j in range(len(fw)):
            while (fw[j].timestamp - fw[i].timestamp).total_seconds() > window_seconds:
                i += 1
            distinct_ports = {e.port for e in fw[i : j + 1]}
            if len(distinct_ports) >= threshold:
                findings.append(
                    Finding(
                        ip=ip,
                        kind="port_scan",
                        detail=f"{len(distinct_ports)} distinct ports probed within {window_seconds}s",
                        window_start=fw[i].timestamp,
                        window_end=fw[j].timestamp,
                        severity="high",
                    )
                )
                break
    return findings


def detect_off_hours(
    events: list[LogEvent], start_hour: int = 0, end_hour: int = 5
) -> list[Finding]:
    findings = []
    for e in events:
        if e.source == "auth" and e.outcome == "success" and start_hour <= e.timestamp.hour < end_hour:
            findings.append(
                Finding(
                    ip=e.ip,
                    kind="off_hours_login",
                    detail=f"successful login at {e.timestamp.strftime('%H:%M')} local",
                    window_start=e.timestamp,
                    window_end=e.timestamp,
                    severity="medium",
                )
            )
    return findings


def run_all_rules(events: list[LogEvent]) -> list[Finding]:
    return (
        detect_brute_force(events)
        + detect_port_scan(events)
        + detect_off_hours(events)
    )
