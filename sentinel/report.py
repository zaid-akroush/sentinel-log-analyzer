"""Combine rule-based findings and ML anomaly scores into one report."""
from __future__ import annotations

import csv
from pathlib import Path

from .ml_detector import AnomalyResult
from .rules import Finding


def build_rows(findings: list[Finding], anomalies: list[AnomalyResult]) -> list[dict]:
    rows = []
    for f in findings:
        rows.append(
            {
                "ip": f.ip,
                "method": "rule",
                "kind": f.kind,
                "detail": f.detail,
                "severity": f.severity,
                "window_start": f.window_start.isoformat(),
                "window_end": f.window_end.isoformat(),
                "score": "",
            }
        )
    for a in anomalies:
        if a.is_anomaly:
            rows.append(
                {
                    "ip": a.ip,
                    "method": "ml_isolation_forest",
                    "kind": "anomalous_window",
                    "detail": f"anomaly score {a.score}",
                    "severity": "medium" if a.score < 0.2 else "high",
                    "window_start": a.window_start.isoformat(),
                    "window_end": a.window_end.isoformat(),
                    "score": a.score,
                }
            )
    rows.sort(key=lambda r: r["window_start"])
    return rows


def print_report(rows: list[dict]) -> None:
    if not rows:
        print("No findings. Traffic looks clean.")
        return

    header = f"{'IP':<16}{'METHOD':<20}{'KIND':<18}{'SEV':<8}DETAIL"
    print(header)
    print("-" * len(header))
    for r in rows:
        print(f"{r['ip']:<16}{r['method']:<20}{r['kind']:<18}{r['severity']:<8}{r['detail']}")
    print(f"\n{len(rows)} finding(s) total.")


def write_csv(rows: list[dict], path: str | Path) -> Path:
    path = Path(path)
    fieldnames = ["ip", "method", "kind", "detail", "severity", "window_start", "window_end", "score"]
    with open(path, "w", newline="", encoding="utf-8") as fh:
        writer = csv.DictWriter(fh, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(rows)
    return path
