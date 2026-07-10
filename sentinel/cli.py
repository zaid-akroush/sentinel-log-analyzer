"""Command-line entry point.

Examples
--------
    sentinel generate --out sample.log --minutes 180
    sentinel analyze --log sample.log --csv findings.csv
    sentinel demo
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

from .features import build_features
from .generator import write_log
from .ml_detector import score_anomalies
from .parser import parse_file
from .report import build_rows, print_report, write_csv
from .rules import run_all_rules


def _cmd_generate(args: argparse.Namespace) -> int:
    path = write_log(args.out, minutes=args.minutes, seed=args.seed)
    print(f"Wrote synthetic log ({args.minutes} min window) to {path}")
    return 0


def _cmd_analyze(args: argparse.Namespace) -> int:
    events = parse_file(args.log)
    if not events:
        print(f"No parseable events found in {args.log}", file=sys.stderr)
        return 1

    findings = run_all_rules(events)
    features = build_features(events, window_minutes=args.window)
    anomalies = score_anomalies(features)

    rows = build_rows(findings, anomalies)
    print_report(rows)

    if args.csv:
        out = write_csv(rows, args.csv)
        print(f"\nSaved CSV report to {out}")
    return 0


def _cmd_demo(args: argparse.Namespace) -> int:
    log_path = Path(args.out_dir) / "demo.log"
    csv_path = Path(args.out_dir) / "demo_findings.csv"
    write_log(log_path, minutes=args.minutes, seed=args.seed)

    events = parse_file(str(log_path))
    findings = run_all_rules(events)
    features = build_features(events, window_minutes=10)
    anomalies = score_anomalies(features)
    rows = build_rows(findings, anomalies)

    print(f"Generated {log_path} ({len(events)} events)\n")
    print_report(rows)
    write_csv(rows, csv_path)
    print(f"\nSaved CSV report to {csv_path}")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="sentinel", description="AI-assisted security log analyzer"
    )
    sub = parser.add_subparsers(dest="command", required=True)

    gen = sub.add_parser("generate", help="generate a synthetic log file")
    gen.add_argument("--out", default="sample.log", help="output log file path")
    gen.add_argument("--minutes", type=int, default=180, help="time window to simulate")
    gen.add_argument("--seed", type=int, default=7, help="random seed")
    gen.set_defaults(func=_cmd_generate)

    ana = sub.add_parser("analyze", help="run detectors over a log file")
    ana.add_argument("--log", required=True, help="path to a log file")
    ana.add_argument("--window", type=int, default=10, help="feature window size in minutes")
    ana.add_argument("--csv", default=None, help="optional path to write a CSV report")
    ana.set_defaults(func=_cmd_analyze)

    demo = sub.add_parser("demo", help="generate + analyze in one step")
    demo.add_argument("--out-dir", default=".", help="directory for generated artifacts")
    demo.add_argument("--minutes", type=int, default=180, help="time window to simulate")
    demo.add_argument("--seed", type=int, default=7, help="random seed")
    demo.set_defaults(func=_cmd_demo)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
