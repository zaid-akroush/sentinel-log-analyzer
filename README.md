# Sentinel — AI-Assisted Security Log Analyzer

[![CI](https://github.com/zaid-akroush/sentinel-log-analyzer/actions/workflows/ci.yml/badge.svg)](https://github.com/zaid-akroush/sentinel-log-analyzer/actions/workflows/ci.yml)
![Python](https://img.shields.io/badge/python-3.10%2B-blue)
![License](https://img.shields.io/badge/license-MIT-green)

A small command-line tool that analyzes SSH authentication and firewall
logs for suspicious activity using two complementary techniques:

1. **Rule-based heuristics** — sliding-window detectors for brute-force
   login attempts, port scans, and off-hours access, the same style of
   logic used by tools like fail2ban.
2. **Unsupervised anomaly detection** — an Isolation Forest model
   (`scikit-learn`) trained on engineered traffic features, so it can
   flag unusual behavior that doesn't match a hand-written rule.

The project doubles as a practical exercise in the anomaly-detection and
applied-AI concepts from NVIDIA's *Applications of AI for Anomaly
Detection* and *Fundamentals of Deep Learning* courses, applied to a
cybersecurity use case.

## Why both approaches?

Rules are precise but brittle — they only catch what they were written
to catch. The Isolation Forest has no notion of "brute force" or "port
scan"; it just learns what normal traffic density and diversity looks
like per time window and flags points that isolate faster than the rest
of the data (i.e. numerically unusual). Running both side by side means
known attack patterns are caught deterministically, while genuinely novel
behavior still has a chance of surfacing.

## Architecture

```
sentinel/
├── generator.py     synthetic log generator (benign traffic + injected attacks)
├── parser.py        regex-based log line -> LogEvent parsing
├── rules.py         brute-force / port-scan / off-hours detectors
├── features.py       per-IP, per-time-window feature extraction
├── ml_detector.py    Isolation Forest anomaly scoring
├── report.py        merges rule + ML findings, console + CSV output
└── cli.py           `sentinel generate|analyze|demo`
```

## Installation

```bash
git clone https://github.com/zaid-akroush/sentinel-log-analyzer.git
cd sentinel-log-analyzer
pip install -e ".[dev]"
```

## Usage

Generate a synthetic log (or point `analyze` at your own auth.log /
firewall log, as long as lines match the formats in `parser.py`):

```bash
sentinel generate --out sample.log --minutes 180
sentinel analyze --log sample.log --csv findings.csv
```

Or do both in one step:

```bash
sentinel demo --out-dir sample_data
```

Sample output (see `sample_data/demo.log` and `sample_data/demo_findings.csv`
for a full example already committed to this repo):

```
IP              METHOD              KIND              SEV     DETAIL
--------------------------------------------------------------------
203.0.113.44    rule                brute_force       high    5 failed SSH logins within 60s
203.0.113.44    ml_isolation_forest anomalous_window  high    anomaly score 0.3064
198.51.100.9    rule                port_scan         high    15 distinct ports probed within 30s
198.51.100.9    ml_isolation_forest anomalous_window  high    anomaly score 0.3246
203.0.113.201   rule                off_hours_login   medium  successful login at 03:17 local

14 finding(s) total.
```

Both injected attack IPs (`203.0.113.44` brute force, `198.51.100.9` port
scan) are caught by *both* the rules and the ML model, which is what you'd
want from a defense-in-depth design. The Isolation Forest also flags a few
benign windows at its default contamination setting (`0.15`) — a real
deployment would tune that threshold against a labeled validation set.

## Testing

```bash
pytest -q
```

14 tests cover the generator, parser, each rule detector, feature
extraction, and an end-to-end CLI smoke test. CI runs the suite on Python
3.10–3.12 via GitHub Actions (`.github/workflows/ci.yml`).

## Limitations & next steps

- Log formats are limited to the two synthetic formats in `parser.py`;
  a real deployment would need parsers per log source (syslog, nginx,
  cloud provider audit logs, etc).
- The Isolation Forest is fit fresh on every run rather than persisted;
  a production version would train once on historical baseline traffic
  and score new windows against it.
- No alerting/integration layer (email, Slack, SIEM) — output is
  console + CSV only, by design, to keep this a focused portfolio piece.

## License

MIT — see [LICENSE](LICENSE).
