"""Synthetic security log generator.

Produces a mixed stream of SSH authentication log lines and firewall
(UFW-style) log lines that mimics a small server over a configurable
time window, with a few realistic attack patterns injected on top of
benign background traffic:

* brute force   -- one source IP hammers SSH with failed logins
* port scan     -- one source IP probes many distinct destination ports
* off-hours hit -- a successful login at an unusual hour
"""
from __future__ import annotations

import random
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path

HOST = "prod-web01"
USERS = ["deploy", "www-data", "ubuntu", "backup", "admin", "root"]
BENIGN_IPS = [f"10.0.{i}.{j}" for i in range(1, 4) for j in (10, 20, 30)]


@dataclass
class Attack:
    kind: str
    source_ip: str
    start: datetime


def _fmt(ts: datetime) -> str:
    return ts.strftime("%Y-%m-%dT%H:%M:%SZ")


def _benign_auth_lines(start: datetime, minutes: int, rng: random.Random) -> list[str]:
    lines = []
    t = start
    end = start + timedelta(minutes=minutes)
    while t < end:
        t += timedelta(seconds=rng.randint(20, 240))
        if t >= end:
            break
        ip = rng.choice(BENIGN_IPS)
        user = rng.choice(USERS)
        port = rng.randint(1024, 65000)
        pid = rng.randint(1000, 9999)
        outcome = "Accepted password" if rng.random() > 0.05 else "Failed password"
        lines.append(
            f"{_fmt(t)} {HOST} sshd[{pid}]: {outcome} for {user} from {ip} port {port} ssh2"
        )
    return lines


def _brute_force_lines(attack: Attack, rng: random.Random) -> list[str]:
    lines = []
    t = attack.start
    for _ in range(rng.randint(12, 25)):
        t += timedelta(seconds=rng.uniform(0.5, 3.5))
        user = rng.choice(["root", "admin", "administrator", "test", "oracle"])
        port = rng.randint(1024, 65000)
        pid = rng.randint(1000, 9999)
        lines.append(
            f"{_fmt(t)} {HOST} sshd[{pid}]: Failed password for {user} "
            f"from {attack.source_ip} port {port} ssh2"
        )
    return lines


def _port_scan_lines(attack: Attack, rng: random.Random) -> list[str]:
    lines = []
    t = attack.start
    ports = rng.sample(range(1, 65000), k=rng.randint(20, 40))
    for dpt in ports:
        t += timedelta(seconds=rng.uniform(0.1, 1.2))
        lines.append(
            f"{_fmt(t)} {HOST} kernel: [UFW BLOCK] IN=eth0 OUT= "
            f"SRC={attack.source_ip} DST=10.0.0.5 LEN=40 PROTO=TCP DPT={dpt}"
        )
    return lines


def _off_hours_line(attack: Attack, rng: random.Random) -> str:
    pid = rng.randint(1000, 9999)
    port = rng.randint(1024, 65000)
    return (
        f"{_fmt(attack.start)} {HOST} sshd[{pid}]: Accepted password for root "
        f"from {attack.source_ip} port {port} ssh2"
    )


def generate_log(
    minutes: int = 180,
    seed: int | None = 7,
    start: datetime | None = None,
) -> list[str]:
    """Return a time-ordered list of synthetic log lines with attacks injected."""
    rng = random.Random(seed)
    start = start or datetime(2026, 7, 9, 6, 0, 0, tzinfo=timezone.utc)

    lines = _benign_auth_lines(start, minutes, rng)

    attacks = [
        Attack("brute_force", "203.0.113.44", start + timedelta(minutes=minutes * 0.3)),
        Attack("port_scan", "198.51.100.9", start + timedelta(minutes=minutes * 0.55)),
        Attack(
            "off_hours",
            "203.0.113.201",
            (start + timedelta(minutes=minutes * 0.8)).replace(hour=3, minute=17, second=0),
        ),
    ]
    for attack in attacks:
        if attack.kind == "brute_force":
            lines += _brute_force_lines(attack, rng)
        elif attack.kind == "port_scan":
            lines += _port_scan_lines(attack, rng)
        elif attack.kind == "off_hours":
            lines.append(_off_hours_line(attack, rng))

    lines.sort(key=lambda ln: ln.split(" ", 1)[0])
    return lines


def write_log(path: str | Path, minutes: int = 180, seed: int | None = 7) -> Path:
    path = Path(path)
    path.write_text("\n".join(generate_log(minutes=minutes, seed=seed)) + "\n")
    return path
