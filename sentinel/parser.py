"""Parse raw log lines into structured LogEvent records.

Understands two line shapes:

* SSH auth lines:     "<ts> <host> sshd[<pid>]: <Accepted|Failed> password for <user> from <ip> port <port> ssh2"
* Firewall block lines: "<ts> <host> kernel: [UFW BLOCK] ... SRC=<ip> ... DPT=<port> ..."
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from datetime import datetime

_AUTH_RE = re.compile(
    r"^(?P<ts>\S+) (?P<host>\S+) sshd\[\d+\]: (?P<outcome>Accepted|Failed) password "
    r"for (?P<user>\S+) from (?P<ip>\S+) port (?P<port>\d+) ssh2$"
)
_FW_RE = re.compile(
    r"^(?P<ts>\S+) (?P<host>\S+) kernel: \[UFW BLOCK\].*SRC=(?P<ip>\S+) .*DPT=(?P<port>\d+)"
)


@dataclass
class LogEvent:
    timestamp: datetime
    source: str  # "auth" | "firewall"
    ip: str
    port: int
    outcome: str  # "success" | "failure" | "blocked"
    user: str | None = None


def parse_line(line: str) -> LogEvent | None:
    line = line.strip()
    if not line:
        return None

    m = _AUTH_RE.match(line)
    if m:
        outcome = "success" if m.group("outcome") == "Accepted" else "failure"
        return LogEvent(
            timestamp=datetime.strptime(m.group("ts"), "%Y-%m-%dT%H:%M:%SZ"),
            source="auth",
            ip=m.group("ip"),
            port=int(m.group("port")),
            outcome=outcome,
            user=m.group("user"),
        )

    m = _FW_RE.match(line)
    if m:
        return LogEvent(
            timestamp=datetime.strptime(m.group("ts"), "%Y-%m-%dT%H:%M:%SZ"),
            source="firewall",
            ip=m.group("ip"),
            port=int(m.group("port")),
            outcome="blocked",
        )

    return None


def parse_log(lines: list[str]) -> list[LogEvent]:
    events = [parse_line(ln) for ln in lines]
    return [e for e in events if e is not None]


def parse_file(path: str) -> list[LogEvent]:
    with open(path, "r", encoding="utf-8") as fh:
        return parse_log(fh.readlines())
