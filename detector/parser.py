"""Turn raw log lines into LoginEvent records.

Supports two formats:
  * Linux sshd syslog lines (/var/log/auth.log, /var/log/secure)
  * CSV exports with columns: timestamp,user,ip,result   (result = success | failure)
"""
from __future__ import annotations

import csv
import re
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path


@dataclass(frozen=True)
class LoginEvent:
    time: datetime
    user: str
    ip: str
    success: bool


_SSHD = re.compile(
    r"^(?P<ts>\w{3}\s+\d{1,2} \d{2}:\d{2}:\d{2}) \S+ sshd\[\d+\]: "
    r"(?P<result>Failed|Accepted) \S+ for (?:invalid user )?(?P<user>\S+) from (?P<ip>[\d.:a-fA-F]+)"
)


def parse_sshd_line(line: str, year: int) -> LoginEvent | None:
    m = _SSHD.match(line.strip())
    if not m:
        return None  # not a login line (cron, sudo, disconnects...)
    ts = datetime.strptime(f"{year} {m['ts']}", "%Y %b %d %H:%M:%S")
    return LoginEvent(ts, m["user"], m["ip"], m["result"] == "Accepted")


def parse_file(path: str | Path, year: int | None = None) -> list[LoginEvent]:
    path = Path(path)
    year = year or datetime.now().year
    if path.suffix.lower() == ".csv":
        with path.open(newline="") as f:
            events = [
                LoginEvent(
                    datetime.fromisoformat(row["timestamp"]),
                    row["user"],
                    row["ip"],
                    row["result"].strip().lower() == "success",
                )
                for row in csv.DictReader(f)
            ]
    else:
        with path.open(errors="replace") as f:
            events = [e for line in f if (e := parse_sshd_line(line, year))]
    return sorted(events, key=lambda e: e.time)
