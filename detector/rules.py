"""Detection rules. Each rule takes time-sorted events and returns Alerts.

Thresholds are deliberately simple and live in one place so they are easy to tune.
"""
from __future__ import annotations

from collections import defaultdict, deque
from dataclasses import dataclass, field
from datetime import datetime, timedelta

from .parser import LoginEvent

BRUTE_FORCE_FAILURES = 5
BRUTE_FORCE_WINDOW = timedelta(minutes=5)
SPRAY_USERS = 5
SPRAY_WINDOW = timedelta(minutes=10)
COMPROMISE_FAILURES = 3
COMPROMISE_WINDOW = timedelta(minutes=30)
OFF_HOURS = range(0, 5)  # 00:00-04:59

SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3}


@dataclass
class Alert:
    rule: str
    severity: str
    mitre: str
    time: datetime
    ip: str
    user: str
    detail: str
    count: int = field(default=1)

    def as_dict(self) -> dict:
        d = self.__dict__.copy()
        d["time"] = self.time.isoformat(sep=" ")
        return d


def brute_force(events: list[LoginEvent]) -> list[Alert]:
    """Many failed passwords from one IP against one account in a short window."""
    windows: dict[tuple[str, str], deque] = defaultdict(deque)
    alerted: set[tuple[str, str]] = set()
    alerts = []
    for e in events:
        if e.success:
            continue
        key = (e.ip, e.user)
        q = windows[key]
        q.append(e.time)
        while q and e.time - q[0] > BRUTE_FORCE_WINDOW:
            q.popleft()
        if len(q) >= BRUTE_FORCE_FAILURES and key not in alerted:
            alerted.add(key)
            alerts.append(Alert("Brute force", "high", "T1110.001 Password Guessing", e.time, e.ip, e.user,
                                f"{len(q)} failed logins in {BRUTE_FORCE_WINDOW.seconds // 60} min", len(q)))
    return alerts


def password_spray(events: list[LoginEvent]) -> list[Alert]:
    """One IP trying a few passwords across many different accounts."""
    windows: dict[str, deque] = defaultdict(deque)
    alerted: set[str] = set()
    alerts = []
    for e in events:
        if e.success:
            continue
        q = windows[e.ip]
        q.append((e.time, e.user))
        while q and e.time - q[0][0] > SPRAY_WINDOW:
            q.popleft()
        users = {u for _, u in q}
        if len(users) >= SPRAY_USERS and e.ip not in alerted:
            alerted.add(e.ip)
            alerts.append(Alert("Password spraying", "high", "T1110.003 Password Spraying", e.time, e.ip,
                                ", ".join(sorted(users)[:5]) + ("..." if len(users) > 5 else ""),
                                f"failed logins against {len(users)} accounts in {SPRAY_WINDOW.seconds // 60} min",
                                len(users)))
    return alerts


def success_after_failures(events: list[LoginEvent]) -> list[Alert]:
    """A successful login right after repeated failures: the attacker may have guessed the password."""
    failures: dict[tuple[str, str], deque] = defaultdict(deque)
    alerts = []
    for e in events:
        key = (e.ip, e.user)
        q = failures[key]
        while q and e.time - q[0] > COMPROMISE_WINDOW:
            q.popleft()
        if not e.success:
            q.append(e.time)
        elif len(q) >= COMPROMISE_FAILURES:
            alerts.append(Alert("Possible account compromise", "critical", "T1078 Valid Accounts", e.time, e.ip,
                                e.user, f"successful login after {len(q)} failures", len(q)))
            q.clear()
    return alerts


def off_hours_login(events: list[LoginEvent]) -> list[Alert]:
    """Successful logins in the middle of the night, worth a second look."""
    return [
        Alert("Off-hours login", "low", "T1078 Valid Accounts", e.time, e.ip, e.user,
              f"successful login at {e.time:%H:%M}")
        for e in events
        if e.success and e.time.hour in OFF_HOURS
    ]


ALL_RULES = [brute_force, password_spray, success_after_failures, off_hours_login]


def run_all(events: list[LoginEvent]) -> list[Alert]:
    alerts = [a for rule in ALL_RULES for a in rule(events)]
    return sorted(alerts, key=lambda a: (SEVERITY_ORDER[a.severity], a.time))
