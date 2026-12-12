"""Command line: python -m detector LOGFILE [--json] [--html report.html] [--year 2026]"""
from __future__ import annotations

import argparse
import sys

from .parser import parse_file
from .report import to_console, to_html, to_json
from .rules import run_all


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="detector", description="Detect brute force and suspicious logins in auth logs.")
    p.add_argument("logfile", help="auth.log / secure syslog file, or a CSV with timestamp,user,ip,result")
    p.add_argument("--json", action="store_true", help="print JSON instead of a table")
    p.add_argument("--html", metavar="PATH", help="also write an HTML report")
    p.add_argument("--year", type=int, help="year for syslog timestamps (they don't include one)")
    args = p.parse_args(argv)

    events = parse_file(args.logfile, args.year)
    alerts = run_all(events)
    print(to_json(events, alerts) if args.json else to_console(events, alerts))
    if args.html:
        to_html(events, alerts, args.html)
        print(f"\nHTML report written to {args.html}", file=sys.stderr)
    # Non-zero exit when something critical is found, so it can gate a script or cron job.
    return 2 if any(a.severity == "critical" for a in alerts) else 0


if __name__ == "__main__":
    sys.exit(main())
