"""Output: console table, JSON, and a standalone HTML report."""
from __future__ import annotations

import html
import json
from collections import Counter
from pathlib import Path

from .parser import LoginEvent
from .rules import Alert

COLORS = {"critical": "#b00020", "high": "#e65100", "medium": "#f9a825", "low": "#607d8b"}


def summary(events: list[LoginEvent], alerts: list[Alert]) -> dict:
    failed = [e for e in events if not e.success]
    return {
        "events": len(events),
        "failed_logins": len(failed),
        "unique_ips": len({e.ip for e in events}),
        "alerts_by_severity": dict(Counter(a.severity for a in alerts)),
        "top_failing_ips": Counter(e.ip for e in failed).most_common(5),
    }


def to_console(events: list[LoginEvent], alerts: list[Alert]) -> str:
    s = summary(events, alerts)
    lines = [
        f"Parsed {s['events']} login events ({s['failed_logins']} failed) from {s['unique_ips']} IPs",
        f"Alerts: {s['alerts_by_severity'] or 'none'}",
        "",
        f"{'SEVERITY':<9} {'TIME':<20} {'RULE':<28} {'IP':<16} DETAIL",
    ]
    for a in alerts:
        lines.append(f"{a.severity.upper():<9} {a.time:%Y-%m-%d %H:%M:%S}  {a.rule:<28} {a.ip:<16} "
                     f"{a.user}: {a.detail}")
    return "\n".join(lines)


def to_json(events: list[LoginEvent], alerts: list[Alert]) -> str:
    return json.dumps({"summary": summary(events, alerts), "alerts": [a.as_dict() for a in alerts]}, indent=2)


def to_html(events: list[LoginEvent], alerts: list[Alert], path: str | Path) -> None:
    s = summary(events, alerts)
    e = html.escape
    rows = "".join(
        f"<tr><td><span class='sev' style='background:{COLORS[a.severity]}'>{a.severity}</span></td>"
        f"<td>{a.time:%Y-%m-%d %H:%M:%S}</td><td>{e(a.rule)}</td><td>{e(a.ip)}</td><td>{e(a.user)}</td>"
        f"<td>{e(a.detail)}</td><td>{e(a.mitre)}</td></tr>"
        for a in alerts
    )
    cards = "".join(
        f"<div class='card'><b style='color:{COLORS[k]}'>{s['alerts_by_severity'].get(k, 0)}</b>{k}</div>"
        for k in COLORS
    )
    top = "".join(f"<li>{e(ip)}: {n} failures</li>" for ip, n in s["top_failing_ips"])
    Path(path).write_text(f"""<!DOCTYPE html><html><head><meta charset="utf-8"><title>Login threat report</title>
<style>body{{font-family:system-ui,sans-serif;margin:32px;color:#222}}table{{border-collapse:collapse;width:100%}}
td,th{{padding:6px 10px;border-bottom:1px solid #ddd;text-align:left;font-size:14px}}
.sev{{color:#fff;padding:2px 8px;border-radius:10px;font-size:12px}}.cards{{display:flex;gap:12px;margin:16px 0}}
.card{{border:1px solid #ddd;border-radius:8px;padding:10px 18px;text-transform:capitalize}}
.card b{{display:block;font-size:26px}}</style></head><body>
<h1>Login threat report</h1>
<p>{s['events']} login events, {s['failed_logins']} failed, from {s['unique_ips']} unique IPs.</p>
<div class="cards">{cards}</div><h3>Top failing IPs</h3><ul>{top}</ul>
<h3>Alerts</h3><table><tr><th>Severity</th><th>Time</th><th>Rule</th><th>IP</th><th>User</th><th>Detail</th>
<th>MITRE ATT&amp;CK</th></tr>{rows}</table></body></html>""")
