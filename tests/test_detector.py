import pytest
from datetime import datetime, timedelta
from pathlib import Path

from detector.__main__ import main
from detector.parser import LoginEvent, parse_file, parse_sshd_line
from detector.rules import brute_force, off_hours_login, password_spray, run_all, success_after_failures

SAMPLE = Path(__file__).resolve().parent.parent / "samples" / "auth.log"
T0 = datetime(2026, 11, 18, 12, 0)


def ev(sec, user, ip, ok=False):
    return LoginEvent(T0 + timedelta(seconds=sec), user, ip, ok)


def test_parse_failed_invalid_user():
    e = parse_sshd_line("Nov 18 02:13:00 host sshd[123]: Failed password for invalid user admin from 1.2.3.4 port 5 ssh2", 2026)
    assert e == LoginEvent(datetime(2026, 11, 18, 2, 13), "admin", "1.2.3.4", False)


def test_parse_accepted_and_ignores_noise():
    assert parse_sshd_line("Nov  8 09:00:00 h sshd[1]: Accepted publickey for bob from 10.0.0.1 port 2 ssh2", 2026).success
    assert parse_sshd_line("Nov 18 06:00:01 h CRON[2]: (root) CMD (run-parts)", 2026) is None


def test_csv_input(tmp_path):
    p = tmp_path / "logins.csv"
    p.write_text("timestamp,user,ip,result\n2026-11-18T10:00:00,alice,1.1.1.1,Failure\n2026-11-18T10:01:00,alice,1.1.1.1,success\n")
    events = parse_file(p)
    assert [e.success for e in events] == [False, True]


def test_brute_force_threshold():
    assert brute_force([ev(i, "root", "9.9.9.9") for i in range(4)]) == []
    alerts = brute_force([ev(i, "root", "9.9.9.9") for i in range(10)])
    assert len(alerts) == 1 and alerts[0].ip == "9.9.9.9"


def test_brute_force_needs_short_window():
    # 6 failures, but spread 2 minutes apart: never 5 within 5 minutes
    assert brute_force([ev(120 * i, "root", "9.9.9.9") for i in range(6)]) == []


def test_password_spray():
    alerts = password_spray([ev(i * 30, u, "5.5.5.5") for i, u in enumerate("abcdef")])
    assert len(alerts) == 1 and alerts[0].count == 5


def test_success_after_failures():
    events = [ev(i, "priya", "7.7.7.7") for i in range(3)] + [ev(60, "priya", "7.7.7.7", ok=True)]
    alerts = success_after_failures(events)
    assert len(alerts) == 1 and alerts[0].severity == "critical"


def test_typo_then_success_is_fine():
    assert success_after_failures([ev(0, "bob", "10.0.0.5"), ev(20, "bob", "10.0.0.5", ok=True)]) == []


def test_off_hours():
    night = LoginEvent(datetime(2026, 11, 18, 3, 0), "omar", "10.0.0.1", True)
    assert len(off_hours_login([night, ev(0, "omar", "10.0.0.1", ok=True)])) == 1


def test_sample_log_finds_every_planted_attack():
    alerts = run_all(parse_file(SAMPLE, 2026))
    assert {(a.rule, a.ip) for a in alerts} == {
        ("Brute force", "185.220.101.47"),
        ("Password spraying", "45.95.147.12"),
        ("Possible account compromise", "102.89.33.201"),
        ("Off-hours login", "10.0.4.22"),
    }


def test_cli_exit_code_and_html(tmp_path, capsys):
    out = tmp_path / "r.html"
    assert main([str(SAMPLE), "--year", "2026", "--html", str(out)]) == 2
    assert "Possible account compromise" in out.read_text()


EXPECTED = {
    "clean.log": set(),
    "spray.log": {("Password spraying", "193.32.162.8"), ("Password spraying", "141.98.11.60"), ("Brute force", "77.90.185.14")},
    "slow.log": {("Possible account compromise", "91.240.118.9")},
    "night.log": {("Possible account compromise", "103.75.201.4"), ("Brute force", "103.75.201.4"),
                  ("Off-hours login", "103.75.201.4"), ("Brute force", "45.141.84.120")},
    "vpn_logins.csv": {("Password spraying", "198.51.100.23"), ("Possible account compromise", "203.0.113.77")},
}


@pytest.mark.parametrize("name,expected", EXPECTED.items())
def test_extra_samples(name, expected):
    alerts = run_all(parse_file(SAMPLE.parent / name, 2026))
    assert {(a.rule, a.ip) for a in alerts} == expected
