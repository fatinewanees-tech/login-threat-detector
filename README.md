# Login Threat Detector

[![tests](https://github.com/fatinewanees-tech/login-threat-detector/actions/workflows/tests.yml/badge.svg)](https://github.com/fatinewanees-tech/login-threat-detector/actions/workflows/tests.yml)

A small Python tool that reads server login logs and flags the attacks a security operations (SOC) analyst looks for first: **brute force**, **password spraying**, **a successful login right after repeated failures**, and **off-hours logins**. Each alert is tagged with its severity and its **MITRE ATT&CK** technique, and the tool can write an HTML report.

No dependencies beyond the Python standard library.

![Sample report](docs/report.png)

## Try it

```bash
git clone https://github.com/fatinewanees-tech/login-threat-detector.git
cd login-threat-detector
python -m detector samples/auth.log --year 2026 --html report.html
```

```
Parsed 267 login events (45 failed) from 33 IPs
Alerts: {'critical': 1, 'high': 2, 'low': 1}

SEVERITY  TIME                 RULE                         IP               DETAIL
CRITICAL  2026-11-18 14:43:00  Possible account compromise  102.89.33.201    priya: successful login after 4 failures
HIGH      2026-11-18 02:13:36  Brute force                  185.220.101.47   root: 5 failed logins in 5 min
HIGH      2026-11-18 11:04:40  Password spraying            45.95.147.12     admin, alice, bob, oracle, test: ...
LOW       2026-11-18 03:27:00  Off-hours login              10.0.4.22        omar: successful login at 03:27
```

`samples/auth.log` is a synthetic day of SSH traffic on a bastion server: about 220 normal logins (including people mistyping their password once) with four attacks planted in it. The detector finds all four and raises nothing on the normal traffic.

Use `--json` for machine-readable output. The command exits with code 2 when a critical alert is found, so it can be run from cron or a CI job and fail loudly.

## Detection rules

| Rule | Logic | Severity | MITRE ATT&CK |
| --- | --- | --- | --- |
| Brute force | ≥ 5 failed logins from one IP to one account within 5 min | High | T1110.001 Password Guessing |
| Password spraying | One IP fails against ≥ 5 different accounts within 10 min | High | T1110.003 Password Spraying |
| Possible account compromise | Successful login after ≥ 3 failures from the same IP in 30 min | Critical | T1078 Valid Accounts |
| Off-hours login | Successful login between 00:00 and 05:00 | Low | T1078 Valid Accounts |

Thresholds are constants at the top of `detector/rules.py`. Raising them cuts false positives, lowering them catches slower attacks. That trade-off is the main tuning decision in any real detection system.

## Input formats

- Linux sshd syslog (`/var/log/auth.log`, `/var/log/secure`). Lines that aren't login attempts are skipped.
- CSV with columns `timestamp,user,ip,result` (result is `success` or `failure`), for exports from other systems.

## Layout

```
detector/parser.py   log lines -> LoginEvent records
detector/rules.py    the four detection rules (sliding time windows)
detector/report.py   console, JSON and HTML output
detector/__main__.py command line
scripts/make_sample_log.py  regenerates samples/auth.log
tests/               11 pytest tests, including "every planted attack is found"
```

## Limitations and next steps

- Rules are per IP, so an attacker spreading attempts across many IPs would slip under the thresholds.
- No geo-IP lookup, so "impossible travel" (logins from two countries minutes apart) isn't detected yet.
- A real deployment would stream logs into a SIEM such as Splunk or Microsoft Sentinel. These rules translate directly into SIEM queries.
