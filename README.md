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

## Sample logs to test with

Each file in `samples/` is a synthetic day of server logins with a different mix of attacks. Run any of them and compare against the expected alerts below. The tests in `tests/` check the same thing automatically.

On Windows, open a terminal in the project folder (in VS Code: **Terminal → New Terminal**) and run:

```
py -m detector samples/spray.log --year 2026
```

(On macOS/Linux use `python3` instead of `py`.) Add `--html report.html` to also get a report you can open in your browser.

| File | What happens in it | Expected alerts |
| --- | --- | --- |
| `auth.log` | Brute force on root at 2 AM, password spraying, a guessed password, a 3 AM admin login | **4**: 1 critical (priya compromised from 102.89.33.201), 2 high (brute force 185.220.101.47, spraying 45.95.147.12), 1 low (omar off-hours) |
| `clean.log` | A normal workday: about 220 logins, a few one-off typos | **0** alerts. Typos followed by a success are normal and must not trigger anything |
| `spray.log` | Two spraying IPs (morning and afternoon) and a late-night brute force on `admin`. Nobody gets in | **3** high: spraying 193.32.162.8, spraying 141.98.11.60, brute force 77.90.185.14 |
| `slow.log` | An attacker tries carol's password every 2 minutes, staying under the brute-force threshold, then gets in | **1** critical: carol compromised from 91.240.118.9. **No** brute-force alert, which shows why the compromise rule matters |
| `night.log` | alice's password is guessed at 1:10 AM, then a fast brute force on root at 4:40 AM | **4**: 1 critical (alice compromised, 103.75.201.4), 2 high (brute force 103.75.201.4 and 45.141.84.120), 1 low (alice off-hours) |
| `vpn_logins.csv` | VPN logins in CSV format: one spraying IP, and dmitri's password guessed in the afternoon | **2**: 1 critical (dmitri compromised, 203.0.113.77), 1 high (spraying 198.51.100.23) |

### Make your own

`scripts/make_sample_log.py` generates new logs. Use `--scenario random` for a surprise mix of 1 to 3 attacks, and change `--seed` to get a different one each time:

```
py scripts/make_sample_log.py --scenario random --seed 42
py -m detector samples/random.log --year 2026
```

Scenarios: `original`, `clean`, `spray`, `slow`, `night`, `random`. Options: `--seed` (same seed gives the same log), `--date 2026-12-01`, `--out path/to/file.log`.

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
tests/               16 pytest tests, including the expected alerts for every sample log
```

## Limitations and next steps

- Rules are per IP, so an attacker spreading attempts across many IPs would slip under the thresholds.
- No geo-IP lookup, so "impossible travel" (logins from two countries minutes apart) isn't detected yet.
- A real deployment would stream logs into a SIEM such as Splunk or Microsoft Sentinel. These rules translate directly into SIEM queries.
