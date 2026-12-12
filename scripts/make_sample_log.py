"""Generate synthetic SSH auth logs for testing the detector.

Examples (Windows: use `py`, macOS/Linux: use `python3`):
  py scripts/make_sample_log.py --scenario clean
  py scripts/make_sample_log.py --scenario random --seed 42 --out samples/my_test.log

Scenarios:
  original  normal day + brute force, spraying, guessed password, off-hours login (samples/auth.log)
  clean     normal day only, no attacks (should raise zero alerts)
  spray     two spraying IPs and a brute force against "admin", but nobody gets in
  slow      a slow attacker who stays under the brute-force threshold and then gets in
  night     a 1 AM account takeover plus a brute force from a second IP
  random    1-3 random attacks from random IPs at random times (use --seed to vary)
"""
import argparse
import random
from datetime import datetime, timedelta
from pathlib import Path

STAFF = ["alice", "bob", "carol", "dmitri", "fatima", "li", "omar", "priya"]
OFFICE_IPS = [f"10.0.4.{i}" for i in range(10, 40)]
JUNK_USERS = ["admin", "test", "oracle", "backup", "postgres", "ubuntu", "guest", "ftp", "git", "deploy"]


class Log:
    def __init__(self, rng: random.Random, day: datetime, host: str = "bastion01"):
        self.rng, self.day, self.host, self.lines = rng, day, host, []

    def login(self, t: datetime, ok: bool, user: str, ip: str):
        result = "Accepted" if ok else "Failed"
        inv = "invalid user " if not ok and user not in STAFF and user != "root" else ""
        self.lines.append((t, f"{t:%b %d %H:%M:%S} {self.host} sshd[{self.rng.randint(1000, 9999)}]: "
                              f"{result} password for {inv}{user} from {ip} port {self.rng.randint(40000, 65000)} ssh2"))

    def at(self, hours: float) -> datetime:
        return self.day + timedelta(hours=hours)

    def write(self, path: Path):
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("\n".join(line for _, line in sorted(self.lines)) + "\n")
        return len(self.lines)


def random_ip(rng):
    return f"{rng.choice([45, 77, 91, 103, 141, 185, 193, 203])}.{rng.randint(1, 254)}.{rng.randint(1, 254)}.{rng.randint(1, 254)}"


# ---------- building blocks ----------
def normal_day(log: Log, n: int = 220):
    """Office-hours logins, with the occasional single typo before a success."""
    for _ in range(n):
        t = log.at(log.rng.uniform(7.5, 18.5))
        u, ip = log.rng.choice(STAFF), log.rng.choice(OFFICE_IPS)
        if log.rng.random() < 0.08:
            log.login(t - timedelta(seconds=20), False, u, ip)
        log.login(t, True, u, ip)
    log.lines.append((log.at(6), f"{log.day:%b %d} 06:00:01 {log.host} CRON[2211]: (root) CMD (run-parts /etc/cron.hourly)"))


def brute_force(log, start, ip, user="root", tries=14, gap=9):
    for i in range(tries):
        log.login(start + timedelta(seconds=gap * i), False, user, ip)


def spray(log, start, ip, users, gap=40):
    for i, u in enumerate(users):
        log.login(start + timedelta(seconds=gap * i), False, u, ip)


def guessed_password(log, start, ip, user, fails=4, gap=30):
    for i in range(fails):
        log.login(start + timedelta(seconds=gap * i), False, user, ip)
    log.login(start + timedelta(seconds=gap * fails + 60), True, user, ip)


# ---------- scenarios ----------
def scenario(name: str, rng: random.Random, day: datetime) -> Log:
    log = Log(rng, day)
    normal_day(log)
    if name == "original":
        brute_force(log, log.at(2 + 13 / 60), "185.220.101.47")
        spray(log, log.at(11 + 2 / 60), "45.95.147.12", ["admin", "test", "oracle", "alice", "bob", "carol", "backup", "postgres"])
        guessed_password(log, log.at(14 + 40 / 60), "102.89.33.201", "priya")
        log.login(log.at(3 + 27 / 60), True, "omar", "10.0.4.22")
    elif name == "spray":
        spray(log, log.at(9.25), "193.32.162.8", ["admin", "guest", "alice", "bob", "carol", "dmitri", "fatima"])
        spray(log, log.at(16.5), "141.98.11.60", ["root", "ubuntu", "li", "omar", "priya", "deploy"], gap=55)
        brute_force(log, log.at(22.75), "77.90.185.14", user="admin", tries=9, gap=12)
    elif name == "slow":
        # 10 failures two minutes apart: never 5 inside a 5-minute window, so no brute-force alert...
        start = log.at(13.0)
        for i in range(10):
            log.login(start + timedelta(minutes=2 * i), False, "carol", "91.240.118.9")
        # ...but the eventual success after repeated failures is still caught.
        log.login(start + timedelta(minutes=21), True, "carol", "91.240.118.9")
    elif name == "night":
        guessed_password(log, log.at(1 + 10 / 60), "103.75.201.4", "alice", fails=5, gap=20)
        brute_force(log, log.at(4 + 40 / 60), "45.141.84.120", user="root", tries=22, gap=6)
    elif name == "random":
        for _ in range(rng.randint(1, 3)):
            kind = rng.choice(["brute", "spray", "guess", "night"])
            ip, t = random_ip(rng), log.at(rng.uniform(0, 23.5))
            if kind == "brute":
                brute_force(log, t, ip, user=rng.choice(["root", "admin"] + STAFF), tries=rng.randint(6, 30), gap=rng.randint(3, 15))
            elif kind == "spray":
                spray(log, t, ip, rng.sample(STAFF + JUNK_USERS, rng.randint(5, 9)), gap=rng.randint(20, 60))
            elif kind == "guess":
                guessed_password(log, t, ip, rng.choice(STAFF), fails=rng.randint(3, 6))
            else:
                log.login(log.at(rng.uniform(0, 4.9)), True, rng.choice(STAFF), rng.choice(OFFICE_IPS))
    elif name != "clean":
        raise SystemExit(f"unknown scenario: {name}")
    return log


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--scenario", default="random", choices=["original", "clean", "spray", "slow", "night", "random"])
    p.add_argument("--seed", type=int, default=None, help="same seed = same log (default: different every run)")
    p.add_argument("--date", default="2026-11-18", help="day the log covers, YYYY-MM-DD")
    p.add_argument("--out", help="output file (default: samples/<scenario>.log)")
    args = p.parse_args()
    rng = random.Random(args.seed)
    log = scenario(args.scenario, rng, datetime.fromisoformat(args.date))
    out = Path(args.out) if args.out else Path(__file__).resolve().parent.parent / "samples" / f"{args.scenario}.log"
    n = log.write(out)
    print(f"wrote {n} lines to {out}")
    print(f"now run:  py -m detector {out} --year {args.date[:4]}")


if __name__ == "__main__":
    main()
