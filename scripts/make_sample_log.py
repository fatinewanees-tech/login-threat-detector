"""Generate samples/auth.log: a day of normal SSH logins with four planted attacks."""
import random
from datetime import datetime, timedelta
from pathlib import Path

random.seed(11)
OUT = Path(__file__).resolve().parent.parent / "samples" / "auth.log"
staff = ["alice", "bob", "carol", "dmitri", "fatima", "li", "omar", "priya"]
office_ips = [f"10.0.4.{i}" for i in range(10, 40)]
day = datetime(2026, 11, 18)
lines = []


def log(t, ok, user, ip, invalid=False):
    result = "Accepted" if ok else "Failed"
    inv = "invalid user " if invalid and not ok else ""
    lines.append((t, f"{t:%b %d %H:%M:%S} bastion01 sshd[{random.randint(1000, 9999)}]: "
                     f"{result} password for {inv}{user} from {ip} port {random.randint(40000, 65000)} ssh2"))


# Normal workday traffic, with the occasional typo.
for _ in range(220):
    t = day + timedelta(hours=random.uniform(7.5, 18.5))
    u, ip = random.choice(staff), random.choice(office_ips)
    if random.random() < 0.08:
        log(t - timedelta(seconds=20), False, u, ip)
    log(t, True, u, ip)

# 1. Brute force on root from one IP.
t = day + timedelta(hours=2, minutes=13)
for i in range(14):
    log(t + timedelta(seconds=9 * i), False, "root", "185.220.101.47")

# 2. Password spraying: one IP, one try per account.
t = day + timedelta(hours=11, minutes=2)
for i, u in enumerate(["admin", "test", "oracle", "alice", "bob", "carol", "backup", "postgres"]):
    log(t + timedelta(seconds=40 * i), False, u, "45.95.147.12", invalid=u not in staff)

# 3. Guessed password: failures then success on priya.
t = day + timedelta(hours=14, minutes=40)
for i in range(4):
    log(t + timedelta(seconds=30 * i), False, "priya", "102.89.33.201")
log(t + timedelta(minutes=3), True, "priya", "102.89.33.201")

# 4. Off-hours admin login.
log(day + timedelta(hours=3, minutes=27), True, "omar", "10.0.4.22")

# Noise that should be ignored by the parser.
lines.append((day + timedelta(hours=6), f"{day:%b %d} 06:00:01 bastion01 CRON[2211]: (root) CMD (run-parts /etc/cron.hourly)"))
lines.append((day + timedelta(hours=12), f"{day:%b %d} 12:00:05 bastion01 sshd[3345]: Disconnected from user bob 10.0.4.12 port 51234"))

OUT.write_text("\n".join(l for _, l in sorted(lines)) + "\n")
print(f"wrote {len(lines)} lines to {OUT}")
