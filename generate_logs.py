"""
BeaconWatch - synthetic SSH auth.log generator
=============================================

Produces a realistic Linux /var/log/auth.log stream that mixes normal
activity with several well-known attack patterns, so the detection engine
has something meaningful to find. Deterministic via a fixed seed.

Embedded scenarios:
  1. Background noise   - legit users logging in, occasional typo failures
  2. Brute force        - one IP hammering a single account, hundreds of fails
  3. Credential stuffing- many IPs, few tries each, same usernames
  4. User enumeration   - one IP probing many invalid usernames
  5. Successful breach  - many fails then an "Accepted password" (the bad one)
  6. Off-hours login    - valid login from a brand-new IP at 04:00
"""

import random
from datetime import datetime, timedelta

SEED = 1453
random.seed(SEED)

HOST = "vps-prod-01"
START = datetime(2026, 6, 10, 8, 0, 0)

# --- known-good environment -------------------------------------------------
LEGIT_USERS = ["yusuf", "deploy", "mustafa", "backup"]
LEGIT_IPS = ["10.0.1.14", "10.0.1.22", "78.180.44.10"]  # office / home ranges
COMMON_USERNAMES = ["root", "admin", "ubuntu", "test", "oracle", "postgres",
                    "user", "git", "jenkins", "ftpuser", "www-data"]

events = []  # (datetime, line_template_kwargs)


def fmt(ts: datetime, msg: str) -> str:
    # auth.log style: "Jun 10 08:01:23 host sshd[1234]: <msg>"
    pid = random.randint(1000, 99999)
    return f"{ts.strftime('%b %d %H:%M:%S')} {HOST} sshd[{pid}]: {msg}"


def add(ts, msg):
    events.append((ts, msg))


def failed(ts, user, ip, invalid=False):
    port = random.randint(30000, 65000)
    if invalid:
        add(ts, f"Invalid user {user} from {ip} port {port} ssh2")
        add(ts, f"Failed password for invalid user {user} from {ip} port {port} ssh2")
    else:
        add(ts, f"Failed password for {user} from {ip} port {port} ssh2")


def accepted(ts, user, ip):
    port = random.randint(30000, 65000)
    add(ts, f"Accepted password for {user} from {ip} port {port} ssh2")
    add(ts, f"pam_unix(sshd:session): session opened for user {user} by (uid=0)")


# --- 1. background noise over ~2 days --------------------------------------
t = START
for _ in range(140):
    t += timedelta(minutes=random.randint(3, 35))
    user = random.choice(LEGIT_USERS)
    ip = random.choice(LEGIT_IPS)
    if random.random() < 0.15:           # occasional typo before success
        failed(t, user, ip)
        t += timedelta(seconds=random.randint(4, 20))
    accepted(t, user, ip)

# --- 2. brute force: one IP, one account, fast & loud -----------------------
bf_ip = "45.137.22.91"
t = START + timedelta(hours=6, minutes=12)
for _ in range(380):
    failed(t, "root", bf_ip)
    t += timedelta(seconds=random.randint(1, 3))

# --- 3. credential stuffing: many IPs, same users, low per-IP volume --------
stuff_ips = [f"193.106.{random.randint(1,254)}.{random.randint(1,254)}"
             for _ in range(40)]
t = START + timedelta(hours=14)
for ip in stuff_ips:
    tt = t + timedelta(seconds=random.randint(0, 1800))
    for user in random.sample(["admin", "ubuntu", "deploy", "test"], k=3):
        failed(tt, user, ip)
        tt += timedelta(seconds=random.randint(2, 9))

# --- 4. user enumeration: one IP, lots of distinct invalid users ------------
enum_ip = "104.248.99.7"
t = START + timedelta(hours=20)
for user in COMMON_USERNAMES + [f"svc{i}" for i in range(15)]:
    failed(t, user, enum_ip, invalid=True)
    t += timedelta(seconds=random.randint(2, 6))

# --- 5. successful breach: brute force that finally lands -------------------
breach_ip = "188.166.30.244"
t = START + timedelta(days=1, hours=3)
for _ in range(95):
    failed(t, "deploy", breach_ip)
    t += timedelta(seconds=random.randint(1, 4))
accepted(t + timedelta(seconds=3), "deploy", breach_ip)   # <-- the breach

# --- 6. off-hours login from a never-seen IP --------------------------------
odd_ip = "202.61.7.130"
t = datetime(2026, 6, 11, 4, 22, 0)   # genuinely 04:22, deep off-hours
accepted(t, "mustafa", odd_ip)

# --- write out, ordered by time --------------------------------------------
events.sort(key=lambda e: e[0])
with open("sample_auth.log", "w") as f:
    for ts, msg in events:
        f.write(fmt(ts, msg) + "\n")

print(f"Wrote sample_auth.log with {len(events)} lines "
      f"({events[0][0]:%b %d %H:%M} -> {events[-1][0]:%b %d %H:%M})")
