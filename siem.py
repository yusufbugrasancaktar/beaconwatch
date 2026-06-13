"""
BeaconWatch - hybrid threat detection engine
=======================================

Pipeline:
    raw auth.log  ->  parse  ->  per-IP features  ->  rules + IsolationForest
                  ->  scored alerts (JSON) for the dashboard

Hybrid by design: deterministic rules catch the known attack shapes
(brute force, stuffing, enumeration, post-compromise success), while an
unsupervised IsolationForest flags IPs whose behaviour is statistically
weird even if no single rule fired - the "unknown unknowns".

Usage:
    python3 siem.py sample_auth.log
"""

import json
import re
import sys
from collections import defaultdict
from datetime import datetime

import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest

# --- tunables ---------------------------------------------------------------
YEAR = 2026
BRUTE_FORCE_FAILS = 50          # fails from one IP -> brute force
ENUM_DISTINCT_USERS = 10        # distinct (invalid) users -> enumeration
OFF_HOURS = range(0, 6)         # 00:00-05:59 local considered off-hours

LINE_RE = re.compile(
    r"^(?P<mon>\w{3})\s+(?P<day>\d+)\s+(?P<time>\d{2}:\d{2}:\d{2})\s+"
    r"\S+\s+sshd\[\d+\]:\s+(?P<msg>.*)$"
)


def parse(path):
    """auth.log lines -> DataFrame of structured auth events."""
    rows = []
    for line in open(path, encoding="utf-8", errors="ignore"):
        m = LINE_RE.match(line.strip())
        if not m:
            continue
        ts = datetime.strptime(
            f"{m['mon']} {int(m['day']):02d} {YEAR} {m['time']}",
            "%b %d %Y %H:%M:%S",
        )
        msg = m["msg"]
        ev = None
        ip_m = re.search(r"from (\d+\.\d+\.\d+\.\d+)", msg)
        ip = ip_m.group(1) if ip_m else None

        if msg.startswith("Failed password for invalid user"):
            ev, user = "failed_invalid", re.search(r"invalid user (\S+)", msg)
        elif msg.startswith("Failed password for"):
            ev, user = "failed", re.search(r"for (\S+)", msg)
        elif msg.startswith("Accepted password for"):
            ev, user = "accepted", re.search(r"for (\S+)", msg)
        elif msg.startswith("Invalid user"):
            ev, user = "invalid_user", re.search(r"Invalid user (\S+)", msg)
        else:
            continue

        rows.append({
            "ts": ts,
            "event": ev,
            "user": user.group(1) if user else None,
            "ip": ip,
        })
    df = pd.DataFrame(rows)
    return df[df["ip"].notna()].reset_index(drop=True)


def featurize(df):
    """Aggregate one feature row per source IP."""
    feats = []
    for ip, g in df.groupby("ip"):
        g = g.sort_values("ts")
        fails = g[g["event"].isin(["failed", "failed_invalid"])]
        succ = g[g["event"] == "accepted"]
        span_s = max((g["ts"].max() - g["ts"].min()).total_seconds(), 1)

        # peak attempts/min via 60s rolling count
        per_min = (g.set_index("ts")
                    .assign(n=1)["n"]
                    .rolling("60s").sum().max())

        # did a success follow >=10 failures from this same IP?
        breach = False
        if not succ.empty and len(fails) >= 10:
            first_succ = succ["ts"].min()
            if (fails["ts"] < first_succ).sum() >= 10:
                breach = True

        feats.append({
            "ip": ip,
            "total": len(g),
            "fails": len(fails),
            "successes": len(succ),
            "fail_ratio": len(fails) / len(g),
            "distinct_users": g["user"].nunique(),
            "invalid_users": g[g["event"].isin(
                ["failed_invalid", "invalid_user"])]["user"].nunique(),
            "peak_per_min": float(per_min),
            "span_min": span_s / 60,
            "off_hours_succ": int(any(t.hour in OFF_HOURS
                                      for t in succ["ts"])),
            "breach_pattern": int(breach),
        })
    return pd.DataFrame(feats)


def run_rules(row):
    """Return list of (tag, severity, reason) for one IP feature row."""
    hits = []
    if row.breach_pattern:
        hits.append(("ATTACK_SUCCESS", "Critical",
                     f"{row.fails} failed logins then a successful one "
                     f"- likely compromised account"))
    if row.fails >= BRUTE_FORCE_FAILS:
        sev = "High" if row.fails < 200 else "Critical"
        hits.append(("BRUTE_FORCE", sev,
                     f"{row.fails} failed logins, peak "
                     f"{row.peak_per_min:.0f}/min"))
    if row.invalid_users >= ENUM_DISTINCT_USERS:
        hits.append(("USER_ENUMERATION", "Medium",
                     f"probed {row.invalid_users} distinct invalid usernames"))
    if row.off_hours_succ and row.fails == 0 and row.successes <= 2:
        hits.append(("OFF_HOURS_LOGIN", "Medium",
                     "successful login from new IP during off-hours"))
    return hits


def analyse(path):
    df = parse(path)
    feats = featurize(df)

    # --- unsupervised anomaly layer ----------------------------------------
    cols = ["total", "fails", "fail_ratio", "distinct_users",
            "invalid_users", "peak_per_min", "span_min"]
    X = feats[cols].fillna(0).values
    iso = IsolationForest(contamination=0.12, random_state=SEED_OK)
    feats["iso_flag"] = (iso.fit_predict(X) == -1).astype(int)
    raw = -iso.score_samples(X)                      # higher = more anomalous
    feats["anomaly"] = ((raw - raw.min()) /
                        (np.ptp(raw) + 1e-9) * 100).round(1)

    # --- combine rules + ML into alerts ------------------------------------
    sev_weight = {"Critical": 100, "High": 75, "Medium": 50, "Low": 25}
    alerts = []
    for row in feats.itertuples():
        hits = run_rules(row)
        # ML caught something the rules missed
        if not hits and row.iso_flag:
            hits.append(("ANOMALY", "Low",
                         f"statistical outlier (score {row.anomaly:.0f}/100)"))
        if not hits:
            continue
        top = max(hits, key=lambda h: sev_weight[h[1]])
        risk = min(100, sev_weight[top[1]] + 0.3 * row.anomaly)
        alerts.append({
            "ip": row.ip,
            "severity": top[1],
            "risk": round(risk),
            "tags": sorted({h[0] for h in hits}),
            "reasons": [h[2] for h in hits],
            "fails": int(row.fails),
            "successes": int(row.successes),
            "anomaly_score": float(row.anomaly),
        })
    alerts.sort(key=lambda a: (-a["risk"]))

    # --- cross-IP correlation: credential stuffing / password spraying -----
    # rules above are per-IP; stuffing hides by spreading low volume across
    # many IPs, so we correlate on the *targeted username* instead.
    fail_ev = df[df["event"].isin(["failed", "failed_invalid"])]
    for user, ips in fail_ev.groupby("user")["ip"].nunique().items():
        if ips >= 15:
            attempts = int((fail_ev["user"] == user).sum())
            alerts.append({
                "ip": f"{ips} distinct IPs",
                "severity": "High",
                "risk": 80,
                "tags": ["CREDENTIAL_STUFFING"],
                "reasons": [f"account '{user}' targeted by {ips} different "
                            f"IPs ({attempts} attempts) - distributed attack"],
                "fails": attempts,
                "successes": 0,
                "anomaly_score": 0.0,
            })
    alerts.sort(key=lambda a: -a["risk"])

    # --- timeline (hourly event buckets) for the dashboard -----------------
    tl = (df.assign(hour=df["ts"].dt.floor("h"))
            .groupby(["hour", "event"]).size().unstack(fill_value=0))
    timeline = [{"t": h.strftime("%m-%d %H:00"),
                 "failed": int(r.get("failed", 0) + r.get("failed_invalid", 0)),
                 "accepted": int(r.get("accepted", 0))}
                for h, r in tl.iterrows()]

    summary = {
        "events": int(len(df)),
        "unique_ips": int(feats["ip"].nunique()),
        "window": f"{df['ts'].min():%b %d %H:%M} - {df['ts'].max():%b %d %H:%M}",
        "alerts": len(alerts),
        "by_severity": {s: sum(a["severity"] == s for a in alerts)
                        for s in ["Critical", "High", "Medium", "Low"]},
        "breaches": sum("ATTACK_SUCCESS" in a["tags"] for a in alerts),
    }
    return {"summary": summary, "alerts": alerts, "timeline": timeline}


SEED_OK = 1453  # keep IsolationForest reproducible

if __name__ == "__main__":
    path = sys.argv[1] if len(sys.argv) > 1 else "sample_auth.log"
    result = analyse(path)
    with open("alerts.json", "w") as f:
        json.dump(result, f, indent=2)

    s = result["summary"]
    print(f"Parsed {s['events']} events from {s['unique_ips']} IPs "
          f"({s['window']})")
    print(f"-> {s['alerts']} alerts | "
          f"{s['by_severity']} | breaches: {s['breaches']}\n")
    for a in result["alerts"][:8]:
        print(f"  [{a['severity']:8}] risk {a['risk']:3}  {a['ip']:16} "
              f"{','.join(a['tags'])}")
