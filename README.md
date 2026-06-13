# BeaconWatch — Hybrid Threat Detection Engine for SSH Logs

A self-contained threat detection engine that applies SIEM-style hybrid
detection to Linux SSH authentication logs (`/var/log/auth.log`). It parses
and correlates authentication events, scores each source by risk, and surfaces
the results on a live SOC-style console.

The detection layer combines deterministic rules for known attack patterns
with an unsupervised **Isolation Forest** that flags the anomalies no rule was
written for.

![dashboard](preview.png)

## Detection coverage

| Detector | Type | Catches |
|---|---|---|
| Account takeover | rule + correlation | many failed logins from one IP **followed by a success** — likely compromise |
| Brute force | rule | high-volume failed logins from a single IP (with peak rate) |
| Credential stuffing | cross-IP correlation | one account hit by **many different IPs**, low volume each (evades per-IP thresholds) |
| User enumeration | rule | one IP probing many distinct invalid usernames |
| Off-hours access | rule | a valid login from a new IP during the 00:00–06:00 window |
| Statistical anomaly | IsolationForest | sources whose behaviour is an outlier even when no rule fired |

The defining capability is **cross-source correlation**. A low-and-slow
credential-stuffing campaign spread across 40 IPs never trips a per-IP
threshold, so the engine correlates on the *targeted username* instead — the
reasoning that separates threat detection from a log grep.

## Architecture

```
auth.log ──► parse ──► per-IP feature matrix ──► rule engine ──┐
                                            └─► IsolationForest ─┴─► scored alerts ──► console
```

1. **Parse** — regex-extract structured events (failed / accepted / invalid user, source IP, username, timestamp).
2. **Featurize** — aggregate per source IP: fail ratio, distinct users probed, peak attempts/min, off-hours flag, post-failure success flag, and more.
3. **Detect** — rules emit tagged hits with severity; IsolationForest scores each IP's feature vector for anomalousness.
4. **Score** — combine into a 0–100 risk value, rank, and render.

## Run it

```bash
pip install pandas scikit-learn numpy

python3 generate_logs.py          # writes sample_auth.log (synthetic, with attacks)
python3 siem.py sample_auth.log   # writes alerts.json + prints a summary
python3 build_dashboard.py        # writes dashboard.html (open in a browser)
```

Run it against real logs by pointing the engine at your own file:
`python3 siem.py /var/log/auth.log`.

## Sample output

```
Parsed 812 events from 47 IPs (Jun 10 08:21 - Jun 12 02:14)
-> 10 alerts | {'Critical': 2, 'High': 4, 'Medium': 2, 'Low': 2} | breaches: 1
  [Critical] risk 100  188.166.30.244   ATTACK_SUCCESS,BRUTE_FORCE
  [Critical] risk 100  45.137.22.91     BRUTE_FORCE
  [High    ] risk  80  32 distinct IPs  CREDENTIAL_STUFFING
  [Medium  ] risk  80  104.248.99.7     USER_ENUMERATION
  [Medium  ] risk  74  202.61.7.130     OFF_HOURS_LOGIN
```

## Tech

Python · pandas · scikit-learn (IsolationForest) · vanilla HTML/SVG console
(no framework, no build step, no external dependency for data rendering).

## Roadmap

- Additional sources: web access logs (path scanning, SQLi probes), firewall logs
- GeoIP enrichment + impossible-travel detection
- Streaming ingestion (Kafka consumer) for near-real-time alerting
- Notification sink (webhook / e-mail) for Critical alerts

## Author

**Yusuf Buğra Sancaktar** — Software Engineering student
GitHub: [@yusufbugrasancaktar](https://github.com/yusufbugrasancaktar)

Synthetic data only — no real hosts or credentials are involved.

## License

MIT
