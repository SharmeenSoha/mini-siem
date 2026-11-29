# mini-siem

A lightweight Security Information and Event Management (SIEM) pipeline in Python. It ingests SSH and web server logs, stores them in SQL, detects common attacks with rules mapped to MITRE ATT&CK, and reports alerts on a dashboard.

> **Status:** in progress. Step 2 of 8 (log generation) is done.

## Why

SOC analysts spend most of their time turning raw logs into decisions: is this traffic normal, or is someone attacking us? This project builds that workflow end to end, so every detection can be checked against known ground truth.

## How it works

```
 log sources ──► parser ──► SQLite ──► detection rules ──► alerts ──► dashboard
 (auth, web)                            (ATT&CK-mapped)    (severity)
```

## Data

The project uses synthetic logs, so it never touches real users or systems. `src/generate_logs.py` writes:

| File | Format | Contents |
|------|--------|----------|
| `auth.log` | OpenSSH / syslog | Staff logins, typos, and SSH attacks |
| `access.log` | Apache combined | Shop browsing traffic and web attacks |
| `labels.csv` | CSV | Ground truth: attacker IP, attack type, time window |

All IPs come from reserved documentation (RFC 5737) and private (RFC 1918) ranges.

### Simulated attacks

| Attack | Log | MITRE ATT&CK |
|--------|-----|--------------|
| SSH brute force (incl. one successful) | auth | T1110.001 Password Guessing |
| SSH password spraying | auth | T1110.003 Password Spraying |
| SSH username enumeration | auth | T1110 Brute Force |
| Web login brute force | access | T1110.001 Password Guessing |
| SQL injection | access | T1190 Exploit Public-Facing Application |
| Cross-site scripting | access | T1190 Exploit Public-Facing Application |
| Path traversal | access | T1190 Exploit Public-Facing Application |
| Directory / vulnerability scanning | access | T1595 Active Scanning |

## Quick start

```bash
python -m venv .venv
.venv\Scripts\activate          # Windows  (macOS/Linux: source .venv/bin/activate)
python src/generate_logs.py --days 3 --seed 42
```

Options: `--days` (length of log period), `--seed` (repeatable output), `--start YYYY-MM-DD`, `--out` (folder).

## Roadmap

- [x] Project setup
- [x] Synthetic log generator with ground-truth labels
- [ ] Log parser and SQLite storage
- [ ] Detection rules mapped to MITRE ATT&CK
- [ ] Alerting with severity scoring
- [ ] Dashboard
- [ ] ML anomaly detection compared against rule-based detections
- [ ] Evaluation write-up (precision / recall against ground truth)

## Ethics

All data is synthetic. No tool in this repo scans or attacks real systems.
