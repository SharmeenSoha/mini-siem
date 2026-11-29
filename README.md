# mini-siem

A lightweight Security Information and Event Management (SIEM) pipeline in Python. It ingests SSH and web server logs, stores them in SQL, detects common attacks with rules mapped to MITRE ATT&CK, and reports alerts on a dashboard.

> **Status:** in progress. Steps 1–3 of 8 are done: log generation, parsing, SQL storage.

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
python src/generate_logs.py --days 3 --seed 42   # 1. create logs
python src/parse_logs.py                          # 2. load them into data/siem.db
python src/query.py --file queries/investigate.sql  # 3. run investigation queries
```

Generator options: `--days` (length of log period), `--seed` (repeatable output), `--start YYYY-MM-DD`, `--out` (folder).

No third-party packages are needed so far; everything uses the Python standard library.

## Database

`src/parse_logs.py` uses regular expressions to split each log line into fields and stores them in SQLite:

| Table | One row per | Key columns |
|-------|-------------|-------------|
| `auth_events` | SSH log line | `ts`, `event` (failed_password / accepted / invalid_user / session_opened), `username`, `invalid_user`, `src_ip` |
| `web_events` | Web request | `ts`, `src_ip`, `method`, `path`, `query` (URL-decoded), `status`, `user_agent` |
| `labels` | Simulated attack | `attack_type`, `src_ip`, `start_ts`, `end_ts` |

Parsing details:
- **Missing year:** syslog timestamps have no year. The parser assumes the current year and rolls back one year if that would put an event in the future.
- **URL decoding:** payloads such as `%27%20OR%201%3D1` are decoded to `' OR 1=1` so detection rules see what the attacker sent. The original encoded form is kept in `raw_target`.
- **No silent data loss:** lines that do not match a known format are counted and reported.
- Every row keeps the original `raw` line as evidence.

## Roadmap

- [x] Project setup
- [x] Synthetic log generator with ground-truth labels
- [x] Log parser and SQLite storage
- [ ] Detection rules mapped to MITRE ATT&CK
- [ ] Alerting with severity scoring
- [ ] Dashboard
- [ ] ML anomaly detection compared against rule-based detections
- [ ] Evaluation write-up (precision / recall against ground truth)

## Ethics

All data is synthetic. No tool in this repo scans or attacks real systems.
