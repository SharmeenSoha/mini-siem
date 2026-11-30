# mini-siem

A lightweight Security Information and Event Management (SIEM) pipeline in Python. It ingests SSH and web server logs, stores them in SQL, detects attacks with rules mapped to MITRE ATT&CK, compares those rules against an unsupervised ML anomaly detector, and reports alerts on a dashboard.

> **Status:** in progress. All 8 planned steps are done: log generation, parsing, SQL storage, detection rules, alerting, dashboard, evasion testing and ML anomaly detection.

## Why

SOC analysts spend most of their time turning raw logs into decisions: is this traffic normal, or is someone attacking us? This project builds that workflow end to end, so every detection can be checked against known ground truth.

## How it works

```
 log sources ──► parser ──► SQLite ──┬─► detection rules ──► alerts ──► dashboard
 (auth, web)                          │   (ATT&CK-mapped)    (severity)
                                      └─► ML anomaly detector (Isolation Forest)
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

With `--hard`, the generator adds attacks designed to evade the rules above:

| Evasive attack | How it evades | MITRE ATT&CK |
|----------------|---------------|--------------|
| Low-and-slow brute force | One guess every 10–25 minutes, so it never forms a burst | T1110.001 |
| Distributed brute force (botnet) | 25–45 IPs, 1–3 guesses each, so no single IP looks suspicious | T1110.001 |
| Obfuscated SQL injection | `UNION/**/SELECT`, `'\|\|'`, newlines, double URL-encoding (`%2527`), browser user agent | T1190 |
| Obfuscated XSS | Double-encoded `<script>`, uncommon event handlers (`onpageshow`, `ontoggle`), `&colon;` entity | T1190 |
| Stealth scan | Browser user agent, one request every 6–20 minutes | T1595 |

Botnet attacks are labelled with one `attack_id` across all their IPs, so each counts as one attack when scoring.

## Quick start

```bash
python -m venv .venv
.venv\Scripts\activate          # Windows  (macOS/Linux: source .venv/bin/activate)
python src/generate_logs.py --days 3 --seed 42 --hard   # 1. create logs (--hard adds evasive attacks)
python src/parse_logs.py                          # 2. load them into data/siem.db
python src/query.py --file queries/investigate.sql  # 3. run investigation queries
python src/detect.py                              # 4. run detection rules, raise alerts
python src/evaluate.py                            # 5. score alerts against ground truth

# Machine learning (needs: pip install -r requirements.txt)
python src/generate_logs.py --days 7 --seed 1 --baseline --out data/train   # clean training data
python src/parse_logs.py --data data/train
python src/ml_detect.py                           # 6. train on data/train, test on data/

python src/dashboard.py                           # 7. build the dashboard -> docs/index.html
```

Run `ml_detect.py` before `dashboard.py` to include the ML comparison; without it, the dashboard skips that section.

Generator options: `--days` (length of log period), `--seed` (repeatable output), `--start YYYY-MM-DD`, `--out` (folder).

Steps 1–6 use only the Python standard library. The ML step needs scikit-learn and NumPy (`requirements.txt`).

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

## Detection rules

`src/detect.py` runs two families of rules, the same two that production SIEMs use:

- **Behavioural (threshold) rules** group each IP's events into *bursts* (events less than 10 minutes apart), then alert when a burst looks like an attack. Grouping into bursts is what separates an attacker's 100 guesses in 3 minutes from a member of staff mistyping a password twice in a week.
- **Signature rules** match known attack patterns in URL-decoded web requests.

| Rule | Detects | Logic | Severity | ATT&CK |
|------|---------|-------|----------|--------|
| SSH-001 | SSH brute force | ≥20 failures in one burst, aimed at ≤2 accounts | High | T1110.001 |
| SSH-002 | Successful login after brute force | Login from an IP with ≥10 failures in the previous hour | **Critical** | T1110.001 |
| SSH-003 | Password spraying | ≥8 accounts in one burst, ≥1.5 tries per account | High | T1110.003 |
| SSH-004 | Username enumeration | ≥8 non-existent usernames in one burst | Medium | T1110 |
| WEB-001 | SQL injection | `UNION SELECT`, `' OR '1'='1`, `'\|\|`, `; DROP TABLE`, `SLEEP()`, `'--`, `'#` | High | T1190 |
| WEB-002 | Cross-site scripting | Script-capable tags (`<script`, `<iframe`, `<svg`…), any `on*=` handler, `javascript:` | Medium | T1190 |
| WEB-003 | Path traversal | `../`, `..\`, `/etc/passwd`, `win.ini` | High | T1190 |
| WEB-004 | Scanning / directory brute force | ≥15 HTTP 404s in one burst | Medium | T1595 |
| WEB-005 | Web login brute force | ≥20 failed `POST /login` (HTTP 401) in one burst | High | T1110.001 |
| WEB-006 | Known attack tool | User agent matches sqlmap, Nikto, Nmap, gobuster… | Low | T1595 |
| SSH-005 | Low-and-slow brute force | ≥15 failures with gaps under 30 min, averaging ≥5 min apart | High | T1110.001 |
| SSH-006 | Distributed brute force | One account, ≥10 "quiet" IPs (≤5 failures each) in one burst | High | T1110.001 |
| WEB-007 | Slow / stealth scanning | ≥15 HTTP 404s with gaps under 1 hour, averaging ≥1 min apart | Medium | T1595 |

Signature rules run on a **normalised** request: URL-decoded repeatedly until stable, SQL comments (`/**/`) replaced with spaces, and HTML entities such as `&colon;` decoded. This defeats the common obfuscation tricks in one place instead of in every pattern.

Alerts are sorted by severity and saved to the `alerts` table and `data/alerts.csv`. Thresholds are constants at the top of `detect.py`, so the trade-off between missed attacks and false alarms can be tuned in one place.

## Dashboard

`src/dashboard.py` builds a single self-contained HTML page (`docs/index.html`) with no external dependencies:

- Summary tiles: alerts by severity, recall and precision
- Hourly activity chart: failed SSH logins and web 4xx errors, with hover readout
- Alerts per detection rule
- Rules vs machine learning: detection rate per attack type, ML precision, and the ML's most unusual flags with explanations (including false alarms)
- Searchable alert table, filterable by severity
- Light and dark mode

![Dashboard](docs/dashboard.png)

## Results

`src/evaluate.py` matches each alert to the labelled attacks (same IP, overlapping time window) and reports recall and precision.

### Before and after evasion testing

The original 10 rules scored 100% on the standard attacks. Against the evasive attacks they missed most of them:

| Rules | Dataset | Recall | Missed |
|-------|---------|--------|--------|
| Original (10 rules) | 3 days, seed 42, `--hard` | 30/39 = **77%** | all low-and-slow, botnet, stealth-scan and obfuscated XSS attacks; 1 of 3 obfuscated SQLi |
| Original (10 rules) | 7 days × 6 seeds, `--hard` | 79–82% | same pattern |
| Improved (13 rules + normalisation) | 3 days, seed 42, `--hard` | 39/39 = **100%** | – |
| Improved | 7 days × 6 seeds, `--hard` | 522/522 = **100%** | – |
| Improved | 7 days × 6 seeds, standard | 384/384 = 100% | – |

Precision stayed at 100% (no false alarms) in every run.

**A bug found by testing.** In one dataset (seed 7) a botnet attack went undetected. A separate, loud brute force hit the same account at the same time, and the first version of SSH-006 required *every* IP to be quiet, so one loud attacker hid the whole botnet. Attackers use this deliberately as a decoy. The fix: SSH-006 now counts only the quiet IPs, since the loud one already raises its own SSH-001 alert.

## Machine learning: anomaly detection

The rules work because they were written by someone who knew what each attack looks like. `src/ml_detect.py` tests the opposite approach: a model that is **never shown an attack**, learns what normal activity looks like, and flags whatever doesn't fit.

**Method**
- **Unit of analysis:** one IP's activity on one day ("IP-day"). Separate models for SSH and web traffic.
- **Features** (counts are log-scaled):
  - SSH: failures, successes, non-existent usernames, accounts tried, failure ratio, events per active hour, median time between events, share of activity at night
  - Web: requests, error ratio, 404s, 401s, distinct paths, POSTs, longest query string, count of special characters (`' < > ;`, `%xx`, `../`, `/*`), share of static-asset requests, browser user agent share, median gap, night share
- **Model:** scikit-learn `IsolationForest` (300 trees). Anomalies are isolated in fewer random splits than normal points.
- **Training data:** 7 days of attack-free traffic (`--baseline`), a different random seed from every test set, so the model is never tested on data it learned from.
- **Alarm threshold:** set so a chosen percentage of normal training IP-days would score above it (default 2%).
- **Explanations:** each flag lists the features furthest from normal, e.g. `posts high, error_ratio high, asset_share low`.

**Results** on 5 test datasets (7 days each, `--hard`, 435 attacks):

| Detector | Attacks caught | Evasive attacks caught | Precision |
|----------|----------------|------------------------|-----------|
| Original rules (10) | 79–82% | ~25% | 100% |
| Improved rules (13 + normalisation) | 100% | 100% | 100% |
| ML, threshold 5% | 99.5% | – | 66% |
| ML, threshold 2% (default) | 97% | 114/115 = 99% | 79% |
| ML, threshold 1% | 95% | – | 88% |
| ML, threshold 0.5% | 90% | – | 93% |

ML precision is measured per flagged IP-day; rule precision per alert.

**What this shows**
- **ML caught what the original rules missed.** It flagged 99% of the evasive attacks (botnets, low-and-slow, obfuscated payloads, stealth scans) without a single rule written for them. Botnet IPs stand out because they fail and never succeed, a combination normal staff never produce.
- **The price is false alarms.** Every threshold trades missed attacks against false alarms. At the default, roughly 1 in 5 ML flags is a normal user who did something unusual, such as browsing late at night or hitting several broken links.
- **ML is weak where content matters more than behaviour.** Path traversal was caught only 24/35 times at the default threshold: a handful of short requests looks like ordinary browsing, and the model's features only roughly capture the content.
- **Training data has to be clean.** The first version trained on attack-heavy data and caught only 20/39 attacks, missing every brute force. Botnet traffic made "many failed logins" look normal. Isolation Forests assume attacks are rare, so the fix was a clean baseline period, which is also how anomaly detection is deployed in practice.

**Conclusion:** the two approaches complement each other. Rules are precise and explainable for known attacks. ML is a safety net for attacks nobody has written a rule for yet, and its alerts suit a lower-priority "investigate" queue rather than paging someone.

## Limitations

The attacks and the rules were designed by the same person, so these scores show that the rules work as intended, not that they would score the same on real traffic. Known gaps:

- **Thresholds can be learned.** An attacker who stays under 15 guesses per IP per day, or uses more than 5 guesses per botnet IP, avoids SSH-005 and SSH-006 respectively.
- **Signatures are an arms race.** Normalisation handles common encodings, but new payload styles need new patterns.
- **No context.** The rules don't know which IPs are trusted, what time staff usually work, or which accounts matter most.

The ML section above tests whether an anomaly detector that learns "normal" can catch what fixed thresholds miss. It also has synthetic-data limits: for example, staff here only work office hours, which makes `night_share` a cleaner signal than it would be in reality.

## Roadmap

- [x] Project setup
- [x] Synthetic log generator with ground-truth labels
- [x] Log parser and SQLite storage
- [x] Detection rules mapped to MITRE ATT&CK
- [x] Alerting with severity scoring
- [x] Dashboard
- [x] ML anomaly detection compared against rule-based detections
- [x] Evaluation against ground truth (precision / recall)
- [x] Evasive attacks (low-and-slow, botnet, obfuscation, stealth scanning) and improved rules

## Ethics

All data is synthetic. No tool in this repo scans or attacks real systems.
