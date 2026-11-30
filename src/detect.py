"""
detect.py - Detection rules for mini-siem.

Reads parsed events from data/siem.db, runs every detection rule, and writes
the resulting alerts to an `alerts` table and to data/alerts.csv.

Two families of rules, the same two that real SIEMs use:
  * Behavioural (threshold) rules - count events from one IP that happen close
    together in time ("bursts") and alert when the count is suspicious.
  * Signature rules - look for known-bad text patterns in web requests.

Each rule has an ID, a severity, and a MITRE ATT&CK technique.

Usage:
    python src/detect.py
    python src/detect.py --original    # the first 10 rules only, before evasion testing
"""

import argparse
import csv
import re
import sqlite3
from datetime import datetime, timedelta
from pathlib import Path
from urllib.parse import unquote_plus

SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3}

# ---------------------------------------------------------------------------
# Tunable thresholds. Changing these trades missed attacks for false alarms.
# ---------------------------------------------------------------------------
BURST_GAP = timedelta(minutes=10)    # events further apart than this start a new burst

BRUTE_FORCE_MIN_FAILURES = 20        # SSH-001: failures in one burst
BRUTE_FORCE_MAX_ACCOUNTS = 2         #          ...aimed at only one or two accounts
SUCCESS_AFTER_FAILURES = 10          # SSH-002: failures before a successful login
SUCCESS_LOOKBACK = timedelta(hours=1)
SPRAY_MIN_ACCOUNTS = 8               # SSH-003: many accounts in one burst...
SPRAY_MIN_TRIES_PER_ACCOUNT = 1.5    #          ...each tried more than once on average
ENUM_MIN_INVALID_USERS = 8           # SSH-004: many non-existent usernames, ~once each
WEB_LOGIN_MIN_FAILURES = 20          # WEB-005: failed logins (HTTP 401) in one burst
SCAN_MIN_NOT_FOUND = 15              # WEB-004: 404 responses in one burst

# Rules added after testing against evasive attacks (generate_logs.py --hard)
SLOW_BURST_GAP = timedelta(minutes=30)   # SSH-005: look for patient attackers over longer gaps
SLOW_MIN_FAILURES = 15
SLOW_MIN_AVG_INTERVAL = timedelta(minutes=5)   # slower than this = deliberately paced
DISTRIBUTED_MIN_IPS = 10             # SSH-006: one account attacked from many IPs...
DISTRIBUTED_MAX_PER_IP = 5           #          ...each making only a few guesses
SLOW_SCAN_GAP = timedelta(hours=1)   # WEB-007: 404s spread out over hours

# Signatures for web attacks, checked against the NORMALISED request (see normalise()).
SIGNATURES = {
    "WEB-001": re.compile(
        r"union\s+(all\s+)?select|'\s*(or|and)\s+['\d]|'\s*\|\||;\s*drop\s+table"
        r"|sleep\s*\(\d+\)|'\s*(--|#)",
        re.IGNORECASE),
    "WEB-002": re.compile(
        r"<\s*(script|iframe|svg|img|body|details|object|embed)\b|\bon[a-z]+\s*=|javascript\s*:",
        re.IGNORECASE),
    "WEB-003": re.compile(
        r"\.\.[/\\]|/etc/(passwd|shadow)|win\.ini",
        re.IGNORECASE),
}

# The first version of the signatures (step 4), kept so the benchmark can measure
# how the rules performed before evasion testing. Not used unless --original.
ORIGINAL_SIGNATURES = {
    "WEB-001": re.compile(
        r"union\s+select|'\s*(or|and)\s+['\d]|;\s*drop\s+table|sleep\s*\(\d+\)|'\s*--",
        re.IGNORECASE),
    "WEB-002": re.compile(r"<\s*script|on(error|load)\s*=|javascript:|<\s*(svg|img)\b", re.IGNORECASE),
    "WEB-003": re.compile(r"\.\.[/\\]|/etc/(passwd|shadow)|win\.ini", re.IGNORECASE),
}
ADDED_AFTER_EVASION_TESTING = {"SSH-005", "SSH-006", "WEB-007"}

KNOWN_TOOL_AGENTS = re.compile(r"sqlmap|nikto|nmap|gobuster|dirbuster|masscan|wpscan", re.IGNORECASE)

RULES = {
    "SSH-001": ("SSH brute force", "high", "T1110.001", "Brute Force: Password Guessing"),
    "SSH-002": ("Successful login after brute force", "critical", "T1110.001", "Brute Force: Password Guessing"),
    "SSH-003": ("SSH password spraying", "high", "T1110.003", "Brute Force: Password Spraying"),
    "SSH-004": ("SSH username enumeration", "medium", "T1110", "Brute Force"),
    "WEB-001": ("SQL injection attempt", "high", "T1190", "Exploit Public-Facing Application"),
    "WEB-002": ("Cross-site scripting attempt", "medium", "T1190", "Exploit Public-Facing Application"),
    "WEB-003": ("Path traversal attempt", "high", "T1190", "Exploit Public-Facing Application"),
    "WEB-004": ("Web scanning / directory brute force", "medium", "T1595", "Active Scanning"),
    "WEB-005": ("Web login brute force", "high", "T1110.001", "Brute Force: Password Guessing"),
    "WEB-006": ("Known attack tool user agent", "low", "T1595", "Active Scanning"),
    "SSH-005": ("Low-and-slow SSH brute force", "high", "T1110.001", "Brute Force: Password Guessing"),
    "SSH-006": ("Distributed SSH brute force (botnet)", "high", "T1110.001", "Brute Force: Password Guessing"),
    "WEB-007": ("Slow / stealth web scanning", "medium", "T1595", "Active Scanning"),
}


def normalise(text):
    """
    Undo common tricks attackers use to hide payloads from text patterns:
      * URL-encoding applied twice or more (%2527 -> %27 -> ')
      * SQL comments used instead of spaces (UNION/**/SELECT)
      * HTML entities (&colon; -> :)
    """
    for _ in range(3):                      # decode until nothing changes
        decoded = unquote_plus(text)
        if decoded == text:
            break
        text = decoded
    text = re.sub(r"/\*.*?\*/", " ", text)   # /**/ comments -> space
    text = text.replace("&colon;", ":").replace("&lt;", "<").replace("&gt;", ">")
    return re.sub(r"\s+", " ", text)


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------
def ts(value):
    return datetime.strptime(value, "%Y-%m-%d %H:%M:%S")


def bursts(rows, gap=BURST_GAP):
    """
    Split one IP's events (sorted by time) into bursts: groups where each event
    is within `gap` of the previous one. A brute-force attack is one tight burst;
    a member of staff mistyping twice on Monday and once on Wednesday is not.
    """
    group = []
    for row in rows:
        if group and ts(row["ts"]) - ts(group[-1]["ts"]) > gap:
            yield group
            group = []
        group.append(row)
    if group:
        yield group


def by_ip(rows):
    out = {}
    for r in rows:
        out.setdefault(r["src_ip"], []).append(r)
    return out


def make_alert(rule_id, src_ip, events, summary, related_ips=None):
    name, severity, technique, technique_name = RULES[rule_id]
    return {
        "related_ips": ",".join(sorted(related_ips)) if related_ips else src_ip,
        "rule_id": rule_id, "rule_name": name, "severity": severity,
        "mitre_technique": technique, "mitre_name": technique_name,
        "src_ip": src_ip, "first_seen": events[0]["ts"], "last_seen": events[-1]["ts"],
        "event_count": len(events), "summary": summary,
    }


# ---------------------------------------------------------------------------
# SSH rules
# ---------------------------------------------------------------------------
def ssh_rules(conn):
    alerts = []
    failures = conn.execute(
        "SELECT ts, src_ip, username, invalid_user FROM auth_events "
        "WHERE event = 'failed_password' ORDER BY src_ip, ts").fetchall()

    for ip, rows in by_ip(failures).items():
        for burst in bursts(rows):
            n = len(burst)
            users = {r["username"] for r in burst}
            invalid = {r["username"] for r in burst if r["invalid_user"]}
            tries_per_account = n / len(users)

            if n >= BRUTE_FORCE_MIN_FAILURES and len(users) <= BRUTE_FORCE_MAX_ACCOUNTS:
                alerts.append(make_alert("SSH-001", ip, burst,
                    f"{n} failed logins for {', '.join(sorted(users))} in "
                    f"{duration(burst)}"))

            elif len(users) >= SPRAY_MIN_ACCOUNTS and tries_per_account >= SPRAY_MIN_TRIES_PER_ACCOUNT:
                alerts.append(make_alert("SSH-003", ip, burst,
                    f"{n} failed logins across {len(users)} accounts "
                    f"({tries_per_account:.1f} tries each) in {duration(burst)}"))

            elif len(invalid) >= ENUM_MIN_INVALID_USERS:
                alerts.append(make_alert("SSH-004", ip, burst,
                    f"Tried {len(invalid)} non-existent usernames in {duration(burst)}: "
                    f"{', '.join(sorted(invalid)[:6])}..."))

    # SSH-005: patient attackers who space guesses out so they never form a burst.
    for ip, rows in by_ip(failures).items():
        for slow in bursts(rows, gap=SLOW_BURST_GAP):
            n = len(slow)
            if n < SLOW_MIN_FAILURES:
                continue
            avg_gap = (ts(slow[-1]["ts"]) - ts(slow[0]["ts"])) / (n - 1)
            if avg_gap >= SLOW_MIN_AVG_INTERVAL:   # fast attacks are already SSH-001
                users = {r["username"] for r in slow}
                alerts.append(make_alert("SSH-005", ip, slow,
                    f"{n} failed logins for {', '.join(sorted(users))} spread over "
                    f"{duration(slow)} (one every ~{int(avg_gap.total_seconds() // 60)} min)"))

    # SSH-006: one account attacked from many IPs at once, each IP staying quiet.
    by_user = {}
    for r in sorted(failures, key=lambda r: r["ts"]):
        by_user.setdefault(r["username"], []).append(r)
    for user, rows in by_user.items():
        for burst in bursts(rows):
            per_ip = {}
            for r in burst:
                per_ip[r["src_ip"]] = per_ip.get(r["src_ip"], 0) + 1
            # Only count the QUIET IPs. A loud attacker hitting the same account at the
            # same time gets its own SSH-001 alert, and must not hide the botnet.
            quiet = {ip for ip, n in per_ip.items() if n <= DISTRIBUTED_MAX_PER_IP}
            if len(quiet) >= DISTRIBUTED_MIN_IPS:
                events = [r for r in burst if r["src_ip"] in quiet]
                alerts.append(make_alert("SSH-006", f"{len(quiet)} IPs", events,
                    f"Account '{user}' hit by {len(events)} failed logins from {len(quiet)} "
                    f"different IPs in {duration(events)} (max {max(per_ip[i] for i in quiet)} per IP)",
                    related_ips=quiet))

    # SSH-002: a successful login from an IP that was failing a lot just before.
    for login in conn.execute(
            "SELECT ts, src_ip, username, auth_method FROM auth_events "
            "WHERE event = 'accepted' ORDER BY ts").fetchall():
        since = (ts(login["ts"]) - SUCCESS_LOOKBACK).strftime("%Y-%m-%d %H:%M:%S")
        prior = conn.execute(
            "SELECT ts FROM auth_events WHERE event = 'failed_password' "
            "AND src_ip = ? AND ts BETWEEN ? AND ? ORDER BY ts",
            (login["src_ip"], since, login["ts"])).fetchall()
        if len(prior) >= SUCCESS_AFTER_FAILURES:
            events = list(prior) + [login]
            alerts.append(make_alert("SSH-002", login["src_ip"], events,
                f"Logged in as '{login['username']}' ({login['auth_method']}) after "
                f"{len(prior)} failed attempts. Treat this account as compromised."))
    return alerts


# ---------------------------------------------------------------------------
# Web rules
# ---------------------------------------------------------------------------
def web_rules(conn, original=False):
    alerts = []
    events = conn.execute(
        "SELECT ts, src_ip, method, path, query, status, user_agent FROM web_events "
        "ORDER BY src_ip, ts").fetchall()

    for ip, rows in by_ip(events).items():
        # Signature rules: group matching requests per IP into bursts, one alert each.
        signatures = ORIGINAL_SIGNATURES if original else SIGNATURES
        clean = (lambda text: text) if original else normalise
        for rule_id, pattern in signatures.items():
            hits = [r for r in rows if pattern.search(clean(f"{r['path']}?{r['query'] or ''}"))]
            for burst in bursts(hits):
                example = clean(f"{burst[0]['path']}?{burst[0]['query'] or ''}").rstrip("?")
                alerts.append(make_alert(rule_id, ip, burst,
                    f"{len(burst)} malicious requests, e.g. {example[:80]}"))

        # Behavioural rules
        not_found = [r for r in rows if r["status"] == 404]
        for burst in bursts(not_found):
            if len(burst) >= SCAN_MIN_NOT_FOUND:
                paths = sorted({r["path"] for r in burst})
                alerts.append(make_alert("WEB-004", ip, burst,
                    f"{len(burst)} 'not found' responses for {len(paths)} different paths "
                    f"in {duration(burst)}, e.g. {', '.join(paths[:4])}"))

        # WEB-007: the same scanning, slowed down to hide among normal traffic.
        for slow in bursts(not_found, gap=SLOW_SCAN_GAP):
            n = len(slow)
            if n >= SCAN_MIN_NOT_FOUND and (ts(slow[-1]["ts"]) - ts(slow[0]["ts"])) / (n - 1) >= timedelta(minutes=1):
                paths = sorted({r["path"] for r in slow})
                alerts.append(make_alert("WEB-007", ip, slow,
                    f"{n} 'not found' responses spread over {duration(slow)}, "
                    f"e.g. {', '.join(paths[:4])}"))

        failed_logins = [r for r in rows
                         if r["method"] == "POST" and r["path"] == "/login" and r["status"] == 401]
        for burst in bursts(failed_logins):
            if len(burst) >= WEB_LOGIN_MIN_FAILURES:
                alerts.append(make_alert("WEB-005", ip, burst,
                    f"{len(burst)} failed web logins in {duration(burst)}"))

        tool_hits = [r for r in rows if KNOWN_TOOL_AGENTS.search(r["user_agent"] or "")]
        for burst in bursts(tool_hits):
            alerts.append(make_alert("WEB-006", ip, burst,
                f"User agent identifies an attack tool: {burst[0]['user_agent'][:60]}"))
    return alerts


def duration(events):
    secs = int((ts(events[-1]["ts"]) - ts(events[0]["ts"])).total_seconds())
    if secs >= 3600:
        return f"{secs // 3600}h {secs % 3600 // 60}m"
    return f"{secs // 60}m {secs % 60}s" if secs >= 60 else f"{secs}s"


# ---------------------------------------------------------------------------
# Output
# ---------------------------------------------------------------------------
ALERT_COLUMNS = ["alert_id", "severity", "rule_id", "rule_name", "mitre_technique", "mitre_name",
                 "src_ip", "related_ips", "first_seen", "last_seen", "event_count", "summary"]


def save(conn, alerts, csv_path):
    conn.executescript("""
        DROP TABLE IF EXISTS alerts;
        CREATE TABLE alerts (
            alert_id TEXT PRIMARY KEY, severity TEXT, rule_id TEXT, rule_name TEXT,
            mitre_technique TEXT, mitre_name TEXT, src_ip TEXT, related_ips TEXT,
            first_seen TEXT, last_seen TEXT, event_count INTEGER, summary TEXT
        );""")
    conn.executemany(
        f"INSERT INTO alerts VALUES ({', '.join('?' * len(ALERT_COLUMNS))})",
        [tuple(a[c] for c in ALERT_COLUMNS) for a in alerts])
    conn.commit()
    with open(csv_path, "w", encoding="utf-8", newline="") as f:
        w = csv.DictWriter(f, fieldnames=ALERT_COLUMNS, extrasaction="ignore")
        w.writeheader()
        w.writerows(alerts)


def run_rules(conn, original=False):
    """Run every rule and return the alerts, most urgent first, with IDs assigned."""
    conn.row_factory = sqlite3.Row  # lets us use row["column_name"]
    alerts = ssh_rules(conn) + web_rules(conn, original)
    if original:
        alerts = [a for a in alerts if a["rule_id"] not in ADDED_AFTER_EVASION_TESTING]
    alerts.sort(key=lambda a: (SEVERITY_ORDER[a["severity"]], a["first_seen"]))
    for i, a in enumerate(alerts, start=1):
        a["alert_id"] = f"ALR-{i:04d}"
    return alerts


def main():
    p = argparse.ArgumentParser(description="Run detection rules and raise alerts.")
    p.add_argument("--db", type=Path, default=Path("data/siem.db"))
    p.add_argument("--csv", type=Path, default=Path("data/alerts.csv"))
    p.add_argument("--original", action="store_true",
                   help="run the original 10 rules (before evasion testing) for comparison")
    args = p.parse_args()
    if not args.db.exists():
        raise SystemExit(f"No database at {args.db}. Run: python src/parse_logs.py")

    conn = sqlite3.connect(args.db)
    alerts = run_rules(conn, args.original)
    save(conn, alerts, args.csv)
    conn.close()

    counts = {s: sum(a["severity"] == s for a in alerts) for s in SEVERITY_ORDER}
    print(f"{len(alerts)} alerts raised: " + ", ".join(f"{n} {s}" for s, n in counts.items()))
    print()
    for a in alerts:
        print(f"[{a['severity'].upper():8}] {a['alert_id']}  {a['rule_id']}  {a['src_ip']:15}  "
              f"{a['first_seen']}  {a['rule_name']}")
        print(f"{'':12}{a['summary']}")
    print(f"\nSaved to the 'alerts' table and {args.csv}")
    if args.original:
        print("Note: these are the ORIGINAL rules. Run without --original to restore the current ones.")


if __name__ == "__main__":
    main()
