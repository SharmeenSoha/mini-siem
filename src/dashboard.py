"""
dashboard.py - Build an HTML dashboard from the mini-siem database.

Reads alerts and events from data/siem.db, works out the numbers, and writes
ONE self-contained web page (no internet or extra installs needed to view it).

By default the page is written to docs/index.html, which GitHub Pages can
publish as a live website straight from the repo.

Usage:
    python src/dashboard.py
    python src/dashboard.py --out docs/index.html
"""

import argparse
import json
import sqlite3
from datetime import datetime, timedelta
from pathlib import Path

from evaluate import alert_ips, score

ATTACK_NAMES = {
    "ssh_brute_force": "SSH brute force", "ssh_password_spray": "Password spraying",
    "ssh_user_enumeration": "Username enumeration", "web_sqli": "SQL injection",
    "web_xss": "Cross-site scripting", "web_path_traversal": "Path traversal",
    "web_scan": "Web scanning", "web_login_brute_force": "Web login brute force",
    "ssh_low_and_slow": "Low-and-slow brute force", "ssh_distributed_brute_force": "Botnet brute force",
    "web_sqli_obfuscated": "Obfuscated SQL injection", "web_xss_obfuscated": "Obfuscated XSS",
    "web_stealth_scan": "Stealth scan",
}

SEVERITIES = ["critical", "high", "medium", "low"]


def hourly_counts(conn, sql, start, hours):
    """Count events per hour. Returns a list with one number per hour."""
    counts = [0] * hours
    for (ts,) in conn.execute(sql):
        i = int((datetime.strptime(ts, "%Y-%m-%d %H:%M:%S") - start).total_seconds() // 3600)
        if 0 <= i < hours:
            counts[i] += 1
    return counts


def collect(conn):
    conn.row_factory = sqlite3.Row
    alerts = [dict(r) for r in conn.execute("SELECT * FROM alerts ORDER BY alert_id")]
    labels = [dict(r) for r in conn.execute("SELECT * FROM labels")]

    first = conn.execute("SELECT MIN(ts) FROM (SELECT ts FROM auth_events UNION ALL SELECT ts FROM web_events)").fetchone()[0]
    last = conn.execute("SELECT MAX(ts) FROM (SELECT ts FROM auth_events UNION ALL SELECT ts FROM web_events)").fetchone()[0]
    start = datetime.strptime(first, "%Y-%m-%d %H:%M:%S").replace(minute=0, second=0)
    end = datetime.strptime(last, "%Y-%m-%d %H:%M:%S")
    hours = int((end - start).total_seconds() // 3600) + 1

    timeline = {
        "hours": [(start + timedelta(hours=h)).strftime("%Y-%m-%d %H:00") for h in range(hours)],
        "series": [
            {"name": "Failed SSH logins",
             "values": hourly_counts(conn, "SELECT ts FROM auth_events WHERE event='failed_password'", start, hours)},
            {"name": "Web errors (4xx)",
             "values": hourly_counts(conn, "SELECT ts FROM web_events WHERE status BETWEEN 400 AND 499", start, hours)},
        ],
    }

    by_rule = {}
    for a in alerts:
        key = (a["rule_id"], a["rule_name"], a["mitre_technique"])
        by_rule[key] = by_rule.get(key, 0) + 1
    rules = [{"label": name, "rule_id": rid, "technique": tech, "value": n}
             for (rid, name, tech), n in sorted(by_rule.items(), key=lambda kv: -kv[1])]

    results, false_alarms = score(alerts, labels)

    totals = {
        "auth_events": conn.execute("SELECT COUNT(*) FROM auth_events").fetchone()[0],
        "web_events": conn.execute("SELECT COUNT(*) FROM web_events").fetchone()[0],
        "attackers": len(set().union(*(alert_ips(a) for a in alerts))) if alerts else 0,
    }

    return {
        "generated": datetime.now().strftime("%Y-%m-%d %H:%M"),
        "window": [first, last],
        "totals": totals,
        "severity": {s: sum(a["severity"] == s for a in alerts) for s in SEVERITIES},
        "evaluation": {"attacks": len(results), "caught": sum(r["caught"] for r in results),
                       "alerts": len(alerts), "true_alerts": len(alerts) - len(false_alarms)},
        "rules": rules,
        "timeline": timeline,
        "alerts": alerts,
        "ml": collect_ml(conn, alerts, labels),
    }


def collect_ml(conn, alerts, labels):
    """ML results, if ml_detect.py has been run on this database. Otherwise None."""
    try:
        results = [dict(r) for r in conn.execute("SELECT * FROM ml_scores")]
    except sqlite3.OperationalError:
        return None
    from ml_detect import comparison, ml_catches   # needs scikit-learn, so only imported here
    per_type, flags, false_flags = comparison(alerts, labels, results)
    false_keys = {(f["source"], f["src_ip"], f["day"]) for f in false_flags}
    top = sorted(flags, key=lambda r: -r["score"])
    # Show the most unusual flags, plus the top few false alarms so viewers see both
    shown = top[:5] + [f for f in top if (f["source"], f["src_ip"], f["day"]) in false_keys][:3]
    seen, rows = set(), []
    for f in shown:
        k = (f["source"], f["src_ip"], f["day"])
        if k not in seen:
            seen.add(k)
            rows.append({**f, "attacker": k not in false_keys})
    totals = {k: sum(t[k] for t in per_type.values()) for k in ("n", "rules", "ml", "either")}
    return {
        "by_type": [{"label": ATTACK_NAMES.get(a, a), **t} for a, t in per_type.items()],
        "totals": totals,
        "flags": len(flags), "false_flags": len(false_flags),
        "top_flags": sorted(rows, key=lambda r: -r["score"]),
    }


def main():
    p = argparse.ArgumentParser(description="Build the HTML dashboard.")
    p.add_argument("--db", type=Path, default=Path("data/siem.db"))
    p.add_argument("--out", type=Path, default=Path("docs/index.html"))
    args = p.parse_args()

    conn = sqlite3.connect(args.db)
    try:
        data = collect(conn)
    except sqlite3.OperationalError:
        raise SystemExit("No alerts yet. Run: python src/detect.py")
    conn.close()

    template = (Path(__file__).parent / "dashboard_template.html").read_text(encoding="utf-8")
    # Escape "</" so data can never close the <script> tag early
    payload = json.dumps(data).replace("</", "<\\/")
    html = template.replace("__DATA__", payload)

    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(html, encoding="utf-8")
    print(f"Dashboard written to {args.out.resolve()}")
    if data["ml"] is None:
        print("(No ML results found, so the ML section is hidden. Run src/ml_detect.py first to include it.)")
    print("Open it in your browser (double-click the file).")


if __name__ == "__main__":
    main()
