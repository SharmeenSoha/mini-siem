"""
evaluate.py - Mark the detection rules against the answer sheet.

Compares the alerts raised by detect.py with labels.csv (the attacks that
generate_logs.py actually hid in the logs) and reports:

  * Recall    - of the real attacks, how many did we catch?
  * Precision - of the alerts we raised, how many were about real attacks?
  * Whether each attack was caught by the rule built for that attack type.

One attack can involve many IPs (a botnet). It counts as caught if an alert
covers any of its IPs during the attack.

Usage:
    python src/evaluate.py
"""

import argparse
import sqlite3
from pathlib import Path

# Which rule(s) should fire for each labelled attack type.
EXPECTED_RULES = {
    "ssh_brute_force": {"SSH-001"},
    "ssh_password_spray": {"SSH-003"},
    "ssh_user_enumeration": {"SSH-004"},
    "web_sqli": {"WEB-001"},
    "web_xss": {"WEB-002"},
    "web_path_traversal": {"WEB-003"},
    "web_scan": {"WEB-004"},
    "web_login_brute_force": {"WEB-005"},
    # evasive attacks (generate_logs.py --hard)
    "ssh_low_and_slow": {"SSH-005"},
    "ssh_distributed_brute_force": {"SSH-006"},
    "web_sqli_obfuscated": {"WEB-001"},
    "web_xss_obfuscated": {"WEB-002"},
    "web_stealth_scan": {"WEB-007"},
}


def alert_ips(alert):
    """An alert names one IP, or several (comma-separated) for distributed attacks."""
    keys = alert.keys() if hasattr(alert, "keys") else alert
    if "related_ips" in keys and alert["related_ips"]:
        return set(alert["related_ips"].split(","))
    return {alert["src_ip"]}


def overlaps(alert, label):
    """Alert covers the label's IP, and their time ranges overlap."""
    return (label["src_ip"] in alert_ips(alert)
            and alert["first_seen"] <= label["end_ts"]
            and alert["last_seen"] >= label["start_ts"])


def group_attacks(labels):
    """Group label rows into attacks by attack_id."""
    attacks = {}
    for lab in labels:
        attacks.setdefault(lab["attack_id"], []).append(lab)
    return attacks


def score(alerts, labels):
    """Return per-attack results plus overall numbers. Used by the dashboard too."""
    results = []
    for attack_id, rows in group_attacks(labels).items():
        fired = {a["rule_id"] for a in alerts for lab in rows if overlaps(a, lab)}
        attack_type = rows[0]["attack_type"]
        results.append({
            "attack_id": attack_id, "attack_type": attack_type,
            "src_ip": rows[0]["src_ip"] if len(rows) == 1 else f"{len(rows)} IPs",
            "caught": bool(fired),
            "right_rule": bool(fired & EXPECTED_RULES.get(attack_type, set())),
            "fired": sorted(fired),
        })
    false_alarms = [a for a in alerts if not any(overlaps(a, lab) for lab in labels)]
    return results, false_alarms


def main():
    p = argparse.ArgumentParser(description="Evaluate alerts against ground truth.")
    p.add_argument("--db", type=Path, default=Path("data/siem.db"))
    args = p.parse_args()

    conn = sqlite3.connect(args.db)
    conn.row_factory = sqlite3.Row
    try:
        alerts = conn.execute("SELECT * FROM alerts").fetchall()
    except sqlite3.OperationalError:
        raise SystemExit("No alerts table. Run: python src/detect.py")
    labels = conn.execute("SELECT * FROM labels ORDER BY start_ts").fetchall()
    conn.close()

    results, false_alarms = score(alerts, labels)

    print("ATTACK-BY-ATTACK RESULTS")
    print(f"{'attack type':30}{'attacker IP':16}{'caught?':10}{'right rule?':13}rules fired")
    print("-" * 86)
    for r in results:
        print(f"{r['attack_type']:30}{r['src_ip']:16}{'yes' if r['caught'] else 'MISSED':10}"
              f"{'yes' if r['right_rule'] else 'no':13}{', '.join(r['fired']) or '-'}")

    per_type = {}
    for r in results:
        t = per_type.setdefault(r["attack_type"], [0, 0])
        t[0] += 1
        t[1] += r["caught"]

    caught = sum(r["caught"] for r in results)
    right_rule = sum(r["right_rule"] for r in results)
    true_alerts = len(alerts) - len(false_alarms)
    recall = caught / len(results) if results else 0
    precision = true_alerts / len(alerts) if alerts else 0

    print("\nRECALL BY ATTACK TYPE")
    for attack, (total, hit) in sorted(per_type.items()):
        flag = "" if hit == total else "   <-- gap"
        print(f"  {attack:30}{hit}/{total}{flag}")

    print("\nSUMMARY")
    print(f"  Attacks hidden in logs     : {len(results)}")
    print(f"  Attacks detected (recall)  : {caught}/{len(results)} = {recall:.0%}")
    print(f"  ...by the intended rule    : {right_rule}/{len(results)}")
    print(f"  Alerts raised              : {len(alerts)}")
    print(f"  Alerts on real attacks     : {true_alerts}/{len(alerts)} = {precision:.0%} precision")
    print(f"  False alarms               : {len(false_alarms)}")
    for a in false_alarms:
        print(f"    - {a['alert_id']} {a['rule_id']} {a['src_ip']} {a['summary'][:60]}")


if __name__ == "__main__":
    main()
