"""
evaluate.py - Mark the detection rules against the answer sheet.

Compares the alerts raised by detect.py with labels.csv (the attacks that
generate_logs.py actually hid in the logs) and reports:

  * Recall    - of the real attacks, how many did we catch?
  * Precision - of the alerts we raised, how many were about real attacks?
  * Whether each attack was caught by the rule built for that attack type.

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
}


def overlaps(alert, label):
    """Same IP, and the alert's time range overlaps the attack's time range."""
    return (alert["src_ip"] == label["src_ip"]
            and alert["first_seen"] <= label["end_ts"]
            and alert["last_seen"] >= label["start_ts"])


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

    # --- Recall: was each real attack caught? ---------------------------------
    print("ATTACK-BY-ATTACK RESULTS")
    print(f"{'attack type':24}{'attacker IP':16}{'caught?':10}{'right rule?':13}rules fired")
    print("-" * 80)
    caught = right_rule = 0
    per_type = {}
    for lab in labels:
        fired = {a["rule_id"] for a in alerts if overlaps(a, lab)}
        hit = bool(fired)
        correct = bool(fired & EXPECTED_RULES.get(lab["attack_type"], set()))
        caught += hit
        right_rule += correct
        t = per_type.setdefault(lab["attack_type"], [0, 0])
        t[0] += 1
        t[1] += hit
        print(f"{lab['attack_type']:24}{lab['src_ip']:16}{'yes' if hit else 'MISSED':10}"
              f"{'yes' if correct else 'no':13}{', '.join(sorted(fired)) or '-'}")

    # --- Precision: was each alert about a real attack? -----------------------
    false_alarms = [a for a in alerts if not any(overlaps(a, lab) for lab in labels)]
    true_alerts = len(alerts) - len(false_alarms)

    recall = caught / len(labels) if labels else 0
    precision = true_alerts / len(alerts) if alerts else 0

    print("\nRECALL BY ATTACK TYPE")
    for attack, (total, hit) in sorted(per_type.items()):
        print(f"  {attack:24}{hit}/{total}")

    print("\nSUMMARY")
    print(f"  Attacks hidden in logs     : {len(labels)}")
    print(f"  Attacks detected (recall)  : {caught}/{len(labels)} = {recall:.0%}")
    print(f"  ...by the intended rule    : {right_rule}/{len(labels)}")
    print(f"  Alerts raised              : {len(alerts)}")
    print(f"  Alerts on real attacks     : {true_alerts}/{len(alerts)} = {precision:.0%} precision")
    print(f"  False alarms               : {len(false_alarms)}")
    for a in false_alarms:
        print(f"    - {a['alert_id']} {a['rule_id']} {a['src_ip']} {a['summary'][:60]}")


if __name__ == "__main__":
    main()
