"""
ml_detect.py - Unsupervised anomaly detection, compared against the rules.

The rules in detect.py were written by someone who knew what each attack looks
like. This model is never told. It learns what NORMAL activity looks like and
flags whatever doesn't fit, which is how ML is used to catch attacks nobody has
written a rule for yet.

How it works
  1. Summarise each IP's activity per day into numbers ("features"), e.g. how
     many failed logins, how many different accounts, how odd its URLs look.
  2. Train an Isolation Forest on one dataset (the TRAINING data). It is given
     no labels; it simply learns which feature combinations are common.
  3. Score a DIFFERENT dataset (the TEST data) and flag the most unusual IP-days.
  4. Mark the flags against the answer sheet, and compare with the rules.

Training on one dataset and testing on another is essential: testing on the
data a model learned from makes it look better than it is.

Usage:
    python src/ml_detect.py --train data/train/siem.db --test data/siem.db
"""

import argparse
import re
import sqlite3
import sys
from datetime import datetime
from pathlib import Path

import numpy as np
from sklearn.ensemble import IsolationForest

from evaluate import EXPECTED_RULES, score

# Share of TRAINING IP-days treated as anomalous when setting the alarm threshold.
# Higher = catches more, but raises more false alarms.
THRESHOLD_PERCENTILE = 2.0

AUTH_FEATURES = ["failures", "successes", "invalid_users", "accounts_tried", "fail_ratio",
                 "events_per_active_hour", "median_gap", "night_share"]
WEB_FEATURES = ["requests", "error_ratio", "not_found", "unauthorised", "distinct_paths",
                "posts", "max_query_len", "special_chars", "asset_share", "browser_ua",
                "median_gap", "night_share"]

SPECIAL = re.compile(r"['\"<>;\\]|%[0-9a-f]{2}|\.\./|/\*", re.IGNORECASE)
BROWSER = re.compile(r"^Mozilla/5\.0 \(")
ASSET = re.compile(r"^/(static/|favicon\.ico)")


def parse_ts(s):
    return datetime.strptime(s, "%Y-%m-%d %H:%M:%S")


def timing(times):
    """Median seconds between events, events per active hour, share of events at night."""
    times = sorted(times)
    gaps = [(b - a).total_seconds() for a, b in zip(times, times[1:])]
    active_hours = len({t.replace(minute=0, second=0) for t in times})
    night = sum(t.hour < 6 for t in times) / len(times)
    return (float(np.median(gaps)) if gaps else 86400.0), len(times) / active_hours, night


def auth_features(conn):
    """One row per (IP, day) seen in the SSH log."""
    groups = {}
    for ts, ip, event, user, invalid in conn.execute(
            "SELECT ts, src_ip, event, username, invalid_user FROM auth_events "
            "WHERE src_ip IS NOT NULL AND event IN ('failed_password', 'accepted')"):
        groups.setdefault((ip, ts[:10]), []).append((parse_ts(ts), event, user, invalid))

    keys, rows = [], []
    for key, ev in groups.items():
        fails = [e for e in ev if e[1] == "failed_password"]
        ok = len(ev) - len(fails)
        gap, rate, night = timing([e[0] for e in ev])
        rows.append([
            np.log1p(len(fails)), np.log1p(ok), np.log1p(sum(e[3] for e in fails)),
            np.log1p(len({e[2] for e in fails})), len(fails) / len(ev),
            np.log1p(rate), np.log1p(gap), night,
        ])
        keys.append(key)
    return keys, np.array(rows)


def web_features(conn):
    """One row per (IP, day) seen in the web log."""
    groups = {}
    for ts, ip, method, path, target, status, ua in conn.execute(
            "SELECT ts, src_ip, method, path, raw_target, status, user_agent FROM web_events"):
        groups.setdefault((ip, ts[:10]), []).append((parse_ts(ts), method, path, target, status, ua))

    keys, rows = [], []
    for key, ev in groups.items():
        n = len(ev)
        queries = [e[3].partition("?")[2] for e in ev]
        gap, rate, night = timing([e[0] for e in ev])
        rows.append([
            np.log1p(n),
            sum(400 <= e[4] < 500 for e in ev) / n,
            np.log1p(sum(e[4] == 404 for e in ev)),
            np.log1p(sum(e[4] == 401 for e in ev)),
            np.log1p(len({e[2] for e in ev})),
            np.log1p(sum(e[1] == "POST" for e in ev)),
            np.log1p(max(len(q) for q in queries)),
            np.log1p(sum(len(SPECIAL.findall(q)) for q in queries)),
            sum(bool(ASSET.match(e[2])) for e in ev) / n,
            sum(bool(BROWSER.match(e[5] or "")) for e in ev) / n,
            np.log1p(gap), night,
        ])
        keys.append(key)
    return keys, np.array(rows)


class Detector:
    """An Isolation Forest plus a threshold, and a simple way to explain its flags."""

    def __init__(self, names):
        self.names = names

    def fit(self, X, percentile=THRESHOLD_PERCENTILE):
        # An Isolation Forest builds many random decision trees. Unusual points are
        # isolated in fewer splits, so a short average path = high anomaly score.
        self.model = IsolationForest(n_estimators=300, random_state=0).fit(X)
        train_scores = -self.model.score_samples(X)          # higher = more unusual
        self.threshold = np.percentile(train_scores, 100 - percentile)
        # Typical value and spread of each feature, used to explain flags
        self.median = np.median(X, axis=0)
        self.spread = np.percentile(X, 75, axis=0) - np.percentile(X, 25, axis=0)
        self.spread[self.spread == 0] = X.std(axis=0)[self.spread == 0]
        self.spread[self.spread == 0] = 1.0
        return self

    def score(self, X):
        return -self.model.score_samples(X)

    def explain(self, x, top=3):
        """The features furthest from normal for one IP-day, e.g. 'failures x40 typical'."""
        z = (x - self.median) / self.spread
        order = np.argsort(-np.abs(z))[:top]
        return ", ".join(f"{self.names[i]} {'high' if z[i] > 0 else 'low'}" for i in order)


def run(train_conn, test_conn, percentile=THRESHOLD_PERCENTILE, quiet=False):
    results = []
    for source, builder, names in (("auth", auth_features, AUTH_FEATURES),
                                   ("web", web_features, WEB_FEATURES)):
        _, X_train = builder(train_conn)
        keys, X_test = builder(test_conn)
        det = Detector(names).fit(X_train, percentile)
        scores = det.score(X_test)
        for (ip, day), s, x in zip(keys, scores, X_test):
            results.append({
                "source": source, "src_ip": ip, "day": day, "score": round(float(s), 4),
                "flagged": int(s >= det.threshold),
                "reason": det.explain(x) if s >= det.threshold else "",
            })
        if not quiet:
            print(f"  {source:5} model: trained on {len(X_train):,} IP-days, scored {len(X_test):,}, "
              f"flagged {sum(r['flagged'] for r in results if r['source'] == source)}")
    return results


def ml_catches(flags, label):
    """A flagged IP-day catches a label if same IP and the day falls in the attack."""
    return (flags["src_ip"] == label["src_ip"]
            and label["start_ts"][:10] <= flags["day"] <= label["end_ts"][:10])


def save(conn, results):
    conn.executescript("""
        DROP TABLE IF EXISTS ml_scores;
        CREATE TABLE ml_scores (source TEXT, src_ip TEXT, day TEXT, score REAL,
                                flagged INTEGER, reason TEXT);""")
    conn.executemany("INSERT INTO ml_scores VALUES (?, ?, ?, ?, ?, ?)",
                     [(r["source"], r["src_ip"], r["day"], r["score"], r["flagged"], r["reason"])
                      for r in results])
    conn.commit()


def comparison(alerts, labels, results):
    """
    Per attack type: how many attacks the rules caught, the ML caught, and either.
    Also returns the ML flags and which of them were false alarms.
    Shared by this script and dashboard.py.
    """
    rule_results, _ = score(alerts, labels)
    rule_caught = {r["attack_id"]: r["caught"] for r in rule_results}

    flags = [r for r in results if r["flagged"]]
    attacks = {}
    for lab in labels:
        attacks.setdefault(lab["attack_id"], []).append(lab)

    per_type = {}
    for attack_id, rows in attacks.items():
        ml = any(ml_catches(f, lab) for f in flags for lab in rows)
        rules = rule_caught.get(attack_id, False)
        t = per_type.setdefault(rows[0]["attack_type"], {"n": 0, "rules": 0, "ml": 0, "either": 0})
        t["n"] += 1
        t["rules"] += rules
        t["ml"] += ml
        t["either"] += rules or ml

    false_flags = [f for f in flags if not any(ml_catches(f, lab) for lab in labels)]
    order = list(EXPECTED_RULES)
    per_type = dict(sorted(per_type.items(), key=lambda kv: order.index(kv[0]) if kv[0] in order else 99))
    return per_type, flags, false_flags


def compare(conn, results):
    conn.row_factory = sqlite3.Row
    labels = conn.execute("SELECT * FROM labels").fetchall()
    try:
        alerts = conn.execute("SELECT * FROM alerts").fetchall()
    except sqlite3.OperationalError:
        raise SystemExit("No rule alerts in the test database. Run: python src/detect.py")
    per_type, flags, false_flags = comparison(alerts, labels, results)

    print("\nRULES vs MACHINE LEARNING (attacks caught)")
    print(f"  {'attack type':30}{'rules':>8}{'ML':>8}{'either':>8}")
    print("  " + "-" * 54)
    for attack in per_type:
        t = per_type[attack]
        print(f"  {attack:30}{t['rules']:>5}/{t['n']:<2}{t['ml']:>5}/{t['n']:<2}{t['either']:>5}/{t['n']:<2}")
    total = {k: sum(t[k] for t in per_type.values()) for k in ("n", "rules", "ml", "either")}
    print("  " + "-" * 54)
    print(f"  {'TOTAL':30}{total['rules']:>5}/{total['n']:<2}{total['ml']:>5}/{total['n']:<2}"
          f"{total['either']:>5}/{total['n']:<2}")

    print(f"\nML flagged {len(flags)} IP-days; {len(flags) - len(false_flags)} were attackers, "
          f"{len(false_flags)} were false alarms "
          f"({(len(flags) - len(false_flags)) / len(flags):.0%} precision)" if flags else "\nML flagged nothing")
    for f in false_flags[:5]:
        print(f"  false alarm: {f['source']} {f['src_ip']} {f['day']}  ({f['reason']})")

    print("\nMOST UNUSUAL IP-DAYS (and why)")
    for f in sorted(flags, key=lambda r: -r["score"])[:8]:
        print(f"  {f['score']:.3f}  {f['source']:5} {f['src_ip']:16} {f['day']}  {f['reason']}")


def main():
    p = argparse.ArgumentParser(description="Anomaly detection with an Isolation Forest.")
    p.add_argument("--train", type=Path, default=Path("data/train/siem.db"),
                   help="database to learn 'normal' from (default data/train/siem.db)")
    p.add_argument("--test", type=Path, default=Path("data/siem.db"),
                   help="database to score and evaluate (default data/siem.db)")
    p.add_argument("--threshold", type=float, default=THRESHOLD_PERCENTILE,
                   help=f"%% of normal training IP-days allowed above the alarm line "
                        f"(default {THRESHOLD_PERCENTILE}); lower = fewer false alarms, more misses")
    args = p.parse_args()
    for db in (args.train, args.test):
        if not db.exists():
            sys.exit(f"Missing {db}. See the README for how to create the training data.")
    if args.train.resolve() == args.test.resolve():
        sys.exit("Train and test must be different datasets.")

    train_conn, test_conn = sqlite3.connect(args.train), sqlite3.connect(args.test)
    print("Training and scoring...")
    results = run(train_conn, test_conn, args.threshold)
    save(test_conn, results)
    compare(test_conn, results)
    train_conn.close()
    test_conn.close()


if __name__ == "__main__":
    main()
