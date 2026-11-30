"""
benchmark.py - Reproduce every number in the README's results tables.

Builds a set of test datasets, then measures each detector on the SAME datasets:
  * the original 10 rules (before evasion testing)
  * the current 13 rules with payload normalisation
  * the Isolation Forest at several alarm thresholds
  * rules + ML combined

All datasets use fixed seeds and a fixed start date, so anyone who runs this
gets exactly the same numbers.

Usage:
    python src/benchmark.py              # reuses datasets if they already exist
    python src/benchmark.py --fresh      # regenerate all datasets first

Takes a minute or two. Needs scikit-learn (pip install -r requirements.txt).
"""

import argparse
import shutil
import sqlite3
import subprocess
import sys
from pathlib import Path

from detect import run_rules
from evaluate import EXPECTED_RULES, score
from ml_detect import comparison, run as run_ml

TEST_SEEDS = [42, 7, 99, 2024, 31337]
TRAIN_SEED = 1               # different from every test seed
DAYS = 7
START = "2026-01-05"         # fixed, so results never depend on today's date
THRESHOLDS = [5, 2, 1, 0.5]  # ML alarm thresholds to compare (2 is the default)
EVASIVE = {"ssh_low_and_slow", "ssh_distributed_brute_force", "web_sqli_obfuscated",
           "web_xss_obfuscated", "web_stealth_scan"}

SRC = Path(__file__).parent


def build(folder, *flags):
    """Generate and parse one dataset, unless it already exists."""
    if (folder / "siem.db").exists():
        return
    folder.mkdir(parents=True, exist_ok=True)
    for script, args in (("generate_logs.py", ["--days", str(DAYS), "--start", START, "--out", str(folder), *flags]),
                         ("parse_logs.py", ["--data", str(folder)])):
        subprocess.run([sys.executable, str(SRC / script), *args], check=True, stdout=subprocess.DEVNULL)


class Tally:
    """Adds up results across datasets for one detector."""

    def __init__(self, name):
        self.name = name
        self.attacks = self.caught = self.evasive = self.evasive_caught = 0
        self.flags = self.true_flags = 0
        self.per_type = {}

    def add_attack(self, attack_type, caught):
        self.attacks += 1
        self.caught += caught
        if attack_type in EVASIVE:
            self.evasive += 1
            self.evasive_caught += caught
        t = self.per_type.setdefault(attack_type, [0, 0])
        t[0] += 1
        t[1] += caught

    def row(self, unit):
        pct = lambda a, b: f"{a / b:.1%}" if b else "–"
        precision = f"{pct(self.true_flags, self.flags)} ({self.flags - self.true_flags} false of {self.flags:,} {unit})"
        return (f"| {self.name} | {self.caught}/{self.attacks} = {pct(self.caught, self.attacks)} "
                f"| {self.evasive_caught}/{self.evasive} = {pct(self.evasive_caught, self.evasive)} | {precision} |")


def main():
    p = argparse.ArgumentParser(description="Reproduce the README results tables.")
    p.add_argument("--dir", type=Path, default=Path("data/benchmark"), help="where datasets are kept")
    p.add_argument("--fresh", action="store_true", help="delete and regenerate all datasets")
    args = p.parse_args()

    if args.fresh and args.dir.exists():
        shutil.rmtree(args.dir)

    print(f"Building datasets in {args.dir} ...")
    train_dir = args.dir / "train"
    build(train_dir, "--seed", str(TRAIN_SEED), "--baseline")
    test_dirs = []
    for seed in TEST_SEEDS:
        d = args.dir / f"test_seed{seed}"
        build(d, "--seed", str(seed), "--hard")
        test_dirs.append(d)

    original, current = Tally("Original rules (10)"), Tally("Improved rules (13 + normalisation)")
    ml = {t: Tally(f"ML, threshold {t}%" + (" (default)" if t == 2 else "")) for t in THRESHOLDS}
    combined = Tally("Improved rules + ML (default)")

    train_conn = sqlite3.connect(train_dir / "siem.db")
    for d in test_dirs:
        print(f"Scoring {d.name} ...")
        conn = sqlite3.connect(d / "siem.db")
        conn.row_factory = sqlite3.Row
        labels = conn.execute("SELECT * FROM labels").fetchall()

        # Rules
        for tally, is_original in ((original, True), (current, False)):
            alerts = run_rules(conn, original=is_original)
            results, false_alarms = score(alerts, labels)
            for r in results:
                tally.add_attack(r["attack_type"], r["caught"])
            tally.flags += len(alerts)
            tally.true_flags += len(alerts) - len(false_alarms)

        # ML at each threshold (and combined with the current rules at the default)
        current_alerts = run_rules(conn)
        for t, tally in ml.items():
            ml_results = run_ml(train_conn, conn, t, quiet=True)
            per_type, flags, false_flags = comparison(current_alerts, labels, ml_results)
            for attack_type, c in per_type.items():
                for i in range(c["n"]):
                    tally.add_attack(attack_type, i < c["ml"])
                    if t == 2:
                        combined.add_attack(attack_type, i < c["either"])
            tally.flags += len(flags)
            tally.true_flags += len(flags) - len(false_flags)
        conn.close()
    train_conn.close()

    total = original.attacks
    print(f"\nRESULTS: {len(TEST_SEEDS)} test datasets ({DAYS} days each, --hard, seeds "
          f"{', '.join(map(str, TEST_SEEDS))}), {total} attacks of which {original.evasive} evasive.")
    print(f"ML trained on {DAYS} days of attack-free traffic (--baseline, seed {TRAIN_SEED}).\n")
    print("| Detector | Attacks caught | Evasive attacks caught | Precision |")
    print("|---|---|---|---|")
    print(original.row("alerts"))
    print(current.row("alerts"))
    for t in THRESHOLDS:
        print(ml[t].row("IP-day flags"))
    print(f"| {combined.name} | {combined.caught}/{combined.attacks} = {combined.caught / combined.attacks:.1%} "
          f"| {combined.evasive_caught}/{combined.evasive} = {combined.evasive_caught / combined.evasive:.1%} | – |")

    print("\nCaught per attack type:\n")
    cols = [original, current, ml[2]]
    print("| Attack type | " + " | ".join(c.name for c in cols) + " |")
    print("|---|" + "---|" * len(cols))
    order = list(EXPECTED_RULES)
    for attack_type in sorted(current.per_type, key=lambda a: order.index(a) if a in order else 99):
        cells = [f"{c.per_type[attack_type][1]}/{c.per_type[attack_type][0]}" for c in cols]
        print(f"| {attack_type}{' (evasive)' if attack_type in EVASIVE else ''} | " + " | ".join(cells) + " |")


if __name__ == "__main__":
    main()
