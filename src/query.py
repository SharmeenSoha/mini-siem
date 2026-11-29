"""
query.py - Run SQL against the mini-siem database and print a readable table.

Usage:
    python src/query.py "SELECT event, COUNT(*) FROM auth_events GROUP BY event"
    python src/query.py --file queries/investigate.sql
"""

import argparse
import sqlite3
from pathlib import Path


def print_table(cursor, max_width=60):
    rows = cursor.fetchall()
    if cursor.description is None:
        return
    headers = [d[0] for d in cursor.description]
    cells = [[("" if v is None else str(v))[:max_width] for v in r] for r in rows]
    widths = [max(len(h), *(len(c[i]) for c in cells)) if cells else len(h)
              for i, h in enumerate(headers)]
    line = "  ".join(h.ljust(w) for h, w in zip(headers, widths))
    print(line)
    print("-" * len(line))
    for c in cells:
        print("  ".join(v.ljust(w) for v, w in zip(c, widths)))
    print(f"({len(rows)} rows)\n")


def main():
    p = argparse.ArgumentParser(description="Query the mini-siem database.")
    p.add_argument("sql", nargs="?", help="a SQL query in quotes")
    p.add_argument("--file", type=Path, help="a .sql file with one or more queries")
    p.add_argument("--db", type=Path, default=Path("data/siem.db"))
    args = p.parse_args()

    if not args.db.exists():
        raise SystemExit(f"No database at {args.db}. Run: python src/parse_logs.py")
    if args.file:
        text = args.file.read_text(encoding="utf-8")
    elif args.sql:
        text = args.sql
    else:
        raise SystemExit("Give a query in quotes, or --file path/to/queries.sql")

    conn = sqlite3.connect(args.db)
    # Split on ';' so a file can hold several queries. Lines starting with
    # '-- ' are printed as headings so the output explains itself.
    for stmt in text.split(";"):
        lines = stmt.strip().splitlines()
        notes = [l[3:] for l in lines if l.startswith("-- ")]
        sql = "\n".join(l for l in lines if not l.strip().startswith("--")).strip()
        if not sql:
            continue
        for n in notes:
            print(f"# {n}")
        print_table(conn.execute(sql))
    conn.close()


if __name__ == "__main__":
    main()
