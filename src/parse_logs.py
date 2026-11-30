"""
parse_logs.py - Parse raw logs into a SQLite database.

Reads the text logs written by generate_logs.py, pulls each line apart into
named fields (time, IP, username, status, URL...), and stores them in tables
that can be searched with SQL.

Tables created in data/siem.db:
    auth_events  - one row per SSH log line
    web_events   - one row per web request
    labels       - the ground-truth answer sheet (for evaluation later)

Usage:
    python src/parse_logs.py
    python src/parse_logs.py --data data --db data/siem.db
"""

import argparse
import csv
import re
import sqlite3
from datetime import datetime
from pathlib import Path
from urllib.parse import unquote_plus

# ---------------------------------------------------------------------------
# Regular expressions ("regex") - patterns that describe what a line looks like.
# (?P<name>...) captures that part of the line under a name we can use later.
# ---------------------------------------------------------------------------

# Front of every syslog line: "Nov 25 05:50:14 web01 sshd[63950]: <message>"
SYSLOG_RE = re.compile(
    r"^(?P<month>\w{3})\s+(?P<day>\d{1,2})\s(?P<time>\d{2}:\d{2}:\d{2})\s"
    r"(?P<host>\S+)\s(?P<process>[\w-]+)\[(?P<pid>\d+)\]:\s(?P<message>.*)$"
)

# The different SSH messages we care about. Checked in order; first match wins.
SSH_PATTERNS = [
    ("failed_password", re.compile(
        r"^Failed password for (?P<invalid>invalid user )?(?P<user>\S+) "
        r"from (?P<ip>\S+) port (?P<port>\d+)")),
    ("accepted", re.compile(
        r"^Accepted (?P<method>\w+) for (?P<user>\S+) from (?P<ip>\S+) port (?P<port>\d+)")),
    ("invalid_user", re.compile(
        r"^Invalid user (?P<user>\S+) from (?P<ip>\S+) port (?P<port>\d+)")),
    ("session_opened", re.compile(
        r"^pam_unix\(sshd:session\): session opened for user (?P<user>[^(\s]+)")),
]

# Apache/Nginx "combined" format:
# IP - - [25/Nov/2026:00:45:07 +0400] "GET /path HTTP/1.1" 403 4594 "referrer" "user agent"
WEB_RE = re.compile(
    r'^(?P<ip>\S+) \S+ \S+ \[(?P<ts>[^\]]+)\] '
    r'"(?P<method>[A-Z]+) (?P<target>\S+) (?P<protocol>[^"]+)" '
    r'(?P<status>\d{3}) (?P<size>\d+|-) "(?P<referrer>[^"]*)" "(?P<ua>[^"]*)"$'
)

SCHEMA = """
DROP TABLE IF EXISTS auth_events;
DROP TABLE IF EXISTS web_events;
DROP TABLE IF EXISTS labels;

CREATE TABLE auth_events (
    id           INTEGER PRIMARY KEY,
    ts           TEXT NOT NULL,     -- 'YYYY-MM-DD HH:MM:SS', server local time
    host         TEXT,
    process      TEXT,
    pid          INTEGER,
    event        TEXT NOT NULL,     -- failed_password / accepted / invalid_user / session_opened / other
    username     TEXT,
    invalid_user INTEGER,           -- 1 if the account does not exist on the server
    src_ip       TEXT,
    src_port     INTEGER,
    auth_method  TEXT,              -- password / publickey (successful logins only)
    raw          TEXT NOT NULL      -- the original line, kept for evidence
);

CREATE TABLE web_events (
    id           INTEGER PRIMARY KEY,
    ts           TEXT NOT NULL,
    src_ip       TEXT NOT NULL,
    method       TEXT,
    path         TEXT,              -- part before '?', decoded
    query        TEXT,              -- part after '?', decoded (where attack payloads hide)
    raw_target   TEXT,              -- exactly as requested, still URL-encoded
    protocol     TEXT,
    status       INTEGER,
    bytes        INTEGER,
    referrer     TEXT,
    user_agent   TEXT,
    raw          TEXT NOT NULL
);

CREATE TABLE labels (
    attack_id    TEXT,              -- one attack can span several IPs (e.g. a botnet)
    attack_type  TEXT,
    log_source   TEXT,
    src_ip       TEXT,
    start_ts     TEXT,
    end_ts       TEXT,
    detail       TEXT
);

-- Indexes make lookups by IP or time fast, like the index at the back of a book.
CREATE INDEX idx_auth_ip_ts ON auth_events(src_ip, ts);
CREATE INDEX idx_auth_event ON auth_events(event);
CREATE INDEX idx_web_ip_ts  ON web_events(src_ip, ts);
CREATE INDEX idx_web_status ON web_events(status);
"""


def syslog_timestamp(month, day, time_str, now):
    """
    Syslog lines have no year (a real quirk). Assume the current year, but if
    that would put the event in the future, it must be from last year
    (e.g. reading December logs in January).
    """
    ts = datetime.strptime(f"{now.year} {month} {day} {time_str}", "%Y %b %d %H:%M:%S")
    if ts > now:
        ts = ts.replace(year=now.year - 1)
    return ts


def parse_auth_line(line, now):
    m = SYSLOG_RE.match(line)
    if not m:
        return None
    ts = syslog_timestamp(m["month"], m["day"], m["time"], now)
    row = {
        "ts": ts.strftime("%Y-%m-%d %H:%M:%S"), "host": m["host"], "process": m["process"],
        "pid": int(m["pid"]), "event": "other", "username": None, "invalid_user": 0,
        "src_ip": None, "src_port": None, "auth_method": None, "raw": line,
    }
    msg = m["message"]
    for event, pattern in SSH_PATTERNS:
        sm = pattern.match(msg)
        if not sm:
            continue
        g = sm.groupdict()
        row["event"] = event
        row["username"] = g.get("user")
        row["src_ip"] = g.get("ip")
        row["src_port"] = int(g["port"]) if g.get("port") else None
        row["auth_method"] = g.get("method")
        row["invalid_user"] = 1 if (event == "invalid_user" or g.get("invalid")) else 0
        break
    return row


def parse_web_line(line):
    m = WEB_RE.match(line)
    if not m:
        return None
    # "25/Nov/2026:00:45:07 +0400" -> keep local time, same as auth_events
    ts = datetime.strptime(m["ts"], "%d/%b/%Y:%H:%M:%S %z")
    target = m["target"]
    path, _, query = target.partition("?")
    return {
        "ts": ts.strftime("%Y-%m-%d %H:%M:%S"), "src_ip": m["ip"], "method": m["method"],
        # Attackers encode payloads (%27 = ', %20 = space) to slip past simple filters.
        # Decoding turns them back into readable text so our rules can see them.
        "path": unquote_plus(path), "query": unquote_plus(query) if query else None,
        "raw_target": target, "protocol": m["protocol"], "status": int(m["status"]),
        "bytes": 0 if m["size"] == "-" else int(m["size"]),
        "referrer": None if m["referrer"] == "-" else m["referrer"],
        "user_agent": m["ua"], "raw": line,
    }


def load_file(conn, path, parser, table):
    """Parse every line of a log file and insert the results. Returns (loaded, skipped)."""
    rows, skipped = [], []
    with open(path, encoding="utf-8", errors="replace") as f:
        for n, line in enumerate(f, start=1):
            line = line.rstrip("\n")
            if not line.strip():
                continue
            row = parser(line)
            if row is None:
                skipped.append((n, line))
            else:
                rows.append(row)
    if rows:
        cols = list(rows[0].keys())
        conn.executemany(
            f"INSERT INTO {table} ({', '.join(cols)}) VALUES ({', '.join('?' * len(cols))})",
            [tuple(r[c] for c in cols) for r in rows],
        )
    # Never silently drop data: report anything the parser didn't understand.
    for n, line in skipped[:5]:
        print(f"  ! {path.name} line {n} not recognised: {line[:100]}")
    return len(rows), len(skipped)


def load_labels(conn, path):
    if not path.exists():
        return 0
    with open(path, encoding="utf-8", newline="") as f:
        rows = [(r.get("attack_id") or f"ATK-{i:03d}", r["attack_type"], r["log_source"], r["src_ip"],
                 datetime.fromisoformat(r["start"]).strftime("%Y-%m-%d %H:%M:%S"),
                 datetime.fromisoformat(r["end"]).strftime("%Y-%m-%d %H:%M:%S"),
                 r["detail"]) for i, r in enumerate(csv.DictReader(f), start=1)]
    conn.executemany("INSERT INTO labels VALUES (?, ?, ?, ?, ?, ?, ?)", rows)
    return len({r[0] for r in rows})


def main():
    p = argparse.ArgumentParser(description="Parse logs into SQLite.")
    p.add_argument("--data", type=Path, default=Path("data"), help="folder containing the logs")
    p.add_argument("--db", type=Path, default=None, help="database file (default: <data>/siem.db)")
    args = p.parse_args()
    db = args.db or args.data / "siem.db"

    auth_log, access_log = args.data / "auth.log", args.data / "access.log"
    for f in (auth_log, access_log):
        if not f.exists():
            raise SystemExit(f"Missing {f}. Run: python src/generate_logs.py")

    now = datetime.now()
    conn = sqlite3.connect(db)
    conn.executescript(SCHEMA)  # fresh tables every run, so re-running is safe

    a_ok, a_bad = load_file(conn, auth_log, lambda l: parse_auth_line(l, now), "auth_events")
    w_ok, w_bad = load_file(conn, access_log, parse_web_line, "web_events")
    n_labels = load_labels(conn, args.data / "labels.csv")
    conn.commit()

    print(f"auth.log   : {a_ok:,} lines loaded, {a_bad} skipped")
    print(f"access.log : {w_ok:,} lines loaded, {w_bad} skipped")
    print(f"labels.csv : {n_labels} attacks loaded")
    print(f"Database   : {db.resolve()}")
    conn.close()


if __name__ == "__main__":
    main()
