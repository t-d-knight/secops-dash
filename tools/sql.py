#!/usr/bin/env python3
"""
Run a query against the dashboard database and print the result as a table.
READ-ONLY: the session can't change anything (INSERT / UPDATE / DELETE / DDL fail).
Uses the database settings in config.yaml, so no psql or password setup is needed.

  venv/bin/python3 tools/sql.py "SELECT count(*) FROM cve_watch_hosts"
  venv/bin/python3 tools/sql.py -f checks.sql          # a file; several statements are run in turn
  venv/bin/python3 tools/sql.py --csv "SELECT ..." > out.csv
  venv/bin/python3 tools/sql.py --limit 0 "SELECT ..."  # every row (default: first 200)

Paste a whole multi-line query in double quotes, or put it in a file. End statements with ';' when a file
holds more than one. Output can hold hostnames and other internal detail: treat it like the dashboard.
"""
import argparse
import csv
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import config as config_mod  # noqa: E402
from db import pg_connect  # noqa: E402


def _cell(v) -> str:
    if v is None:
        return ""
    if isinstance(v, (list, tuple)):
        return ", ".join(_cell(x) for x in v)
    return str(v).replace("\n", " ")


def _statements(text: str):
    """Split on ';' outside quotes and -- comments (enough for the queries this is for)."""
    out, buf, q = [], [], None
    for i, ch in enumerate(text):
        if q == "\n":                       # inside a -- comment, until the line ends
            q = None if ch == "\n" else q
        elif q:
            q = None if ch == q else q
        elif ch in ("'", '"'):
            q = ch
        elif ch == "-" and text[i + 1:i + 2] == "-":
            q = "\n"
        elif ch == ";":
            out.append("".join(buf))
            buf = []
            continue
        buf.append(ch)
    out.append("".join(buf))
    return [s.strip() for s in out if s.strip() and not all(
        ln.strip().startswith("--") or not ln.strip() for ln in s.splitlines())]


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.strip().splitlines()[0])
    ap.add_argument("query", nargs="?", help="the SQL (quote it); omit with -f or to read stdin")
    ap.add_argument("-f", "--file")
    ap.add_argument("--config", default="config.yaml")
    ap.add_argument("--csv", action="store_true", help="CSV instead of a table")
    ap.add_argument("--limit", type=int, default=200, help="rows shown per statement; 0 = all")
    args = ap.parse_args()
    text = open(args.file).read() if args.file else args.query if args.query else sys.stdin.read()
    conn = pg_connect(config_mod.load_config(args.config))
    conn.set_session(readonly=True, autocommit=False)
    cur = conn.cursor()
    rc = 0
    for i, stmt in enumerate(_statements(text)):
        if i:
            print()
        try:
            cur.execute(stmt)
        except Exception as e:
            conn.rollback()
            print(f"ERROR: {str(e).strip()}", file=sys.stderr)
            rc = 1
            continue
        if cur.description is None:
            print("(no rows returned)")
            continue
        cols = [d[0] for d in cur.description]
        rows = cur.fetchall() if args.limit <= 0 else cur.fetchmany(args.limit + 1)
        more = args.limit > 0 and len(rows) > args.limit
        rows = rows[:args.limit] if more else rows
        if args.csv:
            w = csv.writer(sys.stdout)
            w.writerow(cols)
            w.writerows([[_cell(v) for v in r] for r in rows])
            continue
        cells = [[_cell(v) for v in r] for r in rows]
        widths = [min(60, max([len(c)] + [len(r[j]) for r in cells])) for j, c in enumerate(cols)]
        fmt = lambda vals: " | ".join(v[:w].ljust(w) for v, w in zip(vals, widths))  # noqa: E731
        print(fmt(cols))
        print("-+-".join("-" * w for w in widths))
        for r in cells:
            print(fmt(r))
        print(f"({len(rows)} row{'s' if len(rows) != 1 else ''}{', more not shown: --limit 0 for all' if more else ''})")
    conn.rollback()
    return rc


if __name__ == "__main__":
    sys.exit(main())
