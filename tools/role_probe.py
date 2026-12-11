#!/usr/bin/env python3
"""
Read-only survey for server role tagging: what LogicMonitor and Falcon can tell
us about what each server DOES (SQL, IIS, DC, file, ...), so role rules can be
written from real category / group / property names instead of guesses.

Prints names and COUNTS only, never hostnames or property values (except the
values of properties already listed in collectors.logicmonitor.keep_properties,
which are stored for exactly this kind of use). Writes nothing anywhere.

Sources:
  database   lm_devices (nightly LogicMonitor pull): categories, kept properties,
             overlap with active Falcon servers; host_insights.asset_roles
             (Falcon's computed roles); Spotlight product families per server.
  LM API     (skip with --no-api) GETs only: device groups with their size and
             appliesTo rule, and the property NAMES present on devices.

The output names your LogicMonitor groups and categories: fine to paste into a
chat, but it is organisation detail, so it never goes into the repo.

  venv/bin/python3 tools/role_probe.py --config config.yaml
  venv/bin/python3 tools/role_probe.py --config config.yaml --no-api
"""
import argparse
import collections
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import config as config_mod  # noqa: E402
from collectors import logicmonitor as lmc  # noqa: E402
from db import pg_connect  # noqa: E402
from http_client import raise_for_status  # noqa: E402

# active managed Falcon servers, one per short hostname (the join every LM tool uses)
SERVERS_SQL = """
    SELECT DISTINCT ON (lower(split_part(hostname, '.', 1)))
           source_asset_id AS aid, lower(split_part(hostname, '.', 1)) AS host_key, product_type
    FROM assets
    WHERE source = 'falcon' AND NOT retired AND hostname IS NOT NULL
      AND product_type IN ('server', 'domain_controller') AND last_seen > now() - interval '7 days'
    ORDER BY lower(split_part(hostname, '.', 1)), last_seen DESC NULLS LAST
"""
LM_SQL = "SELECT DISTINCT host_key FROM lm_devices WHERE NOT retired AND host_key IS NOT NULL"


def line(title, pairs, empty="none"):
    print(f"{title}: " + (", ".join(f"{k}={v}" for k, v in pairs) or empty))


def db_section(cur, cfg, top: int):
    cur.execute("SELECT count(*), max(collected_at) FROM lm_devices WHERE NOT retired")
    n_lm, when = cur.fetchone()
    cur.execute(f"WITH s AS ({SERVERS_SQL}) SELECT product_type, count(*) FROM s GROUP BY 1 ORDER BY 1")
    by_type = cur.fetchall()
    cur.execute(f"""WITH s AS ({SERVERS_SQL}), l AS ({LM_SQL})
                    SELECT count(*) FILTER (WHERE l.host_key IS NOT NULL),
                           count(*) FILTER (WHERE l.host_key IS NULL) FROM s LEFT JOIN l USING (host_key)""")
    in_lm, not_lm = cur.fetchone()
    cur.execute(f"""WITH s AS ({SERVERS_SQL}) SELECT count(DISTINCT l.host_key),
                           count(DISTINCT l.host_key) FILTER (WHERE s.host_key IS NULL)
                    FROM lm_devices l LEFT JOIN s USING (host_key) WHERE NOT l.retired AND l.host_key IS NOT NULL""")
    lm_keys, lm_no_falcon = cur.fetchone()

    print("== Population")
    print(f"lm_devices: {n_lm} current devices, last collected {when}")
    line("active Falcon servers (sensor seen in 7 days)", by_type)
    print(f"  of which in LogicMonitor: {in_lm}, not in LogicMonitor: {not_lm}")
    print(f"LogicMonitor host names: {lm_keys}, with no active Falcon server of that name: {lm_no_falcon} "
          "(network gear, appliances, workstations, sensorless servers)")

    print("\n== LogicMonitor categories (system.categories), every one")
    print("category: devices / of them active Falcon servers")
    cur.execute(f"""WITH s AS ({SERVERS_SQL})
                    SELECT c, count(DISTINCT l.device_id), count(DISTINCT s.aid)
                    FROM lm_devices l CROSS JOIN LATERAL unnest(l.categories) c
                    LEFT JOIN s ON s.host_key = l.host_key
                    WHERE NOT l.retired GROUP BY c ORDER BY 3 DESC, 2 DESC, 1""")
    cats = cur.fetchall()
    for c, d, s in cats:
        print(f"  {c}: {d} / {s}")
    cur.execute(f"""WITH s AS ({SERVERS_SQL}), l AS (
                        SELECT host_key, bool_or(cardinality(coalesce(categories, '{{}}')) > 0) AS has
                        FROM lm_devices WHERE NOT retired AND host_key IS NOT NULL GROUP BY 1)
                    SELECT count(*) FILTER (WHERE NOT l.has) FROM s JOIN l USING (host_key)""")
    print(f"Falcon servers in LogicMonitor with no category at all: {cur.fetchone()[0]}")

    keep = list(((cfg.get("collectors") or {}).get("logicmonitor") or {}).get("keep_properties") or [])
    keep = [k for k in keep if not lmc.SECRETISH.search(k)]
    for k in keep:
        cur.execute(f"""WITH s AS ({SERVERS_SQL})
                        SELECT coalesce(l.properties ->> %s, '(not set)'), count(DISTINCT l.device_id),
                               count(DISTINCT s.aid)
                        FROM lm_devices l LEFT JOIN s ON s.host_key = l.host_key
                        WHERE NOT l.retired GROUP BY 1 ORDER BY 3 DESC, 2 DESC LIMIT %s""", (k, top))
        rows = cur.fetchall()
        print(f"\n== Kept property {k} (values, top {top}): devices / of them Falcon servers")
        for v, d, s in rows:
            print(f"  {v}: {d} / {s}")

    print("\n== Falcon computed asset roles (host_insights.asset_roles), active servers")
    cur.execute(f"""WITH s AS ({SERVERS_SQL})
                    SELECT r, count(*) FROM s JOIN host_insights h ON h.aid = s.aid,
                         unnest(h.asset_roles) r GROUP BY 1 ORDER BY 2 DESC, 1""")
    roles = cur.fetchall()
    for r, n in roles:
        print(f"  {r}: {n}")
    cur.execute(f"""WITH s AS ({SERVERS_SQL})
                    SELECT count(*) FILTER (WHERE h.aid IS NULL),
                           count(*) FILTER (WHERE h.aid IS NOT NULL AND cardinality(coalesce(h.asset_roles, '{{}}')) = 0)
                    FROM s LEFT JOIN host_insights h ON h.aid = s.aid""")
    no_ins, no_role = cur.fetchone()
    print(f"servers with no insights row: {no_ins}, with insights but no role: {no_role}")

    print(f"\n== Falcon role x LogicMonitor category (servers with both; top {top} pairs)")
    cur.execute(f"""WITH s AS ({SERVERS_SQL}),
                         lc AS (SELECT DISTINCT host_key, c FROM lm_devices, unnest(categories) c
                                WHERE NOT retired AND host_key IS NOT NULL)
                    SELECT r, lc.c, count(DISTINCT s.aid)
                    FROM s JOIN host_insights h ON h.aid = s.aid CROSS JOIN LATERAL unnest(h.asset_roles) r
                    JOIN lc ON lc.host_key = s.host_key
                    GROUP BY 1, 2 ORDER BY 3 DESC, 1, 2 LIMIT %s""", (top,))
    for r, c, n in cur.fetchall():
        print(f"  {r} + {c}: {n}")
    print("Falcon roles on servers LogicMonitor gives NO category (what Falcon would add):")
    cur.execute(f"""WITH s AS ({SERVERS_SQL}), l AS (
                        SELECT host_key, bool_or(cardinality(coalesce(categories, '{{}}')) > 0) AS has
                        FROM lm_devices WHERE NOT retired AND host_key IS NOT NULL GROUP BY 1)
                    SELECT r, count(*) FILTER (WHERE l.host_key IS NULL),
                           count(*) FILTER (WHERE l.host_key IS NOT NULL)
                    FROM s JOIN host_insights h ON h.aid = s.aid CROSS JOIN LATERAL unnest(h.asset_roles) r
                    LEFT JOIN l ON l.host_key = s.host_key
                    WHERE l.host_key IS NULL OR NOT l.has GROUP BY 1 ORDER BY 2 + 3 DESC, 1""")
    for r, out, nocat in cur.fetchall():
        print(f"  {r}: not in LM {out}, in LM without a category {nocat}")

    print(f"\n== Spotlight product families seen on active servers (any state; top {top} by servers)")
    print("   (a product only shows here if it ever had a finding: evidence it's installed, not a full list)")
    cur.execute(f"""WITH s AS ({SERVERS_SQL})
                    SELECT coalesce(v.product_family, '(none)'), count(DISTINCT v.source_asset_id)
                    FROM vuln_findings v JOIN s ON s.aid = v.source_asset_id
                    WHERE v.source = 'falcon' GROUP BY 1 ORDER BY 2 DESC, 1 LIMIT %s""", (top,))
    for f, n in cur.fetchall():
        print(f"  {f}: {n}")
    return cats


def lm_get_all(s, base, path, fields, page_size):
    offset = 0
    while True:
        r = s.get(base + path, params={"size": page_size, "offset": offset, "fields": fields})
        raise_for_status(r, "LogicMonitor")
        j = r.json()
        if "items" not in j:
            raise RuntimeError(f"LogicMonitor: unexpected response {str(j)[:300]}")
        items = j.get("items") or []
        yield from items
        offset += len(items)
        if not items or offset >= int(j.get("total") or 0):
            break


def api_section(cfg, top_names: int):
    c = dict(lmc.DEFAULTS, **{k: v for k, v in ((cfg.get("collectors") or {}).get("logicmonitor") or {}).items()
                              if v is not None})
    base = lmc._base_url(c)
    s = lmc._session(c, base)
    page = int(c["page_size"])

    print("\n== LogicMonitor device groups with devices (API, GET /device/groups)")
    print("path: devices (direct) [dynamic rule, if any]")
    try:
        groups = list(lm_get_all(s, base, "/device/groups",
                                 "id,name,fullPath,numOfHosts,numOfDirectHosts,appliesTo,groupType", page))
        shown = 0
        for g in sorted(groups, key=lambda g: str(g.get("fullPath") or g.get("name") or "")):
            n = int(g.get("numOfHosts") or 0)
            if not n or not (g.get("fullPath") or "").strip():   # empty groups; the root (= every device)
                continue
            shown += 1
            rule = (g.get("appliesTo") or "").strip().replace("\n", " ")
            print(f"  {g.get('fullPath') or g.get('name')}: {n} ({g.get('numOfDirectHosts', '?')})"
                  + (f" [{rule[:160]}]" if rule else ""))
        print(f"groups: {len(groups)}, with devices: {shown}")
    except Exception as e:
        print(f"device groups FAILED: {type(e).__name__}: {str(e)[:300]}")

    print(f"\n== LogicMonitor property NAMES on devices (API; values not read out; top {top_names})")
    try:
        names = collections.Counter()
        n_dev = 0
        for d in lmc.iter_devices(s, base, page):
            n_dev += 1
            seen = set()
            for kind in lmc.PROP_KINDS:
                for p in d.get(kind) or []:
                    k = p.get("name")
                    if k and k not in seen and not lmc.SECRETISH.search(k):
                        seen.add(k)
            names.update(seen)
        print(f"devices read: {n_dev}; distinct property names (credential-like left out): {len(names)}")
        hint = re.compile(r"(?i)(role|class|function|service|app|sql|iis|web|exchange|\bad\b|domain|dc|dns|dhcp|"
                          r"hyperv|hyper-v|cluster|file|print|rds|terminal|backup|cert|\bca\b|vdi|session|db)")
        hinted = [(k, v) for k, v in names.most_common() if hint.search(k)]
        print("names that look role-related:")
        for k, v in hinted[:top_names]:
            print(f"  {k}: {v}")
        print("all other names, most common first:")
        rest = [(k, v) for k, v in names.most_common() if not hint.search(k)]
        print("  " + ", ".join(f"{k}={v}" for k, v in rest[:top_names]))
    except Exception as e:
        print(f"device properties FAILED: {type(e).__name__}: {str(e)[:300]}")


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.strip().splitlines()[0])
    ap.add_argument("--config", default="config.yaml")
    ap.add_argument("--no-api", action="store_true", help="database only; no LogicMonitor API calls")
    ap.add_argument("--top", type=int, default=60, help="rows per list where a list is capped")
    args = ap.parse_args()
    cfg = config_mod.load_config(args.config)
    conn = pg_connect(cfg)
    try:
        conn.set_session(readonly=True)
    except Exception:
        pass
    cur = conn.cursor()
    db_section(cur, cfg, args.top)
    conn.rollback()
    conn.close()
    if not args.no_api:
        api_section(cfg, args.top * 2)
    return 0


if __name__ == "__main__":
    sys.exit(main())
