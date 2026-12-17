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
  Falcon     (skip with --no-falcon) installed applications on servers (Discover,
             names matching role hints), and role processes seen running on
             servers in the last 7 days (one NG-SIEM search, the falcon_usb
             collector's client and repository). Falcon is on every server, so
             it's the primary role source; LogicMonitor fills its gaps.

The output names your LogicMonitor groups and categories: fine to paste into a
chat, but it is organisation detail, so it never goes into the repo.

  venv/bin/python3 tools/role_probe.py --config config.yaml
  venv/bin/python3 tools/role_probe.py --config config.yaml --no-api --no-falcon

UNVERIFIED against the live API (2026-12-12): the Discover applications filter
and fields (the probe prints the field names it got), and the NG-SIEM process
query. Each section reports a failure and carries on.
"""
import argparse
import collections
import datetime as dt
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import config as config_mod  # noqa: E402
from collectors import logicmonitor as lmc  # noqa: E402
from collectors.falcon_client import FalconClient  # noqa: E402
from collectors.falcon_usb import _search_day  # noqa: E402
from db import pg_connect  # noqa: E402
from server_roles import excluded_count, gap_exclusion_sql  # noqa: E402
from http_client import raise_for_status  # noqa: E402

# active managed Falcon servers, one per short hostname (the join every LM tool uses)
SERVERS_TEMPLATE = """
    SELECT DISTINCT ON (lower(split_part(hostname, '.', 1)))
           source_asset_id AS aid, lower(split_part(hostname, '.', 1)) AS host_key, product_type
    FROM assets
    WHERE source = 'falcon' AND NOT retired AND hostname IS NOT NULL
      AND product_type IN ('server', 'domain_controller') AND last_seen > now() - interval '7 days'
      AND ({excl})
    ORDER BY lower(split_part(hostname, '.', 1)), last_seen DESC NULLS LAST
"""
SERVERS_SQL = SERVERS_TEMPLATE.format(excl="TRUE")   # main() applies server_roles.gap_exclude_* before use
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
    n_ex = excluded_count(cur, cfg)
    if n_ex:
        print(f"left out of every count below (server_roles.gap_exclude_falcon_groups / _tags): {n_ex} servers")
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
                    WHERE v.source = 'falcon_spotlight' GROUP BY 1 ORDER BY 2 DESC, 1 LIMIT %s""", (top,))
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


# Process -> role it suggests (Windows roles; add others in config role_probe.processes, e.g. a backup or VDI
# product's service). Seen in 7 days of process starts: a long-running service only shows if it started in the
# window (a reboot, a restart) -- the real collector will accumulate sightings across nights.
ROLE_PROCESSES = {
    "w3wp.exe": "IIS (app pool worker)", "inetinfo.exe": "IIS (FTP / legacy)", "sqlservr.exe": "SQL Server",
    "msmdsrv.exe": "SQL Analysis Services", "reportingservicesservice.exe": "SQL Reporting Services",
    "dns.exe": "DNS server", "certsrv.exe": "Certificate Authority", "vmms.exe": "Hyper-V host",
    "vmwp.exe": "Hyper-V host (VM worker)", "msexchangetransport.exe": "Exchange",
    "microsoft.exchange.servicehost.exe": "Exchange", "dfsrs.exe": "DFS Replication",
    "tssdis.exe": "RD Connection Broker", "rdpclip.exe": "Remote Desktop sessions",
    "wsusservice.exe": "WSUS", "smsexec.exe": "Configuration Manager site server",
    "ccmexec.exe": "(Configuration Manager client: on most machines)", "spoolsv.exe": "(Print spooler: on most machines)",
    "microsoft.identityserver.servicehost.exe": "AD FS", "dhcpserver.exe": "DHCP server",
    "php-cgi.exe": "PHP (FastCGI, e.g. under IIS)", "php.exe": "PHP (CLI)", "php-win.exe": "PHP (CLI, no console)",
}
APP_HINT = re.compile(r"(?i)(sql server|exchange|internet information|\biis\b|web deploy|url rewrite|hyper-v|"
                      r"certificate|dhcp|\bdns\b|wsus|update services|configuration manager|remote desktop|"
                      r"print|file server|backup|identity|federation|sharepoint|biztalk|reporting services|"
                      r"analysis services|integration services|\.net core|asp\.net|php)")


def _servers(cur):
    cur.execute(f"SELECT aid, host_key FROM ({SERVERS_SQL}) s")
    return dict(cur.fetchall())


def falcon_section(cfg, cur, top: int):
    servers = _servers(cur)
    cur.execute(LM_SQL)
    in_lm = {r[0] for r in cur.fetchall()}
    ucfg = ((cfg.get("collectors") or {}).get("falcon_usb") or {})
    fc = FalconClient(cfg, ucfg)

    def split(keys):
        return f"{len(keys)} servers ({len(keys - in_lm)} not in LogicMonitor)"

    print(f"\n== Falcon: installed applications on servers (Discover; names matching role hints, top {top})")
    try:
        per = collections.defaultdict(set)
        fields, n = set(), 0
        for a in fc.iter_after("/discover/combined/applications/v1",
                               {"filter": "host.product_type_desc:['Server','Domain Controller']",
                                "facet": ["host_info"], "limit": 1000}):
            n += 1
            fields.update(a.keys())
            host = a.get("host") or {}
            aid = host.get("aid") or a.get("aid")
            hk = servers.get(aid)
            name = " ".join(x for x in (a.get("vendor"), a.get("name")) if x)
            if hk and name and APP_HINT.search(name):
                per[name].add(hk)
            if n >= 500000:
                print("  stopped at 500000 records")
                break
        print(f"records read: {n}; fields: {', '.join(sorted(fields))}")
        for name, ks in sorted(per.items(), key=lambda kv: (-len(kv[1]), kv[0]))[:top]:
            print(f"  {name}: {split(ks)}")
    except Exception as e:
        print(f"installed applications FAILED: {type(e).__name__}: {str(e)[:300]}")

    procs = dict(ROLE_PROCESSES)
    procs.update({str(k).lower(): v for k, v in ((cfg.get("role_probe") or {}).get("processes") or {}).items()})
    print("\n== Falcon: role processes started on servers in the last 7 days (NG-SIEM)")
    try:
        names = ", ".join(f'"{p}"' for p in sorted(procs))
        query = ("#repo=base_sensor #event_simpleName=ProcessRollup2 event_platform=Win\n"
                 f"| in(field=FileName, values=[{names}], ignoreCase=true)\n"
                 "| FileName := lower(FileName)\n"
                 "| groupBy([aid, FileName], function=count(), limit=max)")
        now = dt.datetime.now(dt.timezone.utc)
        events = _search_day(fc, ucfg.get("repository", "search-all"), query, now - dt.timedelta(days=7), now,
                             int(ucfg.get("search_timeout_s", 600)))
        seen = collections.defaultdict(set)
        for e in events:
            hk = servers.get(e.get("aid"))
            if hk:
                seen[str(e.get("FileName") or "").lower()].add(hk)
        print(f"result rows: {len(events)}")
        for p in sorted(procs, key=lambda p: (-len(seen.get(p, ())), p)):
            print(f"  {p} -> {procs[p]}: {split(seen.get(p, set()))}")
    except Exception as e:
        print(f"process search FAILED: {type(e).__name__}: {str(e)[:300]}")


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.strip().splitlines()[0])
    ap.add_argument("--config", default="config.yaml")
    ap.add_argument("--no-api", action="store_true", help="no LogicMonitor API calls")
    ap.add_argument("--no-falcon", action="store_true", help="no Falcon API calls (Discover, NG-SIEM)")
    ap.add_argument("--top", type=int, default=60, help="rows per list where a list is capped")
    args = ap.parse_args()
    cfg = config_mod.load_config(args.config)
    conn = pg_connect(cfg)
    try:
        conn.set_session(readonly=True)
    except Exception:
        pass
    cur = conn.cursor()
    global SERVERS_SQL
    SERVERS_SQL = SERVERS_TEMPLATE.format(excl=gap_exclusion_sql(cur, cfg))
    db_section(cur, cfg, args.top)
    if not args.no_falcon:
        falcon_section(cfg, cur, args.top)
    conn.rollback()
    conn.close()
    if not args.no_api:
        api_section(cfg, args.top * 2)
    return 0


if __name__ == "__main__":
    sys.exit(main())
