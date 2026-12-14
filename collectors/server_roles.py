#!/usr/bin/env python3
"""
Server roles -> server_roles: what each server does (IIS, SQL Server, Exchange,
DC, ...), one row per server and role, with the evidence that showed it.
Definitions and the evidence rules: server_roles.py (DEFAULT_ROLES + config
server_roles.roles). Falcon first, LogicMonitor filling gaps (owner, 2026-12-12).

Sources, each run:
  NG-SIEM    role processes starting on servers since the last good run (first
             run: lookback_days), added to server_role_processes; a sighting
             counts for process_keep_days
  Discover   installed applications on servers, matched to each role's `apps`
  assets     Falcon product type, host groups and tags (falcon_hosts, nightly)
  lm_devices LogicMonitor categories (logicmonitor, nightly)

Runs after falcon_hosts and logicmonitor. If NG-SIEM or Discover fails, the run
is 'partial' and keeps every existing row (nothing is retired): a role mustn't
vanish from a CVE watch's scope because one source had a bad night.

Config (collectors.server_roles):
  enabled: true
  repository: "search-all"      # NG-SIEM repository, as falcon_usb
  lookback_days: 14             # process search on the first run / --full
  process_keep_days: 90         # a process sighting counts this long
  search_timeout_s: 600
Uses the crowdstrike API client: Discover (Assets) read, NG-SIEM (Event streams / Humio) read.
"""
import collections
import datetime as dt
from typing import Any, Dict, List, Set

from collectors.base import RunContext, TextArray, upsert_rows
from collectors.falcon_client import FalconClient
from collectors.falcon_usb import _search_day
from hostkeys import HostKeys
from server_roles import load_roles

NAME = "server_roles"
MAX_APP_RECORDS = 1_000_000   # ASSUMED safety stop; a live estate of ~1,000 servers read 133k


def _servers(cur, keys: HostKeys) -> Dict[str, Dict[str, Any]]:
    """aid -> Falcon server (newest sensor per key wins it; the key is the short hostname, or the FQDN where two
    domains share the short name: hostkeys.py)."""
    cur.execute("""SELECT source_asset_id, hostname, product_type,
                          groups, tags
                   FROM assets WHERE source = 'falcon' AND NOT retired AND hostname IS NOT NULL
                     AND product_type IN ('server', 'domain_controller')
                   ORDER BY last_seen DESC NULLS LAST""")
    out: Dict[str, Dict[str, Any]] = {}
    seen: Set[str] = set()
    for aid, name, pt, groups, tags in cur.fetchall():
        hk = keys.falcon(aid, name)
        if not hk or hk in seen:
            continue
        seen.add(hk)
        out[aid] = {"host_key": hk, "hostname": name, "product_type": pt,
                    "groups": list(groups or []), "tags": list(tags or [])}
    return out


def _processes(ctx: RunContext, fc: FalconClient, names: List[str], servers: Dict[str, Any]) -> int:
    lo = ctx.since(NAME, int(ctx.ccfg.get("lookback_days", 14)), overlap_hours=24)
    hi = ctx.run_started
    query = ("#repo=base_sensor #event_simpleName=ProcessRollup2 event_platform=Win\n"
             f"| in(field=FileName, values=[{', '.join(chr(34) + p + chr(34) for p in names)}], ignoreCase=true)\n"
             "| FileName := lower(FileName)\n"
             "| groupBy([aid, FileName], function=count(), limit=max)")
    events = _search_day(fc, ctx.ccfg.get("repository", "search-all"), query, lo, hi,
                         int(ctx.ccfg.get("search_timeout_s", 600)))
    rows = [{"aid": e["aid"], "process": str(e.get("FileName") or "").lower(), "last_seen": hi}
            for e in events if e.get("aid") in servers and str(e.get("FileName") or "").lower() in names]
    upsert_rows(ctx.conn, "server_role_processes", rows, ["aid", "process"])
    return len(rows)


def _apps(fc: FalconClient, roles: Dict[str, Any], servers: Dict[str, Any]) -> Dict[str, Dict[str, Set[str]]]:
    """aid -> role -> matching application names."""
    out: Dict[str, Dict[str, Set[str]]] = collections.defaultdict(lambda: collections.defaultdict(set))
    n = 0
    for a in fc.iter_after("/discover/combined/applications/v1",
                           {"filter": "host.product_type_desc:['Server','Domain Controller']",
                            "facet": ["host_info"], "limit": 1000}):
        n += 1
        if n > MAX_APP_RECORDS:
            raise RuntimeError(f"Discover returned more than {MAX_APP_RECORDS} application records: stopped")
        aid = (a.get("host") or {}).get("aid") or a.get("aid")
        if aid not in servers:
            continue
        name = " ".join(x for x in (a.get("vendor"), a.get("name")) if x)
        for role, spec in roles.items():
            if spec["apps"] and name and spec["apps"].search(name):
                out[aid][role].add(name)
    return out


def run(ctx: RunContext) -> Dict[str, Any]:
    cur = ctx.conn.cursor()
    roles = load_roles(ctx.cfg)
    keys = HostKeys(cur)
    servers = _servers(cur, keys)
    stats: Dict[str, Any] = {"falcon_servers": len(servers), **keys.stats()}
    fc = FalconClient(ctx.cfg, ctx.ccfg)
    failed = []

    names = sorted({p for spec in roles.values() for p in spec["processes"]})
    if names:
        try:
            stats["process_rows"] = _processes(ctx, fc, names, servers)
            ctx.conn.commit()
        except Exception as e:   # keep going on the other sources; retire nothing
            ctx.conn.rollback()
            stats["process_error"] = f"{type(e).__name__}: {e}"[:400]
            failed.append("ngsiem")
            ctx.log(f"process search FAILED: {stats['process_error']}")
    keep = ctx.run_started - dt.timedelta(days=int(ctx.ccfg.get("process_keep_days", 90)))
    cur.execute("SELECT aid, process FROM server_role_processes WHERE last_seen >= %s", (keep,))
    procs: Dict[str, Set[str]] = collections.defaultdict(set)
    for aid, p in cur.fetchall():
        procs[aid].add(p)

    apps: Dict[str, Dict[str, Set[str]]] = {}
    try:
        apps = _apps(fc, roles, servers)
    except Exception as e:
        stats["app_error"] = f"{type(e).__name__}: {e}"[:400]
        failed.append("discover")
        ctx.log(f"installed applications FAILED: {stats['app_error']}")

    # evidence[(host_key, role)] -> (aid, hostname, evidence list, sources set)
    found: Dict[tuple, Dict[str, Any]] = {}

    def add(hk, role, aid, hostname, ev, source):
        f = found.setdefault((hk, role), {"aid": aid, "hostname": hostname, "evidence": [], "sources": set()})
        f["aid"] = f["aid"] or aid
        f["hostname"] = f["hostname"] or hostname
        if ev not in f["evidence"]:
            f["evidence"].append(ev)
        f["sources"].add(source)

    for aid, sv in servers.items():
        hk, name = sv["host_key"], sv["hostname"]
        for role, spec in roles.items():
            for p in spec["processes"]:
                if p in procs.get(aid, ()):
                    add(hk, role, aid, name, f"process:{p}", "falcon")
            for app in sorted((apps.get(aid) or {}).get(role, ())):
                add(hk, role, aid, name, f"app:{app}", "falcon")
            if sv["product_type"] in spec["product_types"]:
                add(hk, role, aid, name, f"product:{sv['product_type']}", "falcon")
            for g in sv["groups"]:
                if any(r.search(g) for r in spec["falcon_groups"]):
                    add(hk, role, aid, name, f"group:{g}", "falcon")
            for t in sv["tags"]:
                if any(r.search(t) for r in spec["falcon_tags"]):
                    add(hk, role, aid, name, f"tag:{t}", "falcon")
    by_key = {sv["host_key"]: aid for aid, sv in servers.items()}
    cur.execute("""SELECT host_key, display_name, categories, ips FROM lm_devices
                   WHERE NOT retired AND host_key IS NOT NULL""")
    lm_by_key: Dict[str, Dict[str, Any]] = {}
    for lm_hk, display, cats, ips in cur.fetchall():
        e = lm_by_key.setdefault(keys.lm(lm_hk, ips), {"display": display, "cats": set()})
        e["display"] = max(e["display"] or "", display or "") or None
        e["cats"].update(c for c in cats or [] if c)
    for hk, e in lm_by_key.items():
        display, cats = e["display"], e["cats"]
        for role, spec in roles.items():
            for c in sorted(cats or []):
                if spec["lm_categories"] and spec["lm_categories"].search(c or ""):
                    add(hk, role, by_key.get(hk), servers.get(by_key.get(hk), {}).get("hostname") or display,
                        f"lm:{c}", "lm")

    rows = [{"host_key": hk, "role": role, "aid": f["aid"], "hostname": f["hostname"],
             "evidence": TextArray(f["evidence"]), "sources": TextArray(sorted(f["sources"])),
             "last_seen": ctx.run_started, "retired": False} for (hk, role), f in found.items()]
    upsert_rows(ctx.conn, "server_roles", rows, ["host_key", "role"])
    if failed:
        stats["partial"] = True
        stats["failed_sources"] = failed
        stats["retired"] = 0
    else:
        cur.execute("UPDATE server_roles SET retired = TRUE WHERE NOT retired AND last_seen < %s",
                    (ctx.run_started,))
        stats["retired"] = cur.rowcount
    ctx.conn.commit()
    per = collections.Counter(r["role"] for r in rows)
    srcs = collections.Counter((r["role"], "+".join(r["sources"])) for r in rows)
    stats["roles"] = {role: {"servers": per[role],
                             **{k: n for (rl, k), n in srcs.items() if rl == role}} for role in sorted(per)}
    ctx.log(f"{len(rows)} server roles; " + ", ".join(f"{r}={n}" for r, n in sorted(per.items())))
    return stats
