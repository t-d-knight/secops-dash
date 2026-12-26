#!/usr/bin/env python3
"""
Asset exposure -> asset_exposure: how exposed every managed Falcon host is, worked out once a night with the
CVE watch's own rules (cve_watch.classify_exposure, so the dashboards and the watch never disagree):

  Public           a firewall publishes it (published_services), directly or through a load balancer vserver
                   the rule points at (front_end_services: that vserver's backends), to anything but strict
                   sources; its own public IP is in the external scan; or cve_watch.exposure.public_hosts
  Possibly public  published to strict sources only; Falcon marks it internet-exposed; a name the external scan
                   lists resolves internally to it but no rule routes there; DMZ rules; ...
  Internal         none of the above (a WAN-interface-only rule is "WAN available": Internal, in the reason)

`published` is the firewall's word alone: a rule that isn't WAN-only reaches the host, directly or via a front
end, whatever its source scope. The dashboards' Exposure filter (Public / Public or possibly public / Published)
reads this table; rollup_daily_metrics.py copies it onto the dash_* tables and daily_exposure_*.

Settings come from cve_watch (exposure rules, DNS, NAT threshold), so there's one set of exposure rules. Runs after
falcon_hosts, logicmonitor, hadrian, published_services and front_ends (collectors/__init__.py order). Read-only
to vendors: Falcon Discover (Assets: read) for the internet-exposure flag; without it the run is 'partial' and
that signal is skipped. Replaced whole each run; a failed run keeps last night's rows.

Config (collectors.asset_exposure): enabled: true
"""
import collections
from typing import Any, Dict, List, Set

from psycopg2.extras import execute_values

import cve_watch as cw
from collectors.base import RunContext, log_attack_surface_changes
from collectors.falcon_client import FalconClient
from collectors.published.base import SCOPES
from hostkeys import HostKeys

NAME = "asset_exposure"
COLS = ("aid", "host_key", "hostname", "site_label", "product_type", "tier", "published", "published_via",
        "published_scope", "reason", "external_names", "computed_at")


def published_info(nic: Set[str], published: Dict[str, List[Dict[str, Any]]]):
    """-> (published, via list, broadest scope) from the rules reaching these addresses, WAN-only ones aside."""
    via: Set[str] = set()
    scope = None
    for ip in nic:
        for p in published.get(ip, []):
            if (p.get("exposure_reach") or "internet") == "wan":
                continue
            via.add("front end" if p.get("front_end") else "firewall")
            sc = p.get("src_scope") or "unrestricted"
            if scope is None or SCOPES.index(sc) < SCOPES.index(scope):
                scope = sc
    return bool(via), sorted(via), scope


TIER_RANK = {"Internal": 0, "Possibly public": 1, "Public": 2}


def _exposure_label(tier: str, published: bool) -> str:
    return tier + (", published" if published else "")


def exposure_changes(cur, rows: List[tuple]) -> List[Dict[str, Any]]:
    """Hosts whose tier or published flag differs from last night's table: attack_surface_changes rows. Hosts new
    to the table or gone from it aren't changes (a new sensor, a retired host); nor is the first run (empty)."""
    cur.execute("SELECT aid, tier, published FROM asset_exposure")
    old = {aid: (tier, pub) for aid, tier, pub in cur.fetchall()}
    out = []
    for r in rows:
        aid, hostname, site, tier, pub, reason, when = r[0], r[2], r[3], r[5], r[6], r[9], r[11]
        if aid not in old or old[aid] == (tier, pub):
            continue
        o_tier, o_pub = old[aid]
        more = (TIER_RANK.get(tier, 0), pub) > (TIER_RANK.get(o_tier, 0), o_pub)
        out.append({"changed_at": when, "object_type": "Host", "object_key": aid, "item": hostname or aid,
                    "detail": (reason or "")[:500], "attribute": "exposure",
                    "change": "More exposed" if more else "Less exposed",
                    "before": _exposure_label(o_tier, o_pub), "after": _exposure_label(tier, pub),
                    "server": hostname, "site_label": site or "Ungrouped"})
    return out


def run(ctx: RunContext) -> Dict[str, Any]:
    cur = ctx.conn.cursor()
    wc = cw._cfg(ctx.cfg)
    ecfg = dict(wc.get("exposure") or {})
    stats: Dict[str, Any] = {}
    keys = HostKeys(cur)
    by_key, by_aid, egress, _ = cw.load_assets(cur, keys)
    lm = cw.load_lm(cur, None, keys)
    hadrian = cw.load_hadrian(cur)
    published = cw.load_published(cur)
    stats["published_addresses"] = len(published)
    stats["published_via_front_end"] = sum(1 for rs in published.values() if any(r.get("front_end") for r in rs))
    dns_map: Dict[str, Set[str]] = {}
    if wc["resolve_external_names"] and hadrian[1]:
        dns_map = cw.resolve_internal([n for n, _ in hadrian[1].values()], int(wc["dns_workers"]),
                                      float(wc["dns_timeout_s"]), wc["dns_ignore_cidrs"])
    stats["external_names_resolving_internally"] = len({n for ns in dns_map.values() for n in ns})
    dns_map, dns_via = cw.dns_through_front_ends(cur, dns_map)
    stats["external_names_via_load_balancer"] = len({n for _, n in dns_via})
    try:
        exposed = cw.pull_exposed_aids(FalconClient(ctx.cfg, ctx.ccfg), wc["falcon_exposure_filter"])
        stats["falcon_exposed_hosts"] = len(exposed)
    except Exception as e:   # Assets scope missing or Discover down: the other signals still stand
        exposed = set()
        stats["partial"] = True
        stats["falcon_exposure_error"] = f"{type(e).__name__}: {e}"[:300]
        ctx.log(f"Falcon internet-exposure lookup failed, skipped: {stats['falcon_exposure_error']}")

    rows = []
    nat_max = int(wc["nat_max_hosts"])
    for aid, a in by_aid.items():
        hk = keys.falcon(aid, a["hostname"]) or aid      # None: a short name two domains share, unresolved
        l = lm.get(hk) if by_key.get(hk) is a else None     # an older duplicate sensor doesn't borrow LM's NICs
        tier, reason, names = cw.classify_exposure(hk, a, l, hadrian, egress, dns_map, aid in exposed, ecfg,
                                                   nat_max, published, dns_via)
        nic = {str(ip) for ip in (a.get("ips") or [])} | {str(ip) for ip in ((l or {}).get("ips") or [])}
        pub, via, scope = published_info(nic, published)
        rows.append((aid, hk, a["hostname"], a["site_label"], a["product_type"], tier, pub, via, scope,
                     reason[:4000], names, ctx.run_started))
    if stats.get("partial"):    # a signal was skipped: hosts would "drop" tiers that are really unknown tonight
        stats["changes_logged"] = "skipped (partial run)"
    else:
        stats["changes_logged"] = log_attack_surface_changes(cur, exposure_changes(cur, rows))
    cur.execute("DELETE FROM asset_exposure")
    if rows:
        execute_values(cur, f"INSERT INTO asset_exposure ({', '.join(COLS)}) VALUES %s", rows, page_size=2000)
    ctx.conn.commit()
    stats.update({"hosts": len(rows), "by_tier": dict(collections.Counter(r[5] for r in rows)),
                  "published": sum(1 for r in rows if r[6]),
                  "published_via_front_end_hosts": sum(1 for r in rows if "front end" in r[7]),
                  "servers_by_tier": dict(collections.Counter(
                      r[5] for r in rows if r[4] in ("server", "domain_controller")))})
    ctx.log(str(stats))
    return stats
