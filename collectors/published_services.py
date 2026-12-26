#!/usr/bin/env python3
"""
Published services -> published_services: what the edge actually exposes to
the internet, from each configured source (collectors/published/: FortiManager
built; F5 BIG-IP and Cisco FMC placeholders). One row per (source, rule,
internal address, internal port).

Each row says which side the rule admits from (`reach`: internet or wan). View
published_exposure adds whether the external scan sees the external address and
the resulting exposure_reach (a wan row the scan sees counts as internet); every
reader of exposure uses that view.

Each row's internal address is matched to a server: a managed Falcon host
holding that IP on a NIC, else a LogicMonitor device listing it. The match is
stored for reading convenience; cve_watch.py and tools/falcon_tag_sync.py
match again at their own run time against the current hosts.

NAT objects no enabled ACCEPT rule uses go to published_unused (cleanup, never exposure), retired the same way.
View published_checks (db_schema.py) adds, at read time, whether each row's target is still alive and whether
the rule is sound (conflicting NAT, whole host published).

Front ends (load balancers, reverse proxies the firewall forwards to, e.g. an ADC in front of web servers):
config `front_ends: [{name: "adc-external", cidrs: ["10.0.0.10", "10.0.1.0/28"]}]`, copied to
published_front_ends each run. Config `public_ranges: [{name: "main", cidrs: ["192.0.2.0/24"]}]` (our own public
address ranges) is copied to public_ranges the same way, for public_address_paths. published_checks shows a rule pointing into one as target "Front end" rather
than "Target unknown"; what the front end forwards to isn't followed (no adapter reads one yet).

Safety for the tag writer downstream: rows are retired only for a source that
returned a complete, non-empty pull. A source that fails, or comes back empty
when it had rows before, keeps its previous rows and makes the run 'partial'
(tools/falcon_tag_sync.py refuses to touch Exposure- tags after a partial run).

Config (collectors.published_services):
  enabled: true
  sources:
    - {name: fmg, type: fortimanager, base_url: ..., ...}   # see the adapter's docstring
  secrets.yaml: collectors.published_services.sources: [{name: fmg, api_key: ...}]
"""
import ipaddress
import re
from typing import Any, Dict, List, Tuple

from collectors.base import RunContext, TextArray, log_attack_surface_changes, upsert_rows
from collectors.published import ADAPTERS, REACHES, SCOPES, UNUSED_REASONS, Published, UnusedNat
from http_client import make_session
from site_resolver import SiteContext

NAME = "published_services"


def _is_ip(v: str) -> bool:
    try:
        ipaddress.ip_address(v)
        return True
    except ValueError:
        return False


def host_ip_map(cur) -> Dict[str, Tuple[str, str, str, str]]:
    """ip -> (host_key, aid, site_label, site_tag): Falcon NIC addresses first, then LogicMonitor's."""
    out: Dict[str, Tuple[str, str, str, str]] = {}
    cur.execute("""SELECT lower(split_part(hostname, '.', 1)), source_asset_id, site_label, site_tag, ips
                   FROM assets WHERE source = 'falcon' AND NOT retired ORDER BY last_seen DESC NULLS LAST""")
    for hk, aid, label, tag, ips in cur.fetchall():
        for ip in ips or []:
            out.setdefault(str(ip), (hk, aid, label, tag))
    cur.execute("SELECT host_key, site_label, site_tag, ips FROM lm_devices WHERE NOT retired AND host_key IS NOT NULL")
    for hk, label, tag, ips in cur.fetchall():
        for ip in ips or []:
            out.setdefault(str(ip), (hk, None, label, tag))
    return out


def sync_front_ends(cur, ccfg: Dict[str, Any], log) -> int:
    """Config front_ends -> published_front_ends, replaced whole each run. Bad addresses are skipped, logged."""
    rows = set()
    for fe in ccfg.get("front_ends") or []:
        if not isinstance(fe, dict) or not fe.get("name"):
            continue
        for c in fe.get("cidrs") or fe.get("ips") or []:
            try:
                rows.add((str(fe["name"]), str(ipaddress.ip_network(str(c).strip(), strict=False))))
            except ValueError:
                log(f"front_ends: {fe['name']}: not an address or CIDR, skipped: {c!r}")
    cur.execute("DELETE FROM published_front_ends")
    for name, cidr in sorted(rows):
        cur.execute("INSERT INTO published_front_ends (name, cidr) VALUES (%s, %s)", (name, cidr))
    return len(rows)


def sync_public_ranges(cur, ccfg: Dict[str, Any], log) -> int:
    """Config public_ranges -> public_ranges, replaced whole each run: the organisation's own public address
    ranges. Every address in them that the external scan sees, or a rule publishes, should lead to something on
    premises (public_address_paths). Bad entries are skipped, logged."""
    rows = set()
    for pr in ccfg.get("public_ranges") or []:
        if not isinstance(pr, dict) or not pr.get("name"):
            continue
        for c in pr.get("cidrs") or []:
            try:
                rows.add((str(pr["name"]), str(ipaddress.ip_network(str(c).strip(), strict=False))))
            except ValueError:
                log(f"public_ranges: {pr['name']}: not an address or CIDR, skipped: {c!r}")
    cur.execute("DELETE FROM public_ranges")
    for name, cidr in sorted(rows):
        cur.execute("INSERT INTO public_ranges (name, cidr) VALUES (%s, %s)", (name, cidr))
    return len(rows)


def scope_changes(cur, name: str, rows: List[Dict[str, Any]], when) -> List[Dict[str, Any]]:
    """Live services whose source scope or reach differs from what's stored: attack_surface_changes rows.
    Narrower = a scope later in SCOPES (unrestricted .. strict), or internet -> wan. A stored NULL (collected
    before the column existed) isn't a change."""
    cur.execute("SELECT service_key, src_scope, reach FROM published_services WHERE source_name = %s AND NOT retired",
                (name,))
    old = {k: (sc, re_) for k, sc, re_ in cur.fetchall()}
    out = []
    for r in rows:
        if r["service_key"] not in old:
            continue
        o_scope, o_reach = old[r["service_key"]]
        for attr, before, after, order in (("scope", o_scope, r["src_scope"], SCOPES),
                                           ("reach", o_reach, r["reach"], REACHES)):
            if before is None or after is None or before == after or before not in order or after not in order:
                continue
            out.append({
                "changed_at": when, "object_type": "Published service",
                "object_key": f"{name}|{r['service_key']}",
                "item": f"{r['ext_ip'] or '?'}{':' + r['ext_port'] if r['ext_port'] else ''} -> "
                        f"{r['int_ip']}{':' + r['int_port'] if r['int_port'] else ''}",
                "detail": " / ".join(x for x in (f"rule {r['rule_id']}" + (f" {r['rule_name']}" if r['rule_name'] else ""),
                                                 r["object_name"]) if x),
                "attribute": attr, "change": "Narrowed" if order.index(after) > order.index(before) else "Widened",
                "before": before, "after": after, "server": r["host_key"], "site_label": r["site_label"]})
    return out


def run(ctx: RunContext) -> Dict[str, Any]:
    cur = ctx.conn.cursor()
    front_ends = sync_front_ends(cur, ctx.ccfg, ctx.log)
    public_ranges = sync_public_ranges(cur, ctx.ccfg, ctx.log)
    ctx.conn.commit()
    sources: List[Dict[str, Any]] = [s for s in (ctx.ccfg.get("sources") or []) if isinstance(s, dict)]
    if not sources:
        raise RuntimeError("collectors.published_services.sources is empty")
    ip_map = host_ip_map(cur)
    stats: Dict[str, Any] = {}
    failed = []
    for src in sources:
        name = str(src.get("name") or src.get("type"))
        st: Dict[str, Any] = {}
        stats[name] = st
        adapter = ADAPTERS.get(str(src.get("type")))
        if adapter is None or not adapter.IMPLEMENTED:
            st["error"] = f"type {src.get('type')!r} " + ("unknown" if adapter is None else "not built yet")
            failed.append(name)
            continue
        session = make_session(timeout=int(src.get("timeout", 120)), verify=src.get("verify_tls", True))
        try:
            got = list(adapter.fetch(src, session, lambda m, n=name: ctx.log(f"{n}: {m}")))
        except Exception as e:   # one source down must not take the others (or their rows) with it
            st["error"] = f"{type(e).__name__}: {e}"[:400]
            failed.append(name)
            ctx.log(f"{name}: FAILED {st['error']}")
            continue

        found = [p for p in got if isinstance(p, Published)]
        unused = [u for u in got if isinstance(u, UnusedNat)]
        rows = []
        keys = set()
        for p in found:
            key = "|".join([p.container, p.rule_id, p.object_name or "", ",".join(sorted(p.device_scope)),
                            p.int_ip, p.int_port or ""])
            if key in keys:     # one VIP with several external addresses: keep each (the first keeps its old key)
                key += "|" + (p.ext_ip or "")
            if key in keys:
                continue
            keys.add(key)
            hk, aid, label, tag = ip_map.get(p.int_ip, (None, None, None, None))
            by = "host" if label else None
            if not label:
                m = ctx.resolver.resolve(SiteContext(ips=[p.int_ip]))
                label, tag, by = m.label, m.key, m.matched_by
            rows.append({
                "source": p.source, "source_name": name, "service_key": key, "container": p.container,
                "rule_id": p.rule_id, "rule_name": p.rule_name, "object_name": p.object_name,
                "ext_ip": p.ext_ip, "ext_port": p.ext_port, "int_ip": p.int_ip, "int_port": p.int_port,
                "protocol": p.protocol, "src_any": p.src_any, "src_scope": p.scope, "src_detail": p.src_detail, "reach": p.reach,
                "device_scope": TextArray(p.device_scope), "services": TextArray(p.services),
                "ports": TextArray(p.ports), "note": p.note, "host_key": hk, "aid": aid,
                "site_label": label, "site_tag": tag, "site_matched_by": by,
                "collected_at": ctx.run_started, "retired": False,
            })
        cur.execute("SELECT count(*) FROM published_services WHERE source_name = %s AND NOT retired", (name,))
        before = cur.fetchone()[0]
        if not rows and before:
            st["error"] = f"returned nothing, had {before} rows: kept them (check the source before trusting this)"
            failed.append(name)
            continue
        st["changes_logged"] = log_attack_surface_changes(cur, scope_changes(cur, name, rows, ctx.run_started))
        upsert_rows(ctx.conn, "published_services", rows, ["source_name", "service_key"])
        cur.execute("UPDATE published_services SET retired = TRUE WHERE source_name = %s AND collected_at < %s "
                    "AND NOT retired", (name, ctx.run_started))
        retired = cur.rowcount
        urows = []
        for u in unused:
            first = re.split(r"[-/:,\s]", (u.int_addr or "").strip())[0]   # the first mapped address decides the site
            m = ctx.resolver.resolve(SiteContext(ips=[first] if _is_ip(first) else []))
            urows.append({"source": u.source, "source_name": name,
                          "unused_key": "|".join([u.container, u.object_name, ",".join(sorted(u.device_scope))]),
                          "container": u.container, "object_name": u.object_name, "ext_ip": u.ext_ip,
                          "ext_port": u.ext_port, "int_addr": u.int_addr, "reason": u.reason,
                          "device_scope": TextArray(u.device_scope), "site_label": m.label, "site_tag": m.key,
                          "collected_at": ctx.run_started, "retired": False})
        upsert_rows(ctx.conn, "published_unused", urows, ["source_name", "unused_key"])
        cur.execute("UPDATE published_unused SET retired = TRUE WHERE source_name = %s AND collected_at < %s "
                    "AND NOT retired", (name, ctx.run_started))
        st.update({"services": len(rows), "retired": retired,
                   "unused_nat": {r_: sum(1 for u in urows if u["reason"] == r_) for r_ in UNUSED_REASONS},
                   "by_scope": {sc: sum(1 for r in rows if r["src_scope"] == sc) for sc in SCOPES},
                   "by_reach": {re_: sum(1 for r in rows if r["reach"] == re_) for re_ in REACHES},
                   "matched_to_host": sum(1 for r in rows if r["host_key"]),
                   "internal_addresses": len({r["int_ip"] for r in rows})})
        ctx.conn.commit()
        ctx.log(f"{name}: {st}")
    stats["front_end_ranges"] = front_ends
    stats["public_ranges"] = public_ranges
    if failed and len(failed) == len(sources):
        raise RuntimeError("every source failed: " + "; ".join(f"{n}: {stats[n].get('error')}" for n in failed))
    if failed:
        stats["partial"] = True
        stats["failed_sources"] = failed
    return stats
