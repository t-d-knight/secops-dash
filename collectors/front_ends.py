#!/usr/bin/env python3
"""
Front ends -> front_end_services: what each load balancer / reverse proxy the firewall publishes to forwards
on to, so NAT rule health can follow firewall VIP -> front-end virtual server -> backend servers (view
published_checks). One row per (source, virtual server, backend ip:port), with the state of each end.

Adapters (ADAPTERS below), read-only:
  netscaler   NetScaler (ADC) NITRO REST API, GET only, per appliance (or HA pair's address):
                /nitro/v1/config/lbvserver                     load-balancing virtual servers: ipv46, port,
                                                               servicetype, curstate
                /nitro/v1/config/csvserver                     content-switching virtual servers
                /nitro/v1/config/lbvserver_servicegroup_binding?bulkbindings=yes   lb vserver -> service group
                /nitro/v1/config/lbvserver_service_binding?bulkbindings=yes        lb vserver -> service (ip:port)
                /nitro/v1/config/servicegroup_servicegroupmember_binding?bulkbindings=yes  group -> members
                /nitro/v1/config/csvserver_lbvserver_binding?bulkbindings=yes      cs default lb vserver
                /nitro/v1/config/csvserver_cspolicy_binding?bulkbindings=yes       cs policy -> target lb vserver
                /nitro/v1/config/cspolicy, /nitro/v1/config/csaction             policy -> action -> target lb
                                                               vserver (current firmware puts the target on a
                                                               cs action, not on the binding)
                /nitro/v1/config/vpnvserver                    Gateway (VPN / ICA proxy) virtual servers: ipv46,
                                                               port, servicetype, curstate (2026-12-26)
              A content-switching vserver's backends are those of every lb vserver it can send to; an action
              that picks its target by expression (targetvserverexpr) can't be followed, and is counted. A
              Gateway vserver (vserver_type 'vpn') ends the connection itself: one row, no backend, via "Gateway
              (ends here)"; published_checks counts it as serving the rule while it's UP. GSLB vservers aren't
              read. Auth: X-NITRO-USER / X-NITRO-PASS headers on each
              request (no session to log out of); use a read-only system user (command policy read-only).

Unverified against a live NetScaler (built 2026-12-14 from the documented NITRO layout; vpnvserver added
2026-12-26 on the assumption it carries the same ipv46 / port / servicetype / curstate as lbvserver): the field
names above, state values (UP / DOWN / OUT OF SERVICE), and port 0 / "*" meaning any port. The run's stats are
counts only.

A source that fails, or returns nothing when it had rows, keeps its previous rows (run 'partial'), as
published_services does. Every vserver address becomes a front end for published_checks (with the config
front_ends list).

Config (collectors.front_ends):
  enabled: true
  sources:
    - {name: adc-external, type: netscaler, base_url: "https://adc.example.org", verify_tls: true}
  secrets.yaml: collectors.front_ends.sources: [{name: adc-external, username: ..., password: ...}]
"""
import collections
from typing import Any, Dict, Iterator, List, Tuple

from collectors.base import RunContext, upsert_rows
from http_client import make_session

NAME = "front_ends"


class NitroError(RuntimeError):
    pass


def _get(session, base: str, path: str, key: str) -> List[Dict[str, Any]]:
    r = session.get(f"{base}/nitro/v1/config/{path}")
    if r.status_code == 404:          # NITRO: no such binding on this appliance -> nothing bound
        return []
    if r.status_code != 200:
        raise NitroError(f"NITRO HTTP {r.status_code} on {path.split('?')[0]}: {r.text[:200]}")
    body = r.json()
    if body.get("errorcode") not in (0, None):
        if body.get("errorcode") == 258:   # "No such resource"
            return []
        raise NitroError(f"NITRO {path.split('?')[0]}: {body.get('errorcode')} {body.get('message')}")
    data = body.get(key)
    return data if isinstance(data, list) else ([data] if isinstance(data, dict) else [])


def _port(v: Any) -> str:
    p = str(v if v is not None else "").strip()
    return "" if p in ("", "0", "*", "65535") else p     # ASSUMED: 0 / * / 65535 = any port


def netscaler(src: Dict[str, Any], session, log) -> Iterator[Dict[str, Any]]:
    base = str(src["base_url"]).rstrip("/")
    if not src.get("username") or not src.get("password"):
        raise NitroError(f"source {src.get('name')}: username / password missing (secrets.yaml)")
    session.headers.update({"X-NITRO-USER": str(src["username"]), "X-NITRO-PASS": str(src["password"])})
    lbs = {v.get("name"): v for v in _get(session, base, "lbvserver", "lbvserver")}
    css = {v.get("name"): v for v in _get(session, base, "csvserver", "csvserver")}
    vpns = {v.get("name"): v for v in _get(session, base, "vpnvserver", "vpnvserver")}
    lb_groups: Dict[str, List[str]] = collections.defaultdict(list)
    for b in _get(session, base, "lbvserver_servicegroup_binding?bulkbindings=yes", "lbvserver_servicegroup_binding"):
        lb_groups[b.get("name")].append(b.get("servicegroupname"))
    lb_services: Dict[str, List[Tuple[str, str, str, str]]] = collections.defaultdict(list)
    for b in _get(session, base, "lbvserver_service_binding?bulkbindings=yes", "lbvserver_service_binding"):
        lb_services[b.get("name")].append((str(b.get("ipv46") or b.get("ip") or ""), _port(b.get("port")),
                                           str(b.get("curstate") or b.get("svrstate") or ""),
                                           f"service {b.get('servicename')}"))
    members: Dict[str, List[Tuple[str, str, str]]] = collections.defaultdict(list)
    for b in _get(session, base, "servicegroup_servicegroupmember_binding?bulkbindings=yes",
                  "servicegroup_servicegroupmember_binding"):
        members[b.get("servicegroupname")].append((str(b.get("ip") or ""), _port(b.get("port")),
                                                   str(b.get("svrstate") or b.get("state") or "")))
    cs_targets: Dict[str, set] = collections.defaultdict(set)
    for b in _get(session, base, "csvserver_lbvserver_binding?bulkbindings=yes", "csvserver_lbvserver_binding"):
        cs_targets[b.get("name")].add(b.get("lbvserver"))
    # A cs policy's target lb vserver is on the binding (targetlbvserver) or, on newer configs, on the policy's
    # cs action. Address-less lb vservers a cs vserver reaches are listed as that cs vserver's backends, not as
    # vservers of their own, so "vservers" counts lb vservers with an address plus cs vservers.
    policy_action = {p.get("policyname"): p.get("action") for p in _get(session, base, "cspolicy", "cspolicy")}
    actions = {a.get("name"): a for a in _get(session, base, "csaction", "csaction")}
    by_expr = 0
    for b in _get(session, base, "csvserver_cspolicy_binding?bulkbindings=yes", "csvserver_cspolicy_binding"):
        act = actions.get(policy_action.get(b.get("policyname"))) or {}
        target = b.get("targetlbvserver") or act.get("targetlbvserver")
        if target:
            cs_targets[b.get("name")].add(target)
        elif act.get("targetvserverexpr"):
            by_expr += 1
    reached = set().union(*cs_targets.values()) if cs_targets else set()
    orphans = sum(1 for n, v in lbs.items() if str(v.get("ipv46") or "") in ("", "0.0.0.0") and n not in reached)
    log(f"{len(lbs)} lb vservers, {len(css)} cs vservers, {len(vpns)} Gateway vservers, {len(members)} service groups, "
        f"{sum(len(v) for v in lb_services.values())} directly bound services; {len(actions)} cs actions "
        f"({by_expr} bound with an expression target, not followed); {orphans} address-less lb vservers no cs "
        f"vserver reaches (not listed: Gateway / AAA / GSLB use, or unused)")

    def backends(lb_name: str) -> List[Tuple[str, str, str, str]]:
        out = list(lb_services.get(lb_name, []))
        for g in lb_groups.get(lb_name, []):
            out += [(ip, port, st, f"group {g}") for ip, port, st in members.get(g, [])]
        return out

    def rows(kind: str, v: Dict[str, Any], found: List[Tuple[str, str, str, str]], none: str = "no backend bound"):
        base_row = {"vserver": v.get("name"), "vserver_type": kind, "vip": str(v.get("ipv46") or ""),
                    "vport": _port(v.get("port")) or None, "protocol": str(v.get("servicetype") or "") or None,
                    "vserver_state": str(v.get("curstate") or v.get("effectivestate") or "") or None}
        if not found:
            yield dict(base_row, backend_ip=None, backend_port=None, backend_state=None, via=none)
        for ip, port, st, via in found:
            yield dict(base_row, backend_ip=ip or None, backend_port=port or None, backend_state=st or None, via=via)

    for name, v in lbs.items():
        if str(v.get("ipv46") or "") in ("", "0.0.0.0"):   # addressless: only reached through a cs vserver
            continue
        yield from rows("lb", v, backends(name))
    for name, v in css.items():
        found = [(ip, port, st, f"lb {t} {via}") for t in sorted(cs_targets.get(name, set()) - {None})
                 for ip, port, st, via in backends(t)]
        yield from rows("cs", v, found)
    for name, v in vpns.items():
        if str(v.get("ipv46") or "") in ("", "0.0.0.0"):   # addressless (behind a cs vserver): nothing to match
            continue
        yield from rows("vpn", v, [], none="Gateway (ends here)")


ADAPTERS = {"netscaler": netscaler}


def run(ctx: RunContext) -> Dict[str, Any]:
    cur = ctx.conn.cursor()
    sources = [s for s in (ctx.ccfg.get("sources") or []) if isinstance(s, dict)]
    if not sources:
        raise RuntimeError("collectors.front_ends.sources is empty")
    stats: Dict[str, Any] = {}
    failed = []
    for src in sources:
        name = str(src.get("name") or src.get("type"))
        st: Dict[str, Any] = {}
        stats[name] = st
        fetch = ADAPTERS.get(str(src.get("type")))
        if fetch is None:
            st["error"] = f"type {src.get('type')!r} unknown"
            failed.append(name)
            continue
        session = make_session(timeout=int(src.get("timeout", 60)), verify=src.get("verify_tls", True))
        try:
            found = list(fetch(src, session, lambda m, n=name: ctx.log(f"{n}: {m}")))
        except Exception as e:   # one appliance down mustn't take the others' rows with it
            st["error"] = f"{type(e).__name__}: {e}"[:400]
            failed.append(name)
            ctx.log(f"{name}: FAILED {st['error']}")
            continue
        rows = [dict(r, source=str(src.get("type")), source_name=name,
                     row_key="|".join([r["vserver_type"], r["vserver"] or "", r["backend_ip"] or "",
                                       r["backend_port"] or "", r["via"] or ""]),
                     collected_at=ctx.run_started, retired=False) for r in found]
        cur.execute("SELECT count(*) FROM front_end_services WHERE source_name = %s AND NOT retired", (name,))
        before = cur.fetchone()[0]
        if not rows and before:
            st["error"] = f"returned nothing, had {before} rows: kept them"
            failed.append(name)
            continue
        upsert_rows(ctx.conn, "front_end_services", rows, ["source_name", "row_key"])
        cur.execute("UPDATE front_end_services SET retired = TRUE WHERE source_name = %s AND collected_at < %s "
                    "AND NOT retired", (name, ctx.run_started))
        vs = {(r["vserver"], r["vserver_type"]) for r in rows}
        st.update({"vservers": len(vs), "rows": len(rows), "retired": cur.rowcount,
                   "vservers_not_up": len({(r["vserver"], r["vserver_type"]) for r in rows
                                           if (r["vserver_state"] or "").upper() != "UP"}),
                   "backends": len({(r["backend_ip"], r["backend_port"]) for r in rows if r["backend_ip"]}),
                   "backends_not_up": len({(r["backend_ip"], r["backend_port"]) for r in rows
                                           if r["backend_ip"] and (r["backend_state"] or "").upper() != "UP"})})
        ctx.conn.commit()
        ctx.log(f"{name}: {st}")
    if failed and len(failed) == len(sources):
        raise RuntimeError("every source failed: " + "; ".join(f"{n}: {stats[n].get('error')}" for n in failed))
    if failed:
        stats["partial"] = True
        stats["failed_sources"] = failed
    return stats
