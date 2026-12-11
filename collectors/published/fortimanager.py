"""
FortiManager: what the FortiGates it manages publish, from the policy packages
and VIP objects in its database (JSON-RPC API, read calls only).

Published = an ENABLED, ACCEPT firewall policy, from an internet-facing
interface (`internet_interfaces`, a regex over the policy's srcintf; "any"
counts), whose dstaddr is a VIP (directly or in a VIP group). One record per
internal address / port the VIP maps to:
  static-nat / port forward   extip[:extport] -> mappedip[:mappedport]
  load-balance                extip:extport  -> each realserver ip:port
  dynamic_mapping             per-device overrides of the above, each its own
                              record with that device in device_scope
Source: srcaddr "all" (and no negate, no internet-service source) = any source;
anything else = restricted, named in src_detail.

Central NAT mode (`central_nat: true`): policies don't reference VIPs, so every
enabled VIP is taken as published from any source, with a note saying the
policy wasn't checked. IPv6 VIPs (vip6), proxy policies and global (header /
footer) policies aren't read yet.

Config (collectors.published_services.sources[]):
  - name: fmg
    type: fortimanager
    base_url: "https://fortimanager.example.org"   # JSON-RPC at <base_url>/jsonrpc
    adoms: ["root"]                                 # default: every ADOM the key can see
    internet_interfaces: "(?i)^(any|wan.*|.*(internet|outside|untrust|isp).*)$"
    central_nat: false
    verify_tls: true                                # or a CA bundle path
  secrets.yaml: the same source by name, with api_key (a read-only API admin;
  FortiManager 7.2.2+ takes it as a Bearer token).

Unverified against a live FortiManager (built 2026-12-11 from the documented
JSON-RPC layout): URL paths, the `verbose` flag returning enum names, the
mappedip shape (list of {range} or of strings). tools/published_probe.py
checks them and prints counts only.
"""
import re
from typing import Any, Dict, Iterator, List

from collectors.base import as_list
from collectors.published.base import Published, expand

NAME = "fortimanager"
IMPLEMENTED = True
DEFAULT_INTERNET = r"(?i)^(any|wan.*|.*(internet|outside|untrust|isp).*)$"


class FmgError(RuntimeError):
    pass


def _rpc(session, base: str, url: str, fields: List[str] = None) -> List[Dict[str, Any]]:
    params: Dict[str, Any] = {"url": url, "verbose": 1}
    if fields:
        params["fields"] = fields
    r = session.post(f"{base}/jsonrpc", json={"id": 1, "method": "get", "params": [params]})
    if r.status_code != 200:
        raise FmgError(f"FortiManager HTTP {r.status_code} on {url}: {r.text[:200]}")
    res = (r.json().get("result") or [{}])[0]
    st = res.get("status") or {}
    if st.get("code") not in (0, None):
        if st.get("code") == -3:    # object doesn't exist (e.g. an ADOM with no VIP groups)
            return []
        raise FmgError(f"FortiManager {url}: {st.get('code')} {st.get('message')}")
    data = res.get("data")
    return data if isinstance(data, list) else ([data] if isinstance(data, dict) else [])


def _names(v: Any) -> List[str]:
    """FortiManager lists come back as ["a"] or [{"name": "a"}] depending on the field."""
    out = []
    for x in as_list(v):
        if isinstance(x, dict):
            x = x.get("name")
        if x not in (None, ""):
            out.append(str(x))
    return out


def _on(v: Any) -> bool:
    return str(v).strip().lower() in ("enable", "1", "true", "accept")


def _packages(tree: List[Dict[str, Any]], prefix: str = "") -> Iterator[tuple]:
    """Flatten the package tree (folders have subobj) -> (path, package dict)."""
    for p in tree or []:
        path = f"{prefix}{p.get('name')}"
        if str(p.get("type", "pkg")).lower() == "folder":
            yield from _packages(p.get("subobj") or [], path + "/")
        else:
            yield path, p


def _mapped(vip: Dict[str, Any]) -> List[tuple]:
    """VIP -> [(int_ip, int_port)]: realservers for load balancing, else mappedip / mappedport."""
    if str(vip.get("type", "")).lower() in ("load-balance", "server-load-balance") and vip.get("realservers"):
        return [(str(rs.get("ip")), str(rs.get("port") or "") or None) for rs in as_list(vip.get("realservers"))
                if rs.get("ip") and str(rs.get("status", "active")).lower() != "disable"]
    port = str(vip.get("mappedport") or "").strip() or None if _on(vip.get("portforward")) else None
    out = []
    for m in as_list(vip.get("mappedip")):
        rng = m.get("range") if isinstance(m, dict) else m
        out.append((str(rng), port))
    return out


def _vip_mappings(vip: Dict[str, Any]) -> List[Dict[str, Any]]:
    """The VIP itself plus each per-device dynamic mapping (with its scope)."""
    base = dict(vip, _scope_names=[])
    out = [base] if vip.get("mappedip") or vip.get("realservers") else []
    for dm in as_list(vip.get("dynamic_mapping")):
        merged = dict(vip)
        merged.update({k: v for k, v in dm.items() if v not in (None, "", [])})
        merged["_scope_names"] = [f"{s.get('name')}/{s.get('vdom')}" if s.get("vdom") else str(s.get("name"))
                                  for s in as_list(dm.get("_scope")) if isinstance(s, dict)]
        out.append(merged)
    return out


def fetch(src: Dict[str, Any], session, log) -> Iterator[Published]:
    base = str(src["base_url"]).rstrip("/")
    if not src.get("api_key"):
        raise FmgError(f"source {src.get('name')}: api_key missing (secrets.yaml)")
    session.headers["Authorization"] = f"Bearer {src['api_key']}"
    inet = re.compile(src.get("internet_interfaces") or DEFAULT_INTERNET)
    central = bool(src.get("central_nat"))

    adoms = as_list(src.get("adoms")) or [a.get("name") for a in _rpc(session, base, "/dvmdb/adom", ["name"])
                                          if a.get("name")]
    for adom in adoms:
        vips = {v.get("name"): v for v in _rpc(session, base, f"/pm/config/adom/{adom}/obj/firewall/vip")}
        groups = {g.get("name"): _names(g.get("member"))
                  for g in _rpc(session, base, f"/pm/config/adom/{adom}/obj/firewall/vipgrp")}
        log(f"{adom}: {len(vips)} VIPs, {len(groups)} VIP groups")

        if central:
            for vname, vip in vips.items():
                for m in _vip_mappings(vip):
                    for rng, port in _mapped(m):
                        for ip in expand(rng):
                            yield Published(NAME, adom, f"vip:{vname}", None, vname, str(m.get("extip") or ""),
                                            str(m.get("extport") or "") or None, ip, port,
                                            str(m.get("protocol") or "") or None, True, None,
                                            m["_scope_names"], "central NAT: policy not checked")
            continue

        for path, pkg in _packages(_rpc(session, base, f"/pm/pkg/adom/{adom}")):
            scope = [f"{s.get('name')}/{s.get('vdom')}" if s.get("vdom") else str(s.get("name"))
                     for s in as_list(pkg.get("scope member")) if isinstance(s, dict)]
            container = f"{adom}/{path}"
            for pol in _rpc(session, base, f"/pm/config/adom/{adom}/pkg/{path}/firewall/policy"):
                if not _on(pol.get("status", "enable")) or not _on(pol.get("action")):
                    continue
                srcintf = _names(pol.get("srcintf"))
                if not any(inet.search(i) for i in srcintf):
                    continue
                dst = _names(pol.get("dstaddr"))
                hit = [n for d in dst for n in (groups.get(d) or [d]) if n in vips]
                if not hit:
                    continue
                srcaddr = _names(pol.get("srcaddr"))
                src_any = (any(s.lower() in ("all", "any") for s in srcaddr)
                           and not _on(pol.get("srcaddr-negate", "disable"))
                           and not _on(pol.get("internet-service-src", "disable")))
                detail = None if src_any else (
                    ("internet services: " + ", ".join(_names(pol.get("internet-service-src-name"))))
                    if _on(pol.get("internet-service-src", "disable"))
                    else ("not " if _on(pol.get("srcaddr-negate", "disable")) else "") + ", ".join(srcaddr))
                for vname in hit:
                    for m in _vip_mappings(vips[vname]):
                        for rng, port in _mapped(m):
                            ips = expand(rng)
                            for ip in ips:
                                yield Published(
                                    NAME, container, str(pol.get("policyid")), pol.get("name") or None, vname,
                                    str(m.get("extip") or ""), str(m.get("extport") or "") or None, ip, port,
                                    str(m.get("protocol") or "") or None, src_any, detail,
                                    m["_scope_names"] or scope,
                                    "range too wide to expand; not matched to hosts" if ips == [rng] and "-" in rng
                                    else None)
