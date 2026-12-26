"""
FortiManager: what the FortiGates it manages publish, from the policy packages
and VIP objects in its database (JSON-RPC API, read calls only).

Published = an ENABLED, ACCEPT firewall policy, from an internet or WAN
interface (regexes over the policy's srcintf), whose dstaddr is a VIP (directly
or in a VIP group). One record per internal address / port the VIP maps to:
  static-nat / port forward   extip[:extport] -> mappedip[:mappedport]
  load-balance                extip:extport  -> each realserver ip:port
  dynamic_mapping             per-device overrides of the above, each its own
                              record with that device in device_scope
Source scope (who can reach it), from the policy's srcaddr resolved through
address objects and groups, broadest member wins:
  unrestricted  all / any / 0.0.0.0/0, or srcaddr-negate (everyone except a list)
  geo           geography objects (country)
  broad         internet-service sources (cloud / SaaS provider ranges), ranges
                wider than strict_max_addresses, wildcards, and any address type
                or name it can't classify (the cautious side, with a note)
  strict        hosts, FQDNs, subnets / ranges up to strict_max_addresses

Reach (owner, 2026-12-12: a WAN rule alone isn't evidence of internet exposure):
  wan       any srcintf matches `wan_interfaces` (wan1, SD-WAN zones, "any"):
            "WAN available" unless the external scan sees the external address
  internet  otherwise, a srcintf matching `internet_interfaces` (named for the
            internet: ISP, outside, untrust)
  wan_interfaces wins where both match, so an older internet_interfaces that
  still lists wan.* / any keeps working. A policy with both kinds of srcintf is
  internet.

Unused VIPs: every VIP no enabled ACCEPT policy uses (on any interface, internal ones included, directly or
through a VIP group) is yielded as an UnusedNat, with why: no policy at all, disabled policies only, or deny
policies only. Proxy and global (header / footer) policies aren't read, so a VIP only they use shows as unused:
check before deleting. Not reported in central NAT mode.

Services and ports: each record carries its policy's service names (ALL, HTTPS, custom objects) and `ports`,
what the internal host should answer on: the VIP's mapped port when it port-forwards, else the policy's
services resolved through the ADOM's service objects and groups ("tcp/443", "udp/53", "all"; ICMP gives
nothing). Unverified against a live FortiManager: the portrange shape (string or list) and how ALL's
protocol comes back.

Central NAT mode (`central_nat: true`): policies don't reference VIPs, so every
enabled VIP is taken as published from any source, reach wan (no interface to
judge by), with a note saying the policy wasn't checked. IPv6 VIPs (vip6), proxy policies and global (header /
footer) policies aren't read yet.

Config (collectors.published_services.sources[]):
  - name: fmg
    type: fortimanager
    base_url: "https://fortimanager.example.org"   # JSON-RPC at <base_url>/jsonrpc
    adoms: ["root"]                                 # default: every ADOM the key can see
    internet_interfaces: "(?i)(internet|outside|untrust|isp)"
    wan_interfaces: "(?i)^(any|wan.*|virtual-wan-link|.*sd-?wan.*)$"
    central_nat: false
    strict_max_addresses: 256                       # ASSUMED: a wider source range counts as broad
    verify_tls: true                                # or a CA bundle path
  secrets.yaml: the same source by name, with api_key (a read-only API admin;
  FortiManager 7.2.2+ takes it as a Bearer token).

Unverified against a live FortiManager (built 2026-12-11 from the documented
JSON-RPC layout): URL paths, the `verbose` flag returning enum names, the
mappedip shape (list of {range} or of strings). tools/published_probe.py
checks them and prints counts only.
"""
import collections
import ipaddress
import re
from typing import Any, Dict, Iterator, List, Optional, Tuple

from collectors.base import as_list
from collectors.published.base import SCOPES, Published, UnusedNat, expand

NAME = "fortimanager"
IMPLEMENTED = True
DEFAULT_INTERNET = r"(?i)(internet|outside|untrust|isp)"
DEFAULT_WAN = r"(?i)^(any|wan.*|virtual-wan-link|.*sd-?wan.*)$"


def policy_reach(srcintf: List[str], inet, wan) -> Optional[str]:
    """'internet' / 'wan' for the interfaces a policy admits from, None if neither (an internal policy)."""
    kinds = {"wan" if wan.search(i) else "internet" if inet.search(i) else None for i in srcintf}
    return "internet" if "internet" in kinds else "wan" if "wan" in kinds else None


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


def _ranges(v: Any) -> List[str]:
    """A service's tcp/udp/sctp-portrange ("443", "80 8080", "1000-2000:1024-65535", or a list of those) ->
    destination ranges ("443", "1000-2000"); the part after ':' is the source port."""
    out = []
    for x in as_list(v):
        for part in str(x).split():
            dst = part.split(":", 1)[0].strip()
            if re.fullmatch(r"\d+(-\d+)?", dst):
                lo, _, hi = dst.partition("-")
                out.append(lo if not hi or hi == lo else f"{lo}-{hi}")
    return out


class ServiceResolver:
    """Service / service group names -> port specs ("tcp/443", "udp/53", "all"). FortiOS keeps its predefined
    services (HTTPS, RDP, ALL) as custom service objects too. A service with no port ranges and protocol IP
    (protocol-number 0, i.e. ALL) is every port; ICMP and other port-less protocols give nothing."""

    def __init__(self, custom: List[Dict[str, Any]], groups: Dict[str, List[str]]):
        self.custom = {c.get("name"): c for c in custom if c.get("name")}
        self.groups = groups
        self.unresolved: collections.Counter = collections.Counter()

    def _one(self, name: str, depth: int = 0) -> List[str]:
        if name in self.groups and depth < 10:
            return [x for m in self.groups[name] for x in self._one(m, depth + 1)]
        c = self.custom.get(name)
        if c is None:
            if name.upper() == "ALL":
                return ["all"]
            self.unresolved[name] += 1
            return []
        specs = [f"{proto}/{r}" for proto in ("tcp", "udp", "sctp") for r in _ranges(c.get(f"{proto}-portrange"))]
        if specs:
            return specs
        proto = str(c.get("protocol") if c.get("protocol") is not None else "").strip().upper()
        if proto in ("IP", "1") and str(c.get("protocol-number") or 0) == "0":
            return ["all"]          # ASSUMED: protocol IP / number 0 = ALL, as the predefined ALL service
        if name.upper() == "ALL":
            return ["all"]
        return []                   # ICMP, a single IP protocol, or a shape not read: no port to check

    def ports(self, names: List[str]) -> List[str]:
        out: List[str] = []
        for n in names:
            for spec in self._one(n):
                if spec not in out:
                    out.append(spec)
        return ["all"] if "all" in out else out


def _addr_kind(a: Dict[str, Any]) -> str:
    """An address object's kind from the fields it carries. Live (2026-12-11) FortiManager returned `type` as
    a NUMBER even with verbose set, so the fields decide; a type name is used only when it is one."""
    t = str(a.get("type") if a.get("type") is not None else "").strip().lower()
    if t in ("geography", "fqdn", "iprange", "ipmask", "wildcard", "wildcard-fqdn", "dynamic", "interface-subnet",
             "mac", "route-tag", "url", "nsx", "aws", "sdn"):
        return "ipmask" if t == "ipmask" else t
    if a.get("country"):
        return "geography"
    if a.get("fqdn"):
        return "fqdn"
    if a.get("start-ip") or a.get("end-ip"):
        return "iprange"
    if a.get("subnet"):
        return "ipmask"
    if a.get("wildcard"):
        return "wildcard"
    return f"type {t}" if t else "?"


def _mapped(vip: Dict[str, Any]) -> List[tuple]:
    """VIP -> [(int_ip, int_port)]: realservers for load balancing, else mappedip / mappedport.
    A load-balance VIP is recognised by its type name or, as the type may come back as a number, by having
    real servers and no mapped IP."""
    lb = (str(vip.get("type", "")).lower() in ("load-balance", "server-load-balance")
          or not [m for m in as_list(vip.get("mappedip")) if (m.get("range") if isinstance(m, dict) else m)])
    if lb and vip.get("realservers"):
        return [(str(rs.get("ip")), str(rs.get("port") or "") or None) for rs in as_list(vip.get("realservers"))
                if rs.get("ip") and str(rs.get("status", "active")).lower() != "disable"]
    port = str(vip.get("mappedport") or "").strip() or None if _on(vip.get("portforward")) else None
    out = []
    for m in as_list(vip.get("mappedip")):
        rng = m.get("range") if isinstance(m, dict) else m
        out.append((str(rng), port))
    return out


def _ext_ips(m: Dict[str, Any]) -> List[str]:
    """A mapping's external address(es). FortiManager returns extip as a list on current firmware
    (["192.0.2.10"], seen live 2026-12-26: stored as the list's text, it matched nothing) and as a plain string
    on older ones; entries may also be {range}. One address or a-b range each; '' when there is none."""
    out = []
    for e in as_list(m.get("extip")):
        v = e.get("range") if isinstance(e, dict) else e
        v = str(v or "").strip()
        if v and v not in out:
            out.append(v)
    return out or [""]


def _ext_port(m: Dict[str, Any]) -> Optional[str]:
    v = m.get("extport")
    if isinstance(v, list):
        v = v[0] if v else None
    return str(v or "") or None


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


def _size(addr: Dict[str, Any]) -> Optional[int]:
    """Number of addresses in an ipmask / iprange object, or None if unreadable."""
    try:
        if addr.get("start-ip") or addr.get("end-ip"):
            lo, hi = ipaddress.ip_address(addr["start-ip"]), ipaddress.ip_address(addr["end-ip"])
            return int(hi) - int(lo) + 1
        sub = addr.get("subnet")
        if isinstance(sub, (list, tuple)) and len(sub) == 2:
            sub = f"{sub[0]}/{sub[1]}"
        elif isinstance(sub, str) and " " in sub.strip():
            sub = "/".join(sub.split()[:2])
        return ipaddress.ip_network(str(sub), strict=False).num_addresses if sub else None
    except (ValueError, KeyError, TypeError):
        return None


class SourceClassifier:
    """srcaddr names -> (scope, detail), resolving address objects and (nested) groups."""

    def __init__(self, addrs: Dict[str, Dict[str, Any]], groups: Dict[str, List[str]], strict_max: int):
        self.addrs, self.groups, self.strict_max = addrs, groups, strict_max
        self.types_seen: collections.Counter = collections.Counter()

    def _one(self, name: str, depth: int = 0) -> List[Tuple[str, str]]:
        if name.lower() in ("all", "any"):
            return [("unrestricted", name)]
        if name in self.groups and depth < 10:
            return [x for m in self.groups[name] for x in self._one(m, depth + 1)] or [("broad", f"{name} (empty group)")]
        a = self.addrs.get(name)
        if a is None:
            self.types_seen["(not found)"] += 1
            return [("broad", f"{name} (address not found)")]
        t = _addr_kind(a)
        self.types_seen[t] += 1
        if t == "geography":
            return [("geo", f"geo {a.get('country') or name}")]
        if t in ("ipmask", "iprange"):
            n = _size(a)
            if n is None:
                return [("broad", f"{name} (range unreadable)")]
            if n >= 2 ** 32:
                return [("unrestricted", f"{name} (0.0.0.0/0)")]
            return [("broad" if n > self.strict_max else "strict", f"{name} ({n} addresses)" if n > 1 else name)]
        if t == "fqdn":
            return [("strict", f"{name} ({a.get('fqdn') or 'fqdn'})")]
        return [("broad", f"{name} ({t}, not classified)" if t.startswith("type") or t == "?"
                 else f"{name} (address type {t}, not classified)")]

    def classify(self, pol: Dict[str, Any]) -> Tuple[str, Optional[str]]:
        if _on(pol.get("internet-service-src", "disable")):
            names = _names(pol.get("internet-service-src-name")) + _names(pol.get("internet-service-src-custom"))
            self.types_seen["internet-service"] += 1
            return "broad", "internet services: " + (", ".join(names) or "?")
        srcaddr = _names(pol.get("srcaddr"))
        if _on(pol.get("srcaddr-negate", "disable")):
            return "unrestricted", "everyone except " + ", ".join(srcaddr)
        found = [x for n in srcaddr for x in self._one(n)] or [("broad", "no source address")]
        best = min(SCOPES.index(sc) for sc, _ in found)
        scope = SCOPES[best]
        if scope == "unrestricted":
            return scope, None
        top = [d for sc, d in found if sc == scope]
        more = len(found) - len(top)
        return scope, ", ".join(top[:6]) + (f" (+{len(top) - 6} more)" if len(top) > 6 else "") + \
            (f"; plus {more} narrower" if more else "")


def fetch(src: Dict[str, Any], session, log) -> Iterator[Published]:
    base = str(src["base_url"]).rstrip("/")
    if not src.get("api_key"):
        raise FmgError(f"source {src.get('name')}: api_key missing (secrets.yaml)")
    session.headers["Authorization"] = f"Bearer {src['api_key']}"
    inet = re.compile(src.get("internet_interfaces") or DEFAULT_INTERNET)
    wan = re.compile(src.get("wan_interfaces") or DEFAULT_WAN)
    central = bool(src.get("central_nat"))

    adoms = as_list(src.get("adoms")) or [a.get("name") for a in _rpc(session, base, "/dvmdb/adom", ["name"])
                                          if a.get("name")]
    for adom in adoms:
        vips = {v.get("name"): v for v in _rpc(session, base, f"/pm/config/adom/{adom}/obj/firewall/vip")}
        groups = {g.get("name"): _names(g.get("member"))
                  for g in _rpc(session, base, f"/pm/config/adom/{adom}/obj/firewall/vipgrp")}
        log(f"{adom}: {len(vips)} VIPs, {len(groups)} VIP groups")
        if not vips:
            continue
        services = ServiceResolver(
            _rpc(session, base, f"/pm/config/adom/{adom}/obj/firewall/service/custom"),
            {g.get("name"): _names(g.get("member"))
             for g in _rpc(session, base, f"/pm/config/adom/{adom}/obj/firewall/service/group")})
        sources = SourceClassifier(
            {a.get("name"): a for a in _rpc(session, base, f"/pm/config/adom/{adom}/obj/firewall/address")},
            {g.get("name"): _names(g.get("member"))
             for g in _rpc(session, base, f"/pm/config/adom/{adom}/obj/firewall/addrgrp")},
            int(src.get("strict_max_addresses", 256)))

        if central:
            for vname, vip in vips.items():
                for m in _vip_mappings(vip):
                    for rng, port in _mapped(m):
                        for ip, ext in ((i, x) for i in expand(rng) for x in _ext_ips(m)):
                            yield Published(NAME, adom, f"vip:{vname}", None, vname, ext,
                                            _ext_port(m), ip, port,
                                            str(m.get("protocol") or "") or None, True, None,
                                            m["_scope_names"], "central NAT: policy not checked",
                                            scope="unrestricted", reach="wan")
            continue

        used: Dict[str, set] = collections.defaultdict(set)   # VIP -> {"live", "disabled", "deny"}
        for path, pkg in _packages(_rpc(session, base, f"/pm/pkg/adom/{adom}")):
            scope = [f"{s.get('name')}/{s.get('vdom')}" if s.get("vdom") else str(s.get("name"))
                     for s in as_list(pkg.get("scope member")) if isinstance(s, dict)]
            container = f"{adom}/{path}"
            for pol in _rpc(session, base, f"/pm/config/adom/{adom}/pkg/{path}/firewall/policy"):
                dst = _names(pol.get("dstaddr"))
                hit = [n for d in dst for n in (groups.get(d) or [d]) if n in vips]
                live = _on(pol.get("status", "enable")) and _on(pol.get("action"))
                for vname in hit:   # any interface counts as use, internal ones included
                    used[vname].add("live" if live else "disabled" if not _on(pol.get("status", "enable"))
                                    else "deny")
                if not live or not hit:
                    continue
                reach = policy_reach(_names(pol.get("srcintf")), inet, wan)
                if reach is None:
                    continue
                scope_, detail = sources.classify(pol)
                svc_names = _names(pol.get("service"))
                svc_ports = services.ports(svc_names)
                for vname in hit:
                    for m in _vip_mappings(vips[vname]):
                        proto = str(m.get("protocol") or "tcp").lower()
                        for rng, port in _mapped(m):
                            ips = expand(rng)
                            ports = [f"{proto}/{port}"] if port and re.fullmatch(r"\d+(-\d+)?", port) else svc_ports
                            for ip, ext in ((i, x) for i in ips for x in _ext_ips(m)):
                                yield Published(
                                    NAME, container, str(pol.get("policyid")), pol.get("name") or None, vname,
                                    ext, _ext_port(m), ip, port,
                                    str(m.get("protocol") or "") or None, scope_ != "strict", detail,
                                    m["_scope_names"] or scope,
                                    "range too wide to expand; not matched to hosts" if ips == [rng] and "-" in rng
                                    else None, scope=scope_, reach=reach, services=svc_names, ports=ports)
        for vname, vip in vips.items():
            states = used.get(vname, set())
            if "live" in states:
                continue
            maps = _vip_mappings(vip)
            yield UnusedNat(NAME, adom, vname, ", ".join(sorted({x for m in maps for x in _ext_ips(m)} - {""}))
                            or None,
                            _ext_port(vip) if _on(vip.get("portforward")) else None,
                            ", ".join(f"{rng}:{port}" if port else rng for m in maps for rng, port in _mapped(m))
                            or None,
                            "disabled rule only" if "disabled" in states else "deny rule only" if states
                            else "no rule",
                            sorted({d for m in maps for d in m["_scope_names"]}))
        if services.unresolved:
            log(f"{adom}: service names not found as objects: {sum(services.unresolved.values())} uses of "
                f"{len(services.unresolved)} names (their ports aren't checked)")
        log(f"{adom}: source address types met: "
            + (", ".join(f"{t}={n}" for t, n in sources.types_seen.most_common()) or "none"))
