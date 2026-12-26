#!/usr/bin/env python3
"""
CVE watch: for an urgent CVE, which servers that run the affected service are
still vulnerable, and how exposed each one is. Built for IIS (NemesIIS) but
driven by config, so the next emergency is a config change.

Runs every 30 minutes from cron, separately from the nightly pipeline:

    */30 * * * * cd /opt/secops-dashboard && flock -n logs/.cve_watch.lock \
        venv/bin/python3 cve_watch.py --config config.yaml >> logs/cve_watch.log 2>&1

    python3 cve_watch.py --config config.yaml --probe   # read-only: counts only, writes nothing
    python3 cve_watch.py --config config.yaml --check   # validate the watches: no vendor calls, writes nothing

The watches live in their own file (config `cve_watch.watches_file`, e.g.
cve_watches.yaml beside config.yaml; cve_watches.yaml.example): they change under
time pressure, and a slip there must not stop the nightly pipeline. Watches under
config `cve_watch.watches` still work; a key in both is an error. Each watch runs on
its own: one that fails keeps its last rows while the others carry on (run
'partial', one Pushover when it starts failing). A watches file that's missing or
not valid YAML fails the run without retiring anything.

Each run, per watch (config `cve_watch.watches`):
  1. Servers in scope: with `role: <name>` (e.g. IIS), every server the nightly
     server_roles collector gives that role -- Falcon evidence first, LogicMonitor
     categories filling gaps (server_roles.py) -- plus any lm_categories_regex
     adds; the row's scope_evidence says which source put it there. Without a
     role: LogicMonitor devices (lm_devices, nightly) whose
     categories match the watch's `lm_categories_regex`. Plus servers Falcon
     flags for the CVEs that LogicMonitor doesn't list ("Falcon only": a gap in
     LM, or a server where Falcon flags the component without the service).
     Servers only: anything Falcon reports as a workstation is skipped
     (falcon_only_product_types; workstations_skipped in the run stats).
     "Falcon only" servers are stored and alert like the rest, but the
     dashboard's headline and cve_watch_counts cover the LogicMonitor ones:
     a CVE in a shared component (NemesIIS: .NET Framework) is open on nearly
     every Windows server, most of which don't run the service.
  2. Patch status, live from Falcon Spotlight: one query filtered to the watch's
     CVEs (a few hundred records, not the nightly multi-million pull).
       Vulnerable    an open/reopened finding for any of the CVEs
       Patched       findings exist and all are closed
       No finding    sensor current, Falcon has findings for these CVEs
                     elsewhere, none on this server
       Not assessed  Falcon has no findings for any of the CVEs yet, or the watch
                     is `staged: true` with no CVEs listed: set up ahead of an
                     announced release (scope and exposure only, no Spotlight
                     query, no alerts) until the CVE IDs are published
       Sensor stale  sensor not seen in stale_sensor_days (and nothing open)
       No sensor     no Falcon sensor matched the LogicMonitor hostname
       Role unconfirmed  (a watch with `role:`) the server holds the role only from an
                     installed-application record (Discover), was never seen running it, has no
                     LogicMonitor category for it, and Spotlight has no record for the CVEs on
                     it: neither the fixed_by rule nor the count applies. Live case 2026-12-14:
                     Discover reports IIS Express as "Internet Information Services", on servers
                     without the IIS web server.
     Until Spotlight has a record for a CVE on a server (open or closed), the
     watch's optional `fixed_by` rule for it decides for that server: Windows build
     (Falcon's kernel_version 10.0.<build>.<revision>, read live each run) at or
     above `min_build[<build>]`, or one of `kbs` in Falcon's installed-patch
     list (nightly). KB installed but build still below = restart pending =
     still vulnerable. Neither known = can't tell, never "fixed". Spotlight's own
     record wins on the servers it has one for; the rest stay on the rule (Spotlight
     assesses the estate over hours, and only records vulnerable hosts). Remove the
     rule once Spotlight has covered the estate. `no_fix_builds` (build ->
     OS name) marks servers whose OS gets no update (out of support): such a
     server is Vulnerable for that CVE while it has no Spotlight record, and flagged "no fix"
     whenever the CVE is open on it, assessed or not.
  3. Exposure (each row keeps the reason and the external names it matched):
       Public           a firewall / load balancer publishes it (published_services,
                        from its management plane) to anything but strict sources, directly
                        or through a load balancer vserver the rule points at
                        (front_end_services: the vserver's backends);
                        its own NIC holds a public IP the external scan sees; or
                        listed in exposure.public_hosts. Inference -- a hostname
                        Hadrian lists that resolves internally to the server, its
                        own 1:1 egress address seen externally, or Hadrian listing
                        its hostname -- is Public only when the firewall routes that
                        public address to this server; otherwise it's capped at
                        Possibly public (exposure.inference_tier: note -> a note)
                        A rule from a WAN interface (published_exposure.exposure_reach
                        = 'wan') isn't internet exposure unless the external scan sees
                        its external address: "WAN available", shown in the reason,
                        tier Internal (exposure.wan_tier: possible -> Possibly public)
       Possibly public  published to listed sources only; Falcon says internet-exposed;
                        (only with exposure.shared_nat_counts_as_possible:) its egress IP is one
                        Hadrian sees but several servers share it; it has a
                        public IP Hadrian doesn't list; it matches exposure.dmz;
                        or listed in exposure.possible_hosts
       Internal         none of the above
  4. Pushover (high priority) for servers newly in `alert_tiers` (default
     Public) and Vulnerable. Each server alerts once per episode: it can alert
     again only after it has left that state. A failing watch alerts once,
     when it starts failing.

Internal DNS: every hostname Hadrian lists is looked up from this server, the
way an internal client would (split-horizon DNS usually answers with the
internal address). An internal answer that is one of a server's NIC IPs
(Falcon or LogicMonitor) ties that external name to that server. A name that
resolves to a reverse proxy or load balancer ties to the proxy, not the server
behind it: list those servers in exposure.public_hosts.

Live each run, for just the watched servers: Spotlight findings, sensor last
seen and Windows build (Hosts), installed KBs and reboot-required (Spotlight
installed patches, filtered by aid). Anything a live call doesn't return falls
back to last night's copy for that server, and the run is 'partial'. Nightly
only: which servers run the service, team and patch group (LogicMonitor), and
the external scan (Hadrian) -- neither moves within the day.

Never takes logs/.collector.lock and never runs ensure_schema (whose DDL would
queue behind the nightly writes). It writes only cve_watch_* and its
collector_runs row (collector 'cve_watch'). Its tables are created by
ensure_schema, i.e. by deploy.sh.

Falcon API scopes: Vulnerabilities (read), Assets (read, for Discover's
internet-exposure flag; without it the run is 'partial' and that signal is
skipped). Read-only.
"""
import argparse
import collections
import datetime as dt
import concurrent.futures
import ipaddress
import json
import os
import re
import socket
import sys
import traceback
from typing import Any, Dict, List, Optional, Set, Tuple

import yaml
from psycopg2.extras import Json, execute_values

import config as config_mod
import notify
from collectors.base import as_list, parse_ts
from collectors.falcon_client import FalconClient
from collectors.published.base import SCOPE_LABEL, SCOPES, expand
from hostkeys import HostKeys
from server_roles import excluded_count, gap_exclusion_sql, load_roles, role_hosts, sources_label
from db import pg_connect

NAME = "cve_watch"
SPOTLIGHT = "/spotlight/combined/vulnerabilities/v1"
FACETS = ["cve", "host_info", "remediation"]
TABLES = ("cve_watch_hosts", "cve_watch_counts", "cve_watch_cves")

PUBLIC, POSSIBLE, INTERNAL = "Public", "Possibly public", "Internal"
NO_TEAM = "(no team)"   # the dashboard's Team filter value for servers LogicMonitor gives no team
VULN, PATCHED, NO_FINDING, NOT_ASSESSED, STALE, NO_SENSOR, UNCONFIRMED = (
    "Vulnerable", "Patched", "No finding", "Not assessed", "Sensor stale", "No sensor", "Role unconfirmed")

DEFAULTS = {
    "stale_sensor_days": 3,          # ASSUMED: assets.last_seen is refreshed nightly, so allow a missed night or two
    "alert_tiers": [PUBLIC],         # owner's call, 2026-12-11
    "alert_max_hosts": 10,           # hostnames listed in one Pushover message; the rest are counted
    "nat_max_hosts": 1,              # ASSUMED: an egress IP used by more servers than this is shared NAT, not 1:1
    "falcon_exposure_filter": "entity_type:'managed'+internet_exposure:'Yes'",
    "falcon_only_product_types": ["Server", "Domain Controller"],
    "lock_timeout": "2min",
    "page_size": 5000,               # Spotlight's max; one CVE can be open on most Windows hosts (.NET Framework)
    "resolve_external_names": True,  # look Hadrian's hostnames up in internal DNS
    "dns_workers": 16,
    "dns_timeout_s": 30,             # for all lookups together; unanswered names are skipped
    "dns_ignore_cidrs": ["127.0.0.0/8", "::1/128", "169.254.0.0/16", "0.0.0.0/8"],
}

# Addresses that are never reachable from the internet. Spelt out rather than
# ipaddress.is_global, which also excludes the documentation ranges.
_NON_PUBLIC = [ipaddress.ip_network(n) for n in (
    "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16",
    "0.0.0.0/8", "224.0.0.0/4", "240.0.0.0/4", "::1/128", "fc00::/7", "fe80::/10", "ff00::/8")]


def is_public_ip(v: Any) -> bool:
    try:
        ip = ipaddress.ip_address(str(v).strip())
    except ValueError:
        return False
    return not any(ip.version == n.version and ip in n for n in _NON_PUBLIC)


def host_key(name: Optional[str]) -> Optional[str]:
    """Same rule as lm_devices.host_key / the SQL lower(split_part(hostname, '.', 1))."""
    if not name:
        return None
    k = str(name).strip().split(".")[0].lower()
    return k or None


def _cfg(cfg: Dict[str, Any]) -> Dict[str, Any]:
    c = dict(DEFAULTS)
    c.update({k: v for k, v in (cfg.get("cve_watch") or {}).items() if v is not None})
    return c


class WatchFileError(Exception):
    """The watches file is missing, isn't valid YAML, or isn't shaped as `watches: {<key>: {...}}`."""


def watches_path(cfg: Dict[str, Any], wc: Dict[str, Any]) -> Optional[str]:
    p = str(wc.get("watches_file") or "").strip()
    if not p:
        return None
    return p if os.path.isabs(p) else os.path.join(cfg.get("_config_dir") or ".", p)


def load_watches(cfg: Dict[str, Any], wc: Dict[str, Any]) -> Dict[str, Dict[str, Any]]:
    """Every watch, enabled or not: config `cve_watch.watches` plus the file named by `cve_watch.watches_file`
    (owner, 2026-12-17: watches change under time pressure, and a slip editing them in config.yaml would stop
    the nightly pipeline too). A key in both is an error, not a silent override."""
    inline = dict(wc.get("watches") or {})
    path = watches_path(cfg, wc)
    if not path:
        return inline
    try:
        with open(path) as f:
            doc = yaml.safe_load(f)
    except FileNotFoundError:
        raise WatchFileError(f"watches file not found: {path} (cve_watch.watches_file)") from None
    except yaml.YAMLError as e:
        raise WatchFileError(f"watches file {path} is not valid YAML: {e}") from None
    doc = doc if doc is not None else {}
    if not isinstance(doc, dict) or not isinstance(doc.get("watches") or {}, dict):
        raise WatchFileError(f"watches file {path}: expected a top-level `watches:` mapping")
    fw = doc.get("watches") or {}
    bad = [k for k, v in fw.items() if not isinstance(v, dict)]
    if bad:
        raise WatchFileError(f"watches file {path}: watch {', '.join(map(str, bad))} is not a mapping")
    dup = sorted(set(inline) & set(fw))
    if dup:
        raise WatchFileError(f"watch {', '.join(dup)} is in both config.yaml and {path}: keep one")
    return {**inline, **fw}


class NoWatches(WatchFileError):
    """cve_watch is enabled but no watch was found anywhere."""


WATCH_SETTINGS = ("watches_file", "watches")


def misplaced_settings(cfg: Dict[str, Any]) -> List[str]:
    """CVE watch settings sitting outside `cve_watch:`, i.e. a lost indent. Live, 2026-12-17: `watches_file` at
    the top level of config.yaml meant the watches file was never read, and every run found no watches and
    exited quietly for four days."""
    out = [f"`{k}` is at the top level of config.yaml: indent it under cve_watch:" for k in WATCH_SETTINGS if k in cfg]
    for sec, v in cfg.items():
        if sec != "cve_watch" and not sec.startswith("_") and isinstance(v, dict) and "watches_file" in v:
            out.append(f"`watches_file` is under {sec}: move it under cve_watch:")
    return out


def no_watches_message(cfg: Dict[str, Any], wc: Dict[str, Any]) -> str:
    path = watches_path(cfg, wc)
    where = "cve_watch.watches in config.yaml" + (f" or {path}" if path else ", and cve_watch.watches_file isn't set")
    hints = misplaced_settings(cfg)
    return (f"cve_watch is enabled but found no watches (looked in {where})"
            + "".join(f"; {h}" for h in hints)
            + ". Set cve_watch.enabled: false if that's intended.")


# ---------------------------------------------------------------------------
#  Inputs
# ---------------------------------------------------------------------------
def load_lm(cur, cat_re: Optional[re.Pattern], keys: Optional[HostKeys] = None) -> Dict[str, Dict[str, Any]]:
    """host_key -> merged LogicMonitor entries for hosts whose categories match (cat_re None: every host).
    A server LM monitors twice (name and IP entry) merges: patch group from the entry
    that has one, teams combined -- the same duplicate rule as falcon_tag_sync.
    `keys`: a short name two domains share is split by address (hostkeys.py)."""
    cur.execute("""SELECT device_id, host_key, display_name, site_label, team, patch_group, patch_deadline,
                          os, categories, properties, ips
                   FROM lm_devices WHERE NOT retired AND host_key IS NOT NULL""")
    by_key: Dict[str, List[tuple]] = collections.defaultdict(list)
    for r in cur.fetchall():
        by_key[keys.lm(r[1], r[10]) if keys else r[1]].append(r)
    out = {}
    for hk, rows in by_key.items():
        if cat_re is not None and not any(cat_re.search(c or "") for r in rows for c in (r[8] or [])):
            continue
        grp = next((r for r in rows if r[5]), rows[0])
        teams = sorted({t.strip() for r in rows for t in (r[4] or "").split(",") if t.strip()})
        props: Dict[str, Any] = {}
        for r in rows:
            props.update(r[9] or {})
        out[hk] = {"device_ids": sorted(r[0] for r in rows), "display_name": grp[2], "site_label": grp[3],
                   "team": ", ".join(teams) or None, "patch_group": grp[5], "patch_deadline": grp[6],
                   "os": next((r[7] for r in rows if r[7]), None), "properties": props,
                   "ips": sorted({str(ip) for r in rows for ip in (r[10] or [])})}
    return out


def load_assets(cur, keys: Optional[HostKeys] = None):
    """Managed Falcon hosts: host_key -> newest asset row, aid -> row, egress IP -> how many hosts use it.
    `keys`: a short name two domains share keys each by FQDN (hostkeys.py)."""
    cur.execute("""SELECT source_asset_id, hostname, site_label, product_type, last_seen, ips, external_ip,
                          groups, tags, ous, os_version, kernel_version
                   FROM assets WHERE source = 'falcon' AND NOT retired
                   ORDER BY last_seen DESC NULLS LAST""")
    cols = ("aid", "hostname", "site_label", "product_type", "last_seen", "ips", "external_ip",
            "groups", "tags", "ous", "os_version", "kernel_version")
    by_key, by_aid = {}, {}
    egress: Dict[str, int] = collections.Counter()
    recent = dt.datetime.now(dt.timezone.utc) - dt.timedelta(days=30)
    for r in cur.fetchall():
        a = dict(zip(cols, r))
        by_aid[a["aid"]] = a
        hk = keys.falcon(a["aid"], a["hostname"]) if keys else host_key(a["hostname"])
        if hk and hk not in by_key:
            by_key[hk] = a
        if a["external_ip"] and a["last_seen"] and a["last_seen"] > recent:
            egress[a["external_ip"]] += 1
    return by_key, by_aid, egress, keys


_HOSTNAME = re.compile(r"^(?=.{1,253}$)[a-z0-9_]([a-z0-9_-]{0,62})(\.[a-z0-9_-]{1,63})*\.?$", re.I)


def load_hadrian(cur):
    """What the external scan sees: public IP -> ports, hostname (lower) -> (name, ports),
    and public IP -> the hostnames Hadrian saw on it."""
    cur.execute("SELECT name, ips, ports FROM external_assets WHERE NOT retired")
    ip_ports: Dict[str, Set[str]] = collections.defaultdict(set)
    ip_names: Dict[str, Set[str]] = collections.defaultdict(set)
    names: Dict[str, tuple] = {}
    for name, ips, ports in cur.fetchall():
        ps = {str(p) for p in (ports or [])}
        host = str(name).strip() if name and _HOSTNAME.match(str(name).strip()) else None
        for ip in ips or []:
            ip_ports[str(ip)].update(ps)
            if host:
                ip_names[str(ip)].add(host)
        if host:
            n, old = names.get(host.lower(), (host, set()))
            names[host.lower()] = (n, old | ps)
    return ip_ports, names, ip_names


def resolve_internal(names: List[str], workers: int, timeout_s: float, ignore: List[str]) -> Dict[str, Set[str]]:
    """Look each name up in this server's DNS. -> address -> names that resolve to it.
    Unanswered names (NXDOMAIN, timeout) are skipped: most external names have no internal record."""
    nets = [ipaddress.ip_network(c) for c in ignore or []]

    def one(n):
        try:
            return n, {ai[4][0] for ai in socket.getaddrinfo(n, None, proto=socket.IPPROTO_TCP)}
        except (OSError, UnicodeError):
            return n, set()
    out: Dict[str, Set[str]] = collections.defaultdict(set)
    ex = concurrent.futures.ThreadPoolExecutor(max_workers=max(1, workers))
    futs = [ex.submit(one, n) for n in names]
    done, _ = concurrent.futures.wait(futs, timeout=timeout_s)
    ex.shutdown(wait=False, cancel_futures=True)
    for f in done:
        n, addrs = f.result()
        for a in addrs:
            ip = ipaddress.ip_address(a.split("%")[0])
            if not any(ip.version == net.version and ip in net for net in nets):
                out[str(ip)].add(n)
    return out


def dns_through_front_ends(cur, dns_map: Dict[str, Set[str]]
                           ) -> Tuple[Dict[str, Set[str]], Dict[Tuple[str, str], str]]:
    """A name that resolves internally to a load balancer's virtual server address belongs to the servers behind
    it too (owner, 2026-12-26: the service desk's public name resolves internally to the internal ADC's VIP, so it
    was tied to nothing). Followed through chained load balancers (a backend that is another vserver's address) up
    to FE_MAX_HOPS; every vserver on the address counts (DNS carries no port).
    -> (address -> names, backends added; (backend address, name) -> the load balancer path, for the reason)."""
    cur.execute("SELECT to_regclass('front_end_services') IS NOT NULL")
    if not cur.fetchone()[0] or not dns_map:
        return dns_map, {}
    cur.execute("""SELECT vip, vport, source_name, vserver_type, vserver, backend_ip FROM front_end_services
                   WHERE NOT retired AND backend_ip IS NOT NULL""")
    behind: Dict[str, List[Tuple[str, str]]] = collections.defaultdict(list)
    for vip, vport, src, vtype, vs, bip in cur.fetchall():
        behind[vip].append((bip, f"{src} {vtype} vserver {vs or '?'} ({vip}{':' + vport if vport else ''})"))
    out: Dict[str, Set[str]] = {ip: set(ns) for ip, ns in dns_map.items()}
    via: Dict[Tuple[str, str], str] = {}
    for ip, names in dns_map.items():
        todo, seen = [(ip, "", 0)], {ip}
        while todo:
            addr, path, depth = todo.pop()
            if depth >= FE_MAX_HOPS:
                continue
            for bip, label in behind.get(addr, []):
                hop = f"{path} -> {label}" if path else label
                for nm in names:
                    out.setdefault(bip, set()).add(nm)
                    via.setdefault((bip, nm), hop)
                if bip not in seen:
                    seen.add(bip)
                    todo.append((bip, hop, depth + 1))
    return out, via


def pull_spotlight(fc: FalconClient, cves: List[str], page: int) -> List[Dict[str, Any]]:
    fql = "cve.id:[%s]" % ",".join("'%s'" % c for c in cves)
    return list(fc.iter_after(SPOTLIGHT, {"filter": fql, "facet": FACETS, "limit": page}))


def pull_exposed_aids(fc: FalconClient, flt: str) -> Set[str]:
    """Managed hosts Falcon's Discover marks internet-exposed."""
    ids = list(fc.iter_offset_ids("/discover/queries/hosts/v1", {"filter": flt}, limit=100))
    out = set()
    for i in range(0, len(ids), 100):
        for d in fc.get("/discover/entities/hosts/v1", {"ids": ids[i:i + 100]}).get("resources") or []:
            if d.get("aid"):
                out.add(d["aid"])
    return out


def live_hosts(fc: FalconClient, aids: List[str]) -> Dict[str, Dict[str, Any]]:
    """aid -> {last_seen, kernel_version}, straight from Falcon for the watched servers. The nightly
    copy in `assets` can be a day old: a reboot (new build) or a sensor coming back shows here within a run."""
    out = {}
    for i in range(0, len(aids), 500):
        for d in fc.post("/devices/entities/devices/v2", {"ids": aids[i:i + 500]}).get("resources") or []:
            if d.get("device_id"):
                out[d["device_id"]] = {"last_seen": parse_ts(d.get("last_seen")),
                                       "kernel_version": d.get("kernel_version")}
    return out


def _yes(v: Any) -> Optional[bool]:
    return None if v is None else str(v).strip().lower() in ("yes", "true", "1")


def _kbs(pats) -> Dict[str, str]:
    """KB number (digits) -> 'active' | 'pending' from an installed-patch list. Falcon's statuses seen live
    (2026-12-11): 'active' (installed, in effect) and 'pending' (installed, waiting on a restart -- ASSUMED
    from Falcon's separate pending-patch count). Anything reading as failed / missing / not ... is left out."""
    kbs: Dict[str, str] = {}
    for p in pats or []:
        status = str((p or {}).get("status") or "")
        if re.search(r"fail|miss|not", status, re.I):
            continue
        m = re.search(r"(?i)\b(?:KB)?(\d{6,8})\b", str((p or {}).get("id") or ""))
        if m and kbs.get(m.group(1)) != "active":
            kbs[m.group(1)] = "pending" if re.search(r"pend", status, re.I) else "active"
    return kbs


def live_patches(fc: FalconClient, aids: List[str], batch: int = 50) -> Dict[str, Dict[str, Any]]:
    """aid -> {kbs, reboot_required} from Spotlight's installed-patches view, for just these hosts."""
    out = {}
    for i in range(0, len(aids), batch):
        fql = "aid:[%s]" % ",".join("'%s'" % a for a in aids[i:i + batch])
        for r in fc.iter_after("/spotlight/combined/installed-patches/v1", {"filter": fql, "limit": 400}):
            if r.get("aid"):
                out[r["aid"]] = {"kbs": _kbs(r.get("installed_patches")),
                                 "reboot_required": _yes(r.get("reboot_required"))}
    return out


def load_patches(cur, aids: List[str]) -> Dict[str, Dict[str, Any]]:
    """The same from last night's falcon_patches pull (host_patch_status): the fallback."""
    cur.execute("SELECT aid, installed_patches, reboot_required FROM host_patch_status WHERE aid = ANY(%s)", (aids,))
    return {aid: {"kbs": _kbs(pats), "reboot_required": reboot} for aid, pats, reboot in cur.fetchall()}


_BUILD = re.compile(r"^\d+\.\d+\.(\d+)\.(\d+)")


def no_fix_os(rule: Dict[str, Any], kernel: Optional[str]) -> Optional[str]:
    """The OS name if this server's build is in the rule's no_fix_builds (no update released for it,
    e.g. out of support), else None."""
    m = _BUILD.match(str(kernel or ""))
    names = {str(k): v for k, v in ((rule or {}).get("no_fix_builds") or {}).items()}
    if m and m.group(1) in names:
        return f"{names[m.group(1)] or 'this OS'} (build {m.group(1)})"
    return None


def fixed_by_evidence(rule: Dict[str, Any], kernel: Optional[str], kbs: Optional[Dict[str, str]]):
    """One CVE on one server, from its build and installed KBs -> ('fixed'|'missing'|'unknown', how).
    `kbs`: KB digits -> 'active' | 'pending' (see _kbs); None or empty = Falcon gave no installed-patch list.

    Order of evidence (live finding, 2026-12-11): Falcon's kernel_version is the KERNEL FILE's version, and
    an update that doesn't replace the kernel (an out-of-band IIS fix) leaves it on the previous build. So a
    build at or above min_build proves the fix (a later cumulative update replaces the kernel), but a build
    below it proves nothing; the installed-patch list decides:
      no fix for the OS          -> missing (no_fix_builds)
      listed KB active           -> fixed
      listed KB pending          -> missing, restart pending
      build >= min_build         -> fixed
      list present, KB not in it -> missing (absent_kb_is_missing, default on)
      otherwise                  -> unknown"""
    need_by_build = {str(k): int(v) for k, v in (rule.get("min_build") or {}).items() if v is not None}
    want = {re.sub(r"(?i)^kb", "", str(k)).strip() for k in as_list(rule.get("kbs"))}
    has_list = bool(kbs)
    kbs = kbs or {}
    active = sorted(k for k in want if kbs.get(k) == "active")
    pending = sorted(k for k in want if kbs.get(k) == "pending")
    txt = lambda ks: ", ".join("KB" + k for k in ks)   # noqa: E731
    m = _BUILD.match(str(kernel or ""))
    nofix = no_fix_os(rule, kernel)
    if nofix:
        return "missing", f"no fix released for {nofix}"
    if active:
        return "fixed", f"{txt(active)} installed (active in Falcon)"
    if pending:
        return "missing", f"{txt(pending)} pending in Falcon: installed, restart pending"
    need = need_by_build.get(m.group(1)) if m else None
    if need is not None and int(m.group(2)) >= need:
        return "fixed", f"build {kernel} at or above .{need}"
    if want and has_list and rule.get("absent_kb_is_missing", True):
        return "missing", "listed KB not in Falcon's installed-patch list" + (
            f" (build {kernel})" if kernel else "")
    if not has_list:
        return "unknown", "no installed-patch list from Falcon" + (f" (build {kernel})" if kernel else "")
    return "unknown", "no listed KB installed, and no fixed build listed" + (f" for build {m.group(1)}" if m else "")


# ---------------------------------------------------------------------------
#  Classification (pure, so the rules read in one place)
# ---------------------------------------------------------------------------
def _ports(ps: Set[str]) -> str:
    return ", ".join(sorted(ps, key=lambda p: (len(p), p))) or "no ports listed"


def _regex_hit(patterns: List[str], values: List[Any]) -> Optional[str]:
    for pat in patterns or []:
        for v in values or []:
            if v and re.search(pat, str(v), re.I):
                return str(v)
    return None


FE_MAX_HOPS = 4    # load balancer chains followed (external ADC -> internal ADC VIP -> servers)


def load_published(cur) -> Dict[str, List[Dict[str, Any]]]:
    """Internal address -> the published services that reach it (published_services, any source).
    A rule into a load balancer's virtual server (front_end_services, e.g. NetScaler) also reaches every backend
    behind that vserver on a port the rule serves (owner, 2026-12-18: a server behind a published VIP is
    published), as an extra row keyed by the backend's address with `front_end` naming the vserver; a backend
    that is another vserver's address is followed on, `front_end` naming each vserver in turn."""
    cur.execute("""SELECT to_regclass('published_services') IS NOT NULL, to_regclass('published_exposure') IS NOT NULL,
                          to_regclass('front_end_services') IS NOT NULL""")
    has_table, has_view, has_fe = cur.fetchone()
    if not has_table:
        return {}
    cols = ("source", "container", "rule_id", "rule_name", "object_name", "ext_ip", "ext_port", "src_any",
            "src_detail")

    def base(a: str) -> str:
        """The columns classify_exposure reads, from published_exposure aliased `a` (or the table before it)."""
        sel = [a + c for c in cols]
        sel.append(f"coalesce({a}src_scope, CASE WHEN {a}src_any THEN 'unrestricted' ELSE 'strict' END) AS src_scope")
        # the view (made by the nightly schema step) decides WAN vs internet; before it exists, the old meaning
        sel += ([a + "exposure_reach", a + "fw_reach", a + "seen_externally"] if has_view else
                ["'internet'::text AS exposure_reach", "'internet'::text AS fw_reach", "FALSE AS seen_externally"])
        return ", ".join(sel)
    src = 'published_exposure' if has_view else 'published_services'
    sql = f"""SELECT int_ip, int_port, {base('')}, NULL::text AS front_end FROM {src} WHERE NOT retired"""
    if has_fe:
        # same port rule as published_checks: the vserver serves one of the rule's ports (or either side is "any").
        # A backend that is itself a vserver's address (owner, 2026-12-18: the external ADC hands most published
        # VIPs to the internal ADC's VIPs) is followed on, up to FE_MAX_HOPS deep, its port matching that vserver's.
        out_cols = list(cols) + ["src_scope", "exposure_reach", "fw_reach", "seen_externally"]
        label = ("s.source_name || ' ' || s.vserver_type || ' vserver ' || coalesce(s.vserver, '?') || ' (' "
                 "|| s.vip || coalesce(':' || s.vport, '') || ')'")
        sql = f"""WITH RECURSIVE hop AS (
                  SELECT s.backend_ip, s.backend_port, {base('p.')}, ({label})::text AS front_end, 1 AS depth
                  FROM {src} p
                  JOIN front_end_services s ON NOT s.retired AND s.vip = p.int_ip AND s.backend_ip IS NOT NULL
                   AND (s.vport IS NULL OR cardinality(p.ports) = 0 OR 'all' = ANY(p.ports)
                        OR EXISTS (SELECT 1 FROM unnest(p.ports) sp
                                   WHERE sp ~ '^(tcp|udp|sctp)/\\d+(-\\d+)?$' AND s.vport ~ '^\\d+$'
                                     AND s.vport::int BETWEEN split_part(split_part(sp, '/', 2), '-', 1)::int
                                         AND coalesce(nullif(split_part(split_part(sp, '/', 2), '-', 2), ''),
                                                      split_part(split_part(sp, '/', 2), '-', 1))::int))
                  WHERE NOT p.retired
                  UNION ALL
                  SELECT s.backend_ip, s.backend_port, {', '.join('h.' + c for c in out_cols)},
                         h.front_end || ' -> ' || {label}, h.depth + 1
                  FROM hop h
                  JOIN front_end_services s ON NOT s.retired AND s.vip = h.backend_ip AND s.backend_ip IS NOT NULL
                   AND (s.vport IS NULL OR h.backend_port IS NULL OR s.vport = h.backend_port)
                  WHERE h.depth < {FE_MAX_HOPS})
              {sql}
              UNION ALL
              SELECT backend_ip, backend_port, {', '.join(out_cols)}, front_end FROM hop"""
    cur.execute(sql)
    cols = [c[0] for c in cur.description]
    out: Dict[str, List[Dict[str, Any]]] = collections.defaultdict(list)
    for r in cur.fetchall():
        out[r[0]].append(dict(zip(cols, r)))
    return out


def _published_txt(p: Dict[str, Any]) -> str:
    ext = f"{p['ext_ip']}:{p['ext_port']}" if p.get("ext_port") else (p.get("ext_ip") or "?")
    rule = f"rule {p['rule_id']}" + (f" '{p['rule_name']}'" if p.get("rule_name") else "")
    to = f"{p['int_ip']}" + (f":{p['int_port']}" if p.get("int_port") else "")
    if p.get("front_end"):
        to = f"{p['front_end']} -> {to}"
    return (f"{p['source']} publishes {ext} -> {to}"
            + f" ({p['container']} {rule}" + (f", {p['object_name']}" if p.get("object_name") else "") + ")")


def _hadrian_index(hadrian):
    """name (lower) -> public addresses Hadrian saw it on, and short name -> first (name lower, name), built once
    per load_hadrian() result: classify_exposure runs for every managed host in the nightly asset_exposure."""
    key = id(hadrian)
    hit = _HIDX.get(key)
    if hit and hit[0] is hadrian:
        return hit[1], hit[2]
    _, hadrian_names, hadrian_ip_names = hadrian
    name_ips: Dict[str, Set[str]] = collections.defaultdict(set)
    for addr, nms in hadrian_ip_names.items():
        for n_ in nms:
            name_ips[n_.lower()].add(addr)
    short: Dict[str, tuple] = {}
    for nm_lower, (nm, _) in hadrian_names.items():
        short.setdefault(nm_lower.split(".")[0], (nm_lower, nm))
    _HIDX.clear()
    _HIDX[key] = (hadrian, name_ips, short)
    return name_ips, short


_HIDX: Dict[int, tuple] = {}


def classify_exposure(hk: str, asset: Optional[Dict[str, Any]], lm: Optional[Dict[str, Any]],
                      hadrian, egress: Dict[str, int], dns_map: Dict[str, Set[str]],
                      falcon_exposed: bool, ecfg: Dict[str, Any], nat_max: int,
                      published: Optional[Dict[str, List[Dict[str, Any]]]] = None,
                      dns_via: Optional[Dict[Tuple[str, str], str]] = None):
    """-> (tier, reason, external names). The strongest evidence wins; every reason found is kept.
    `hadrian` = load_hadrian()'s (ip -> ports, name -> (name, ports), ip -> names);
    `dns_map` = resolve_internal()'s internal address -> external names (with dns_through_front_ends()'s
    backends added; `dns_via` = (address, name) -> the load balancer the name actually resolves to);
    `published` = load_published(): what the firewalls / load balancers say they publish."""
    hadrian_ips, hadrian_names, hadrian_ip_names = hadrian
    public, possible, ext_names, notes, wan = [], [], set(), [], []
    # Inference (a name or an outbound address that LOOKS related) only reaches Public when the firewall's
    # own config routes that public address to this server; otherwise it's capped (owner, 2026-12-11).
    inferred = notes if str(ecfg.get("inference_tier", "possible")).lower() == "note" else possible

    nic = {str(ip) for ip in ((asset or {}).get("ips") or [])} | {str(ip) for ip in ((lm or {}).get("ips") or [])}
    # the edge's own config: the strongest evidence there is
    fw_ext: Dict[str, str] = {}   # public address the firewall routes to this server -> broadest scope
    for ip in sorted(nic):
        for p in (published or {}).get(ip, []):
            if p.get("ext_ip"):
                ext_names |= hadrian_ip_names.get(p["ext_ip"], set())
            sc = p.get("src_scope") or "unrestricted"
            if (p.get("exposure_reach") or "internet") == "wan":
                # owner, 2026-12-12: a rule from a WAN interface alone isn't internet exposure
                wan.append(_published_txt(p) + " from a WAN interface only, to " + SCOPE_LABEL.get(sc, sc)
                           + "; the external scan doesn't see its external address")
                continue
            seen = (p.get("fw_reach") == "wan" and p.get("seen_externally"))
            for e in expand(p.get("ext_ip") or ""):
                if e not in fw_ext or SCOPES.index(sc) < SCOPES.index(fw_ext[e]):
                    fw_ext[e] = sc
            txt = _published_txt(p) + " to " + SCOPE_LABEL.get(sc, sc) + (
                f" ({p['src_detail']})" if p.get("src_detail") else "") + (
                " (a WAN rule, and the external scan sees its external address)" if seen else "")
            (possible if sc == "strict" else public).append(txt)
    name_ips, short_names = _hadrian_index(hadrian)

    def routed(addrs) -> Optional[str]:
        """The broadest firewall scope routing any of these public addresses here, else None."""
        hits = [fw_ext[a] for a in addrs if a in fw_ext]
        return min(hits, key=SCOPES.index) if hits else None

    for ip in sorted(nic):
        for nm in sorted(dns_map.get(ip) or ()):
            name, ports = hadrian_names.get(nm.lower(), (nm, set()))
            ext_names.add(name)
            lb = (dns_via or {}).get((ip, nm))
            what = (f"{name} (external scan, ports {_ports(ports)}) resolves internally to {lb}, in front of its "
                    f"address {ip}" if lb else
                    f"{name} (external scan, ports {_ports(ports)}) resolves internally to its address {ip}")
            sc = routed(name_ips.get(nm.lower(), set()))
            if sc:
                (possible if sc == "strict" else public).append(
                    what + ", and the firewall routes its public address here")
            else:
                inferred.append(what + ", but no firewall rule routes its public address here")
    if hk in {str(h).lower() for h in ecfg.get("public_hosts") or []}:
        public.append("listed in cve_watch.exposure.public_hosts")
    if hk in {str(h).lower() for h in ecfg.get("possible_hosts") or []}:
        possible.append("listed in cve_watch.exposure.possible_hosts")

    own = sorted(ip for ip in nic if is_public_ip(ip))
    for ip in own:
        if ip in hadrian_ips:
            ext_names |= hadrian_ip_names.get(ip, set())
            public.append(f"own public IP {ip} seen externally (ports {_ports(hadrian_ips[ip])})")
        else:
            possible.append(f"has public IP {ip}, not in the external scan")

    ext = (asset or {}).get("external_ip")
    if ext and ext not in own and ext in hadrian_ips:
        n = egress.get(ext, 1)
        if n <= nat_max:
            ext_names |= hadrian_ip_names.get(ext, set())
            what = f"egress IP {ext} is its own (1:1 NAT) and seen externally (ports {_ports(hadrian_ips[ext])})"
            sc = routed([ext])
            if sc:
                (possible if sc == "strict" else public).append(what + ", and a firewall rule publishes it here")
            else:
                inferred.append(what + ", but no firewall rule publishes it to this server (outbound NAT only)")
        elif ecfg.get("shared_nat_counts_as_possible"):
            possible.append(f"egress IP {ext} seen externally, shared by {n} servers "
                            f"(one of them may be published)")
        else:   # outbound NAT says nothing about inbound access: a note, not a tier
            notes.append(f"egress IP {ext} is seen externally but shared by {n} servers (outbound NAT; "
                         f"not evidence it's published)")

    if hk in short_names:
        nm_lower, nm = short_names[hk]
        ext_names.add(nm)
        sc = routed(name_ips.get(nm_lower, set()))
        if sc:
            (possible if sc == "strict" else public).append(
                f"external scan lists {nm}, and the firewall routes its public address here")
        else:
            inferred.append(f"external scan lists {nm} (same name), but no firewall rule routes it here")

    if falcon_exposed:
        possible.append("Falcon marks it internet-exposed")

    dmz = ecfg.get("dmz") or {}
    a = asset or {}
    for label, pats, vals in (("Falcon host group", dmz.get("falcon_groups"), a.get("groups")),
                              ("Falcon tag", dmz.get("falcon_tags"), a.get("tags")),
                              ("OU", dmz.get("ous"), a.get("ous"))):
        hit = _regex_hit(pats, vals)
        if hit:
            possible.append(f"DMZ match: {label} {hit}")
    for prop, pat in (dmz.get("lm_properties") or {}).items():
        v = ((lm or {}).get("properties") or {}).get(prop)
        if v is not None and re.search(pat, str(v), re.I):
            possible.append(f"DMZ match: LogicMonitor {prop}")

    names = sorted(ext_names, key=str.lower)
    wan_txt = ["WAN available: " + w for w in wan]
    if str(ecfg.get("wan_tier", "internal")).lower() == "possible":
        possible += wan_txt
        wan_txt = []
    if public:
        return PUBLIC, "; ".join(public + possible + wan_txt + notes), names
    if possible:
        return POSSIBLE, "; ".join(possible + wan_txt + notes), names
    return INTERNAL, "; ".join((wan_txt or ["no sign of external exposure"]) + notes), names


def classify_status(asset, recs: List[Dict[str, Any]], assessed: Set[str], cves: List[str],
                    stale_days: float, now: dt.datetime, fb: Optional[Dict[str, tuple]] = None):
    """-> (status, detail, open_cves, fixed_cves, fix_titles, vulnerable_since, patched_at).
    `fb`: CVE -> fixed_by_evidence() for CVEs Spotlight has no record of on this server (not assessing the CVE
    yet, or not this server yet)."""
    fb = fb or {}
    fb_missing = {c for c, (st, _) in fb.items() if st == "missing"}
    fb_fixed = {c for c, (st, _) in fb.items() if st == "fixed"}
    open_c, fixed_c, titles = set(), set(), set()
    since, patched, suppressed = None, None, False
    for r in recs:
        cid = (r.get("cve") or {}).get("id") or r.get("vulnerability_id")
        st = (r.get("status") or "").lower()
        if st in ("open", "reopen"):
            open_c.add(cid)
            c = parse_ts(r.get("created_timestamp"))
            since = min(since, c) if since and c else (since or c)
            suppressed |= bool((r.get("suppression_info") or {}).get("is_suppressed"))
            for e in (r.get("remediation") or {}).get("entities") or []:
                if e.get("title"):
                    titles.add(e["title"])
        elif st == "closed":
            fixed_c.add(cid)
            c = parse_ts(r.get("closed_timestamp"))
            patched = max(patched, c) if patched and c else (patched or c)
    falcon_open = set(open_c)
    open_c |= fb_missing
    fixed_c = (fixed_c | fb_fixed) - open_c
    unassessed = [c for c in cves if c not in assessed and c not in fb]
    notes = [f"Falcon has no findings yet for {', '.join(unassessed)}"] if unassessed and (assessed or fb) else []
    why = lambda c: "no Falcon finding on this server yet" if c in assessed else "Falcon not assessing it yet"  # noqa: E731
    notes += [f"{c} {'fixed' if st == 'fixed' else 'unclear'}: {how} ({why(c)})"
              for c, (st, how) in sorted(fb.items()) if st != "missing"]
    seen = (asset or {}).get("last_seen")

    if open_c:
        d = "Missing the fix for " + ", ".join(sorted(falcon_open)) if falcon_open else ""
        if suppressed:
            d += " (suppressed in Falcon: still counted as vulnerable)"
        d = "; ".join([x for x in [d] + [f"{c} not fixed: {fb[c][1]} ({why(c)})"
                                         for c in sorted(fb_missing)] if x])
        st, detail = VULN, d
    elif not asset:
        st, detail = NO_SENSOR, "no Falcon sensor matched this hostname"
    elif not seen or seen < now - dt.timedelta(days=stale_days):
        st, detail = STALE, f"sensor last seen {seen:%Y-%m-%d}" if seen else "sensor never seen"
    elif not cves:
        st, detail = NOT_ASSESSED, "staged watch: CVE IDs not published yet"
    elif not assessed and not fb_fixed:
        st, detail = NOT_ASSESSED, "Falcon has no findings for these CVEs anywhere yet"
    elif fixed_c:
        closed = sorted(fixed_c - fb_fixed)
        st, detail = PATCHED, ("Falcon closed " + ", ".join(closed)) if closed else "fixed by build / KB"
    else:
        st, detail = NO_FINDING, "sensor current, no finding for these CVEs"
    if notes and st in (PATCHED, NO_FINDING, NOT_ASSESSED, VULN):
        detail += "; " + "; ".join(notes)
    return (st, detail, sorted(open_c), sorted(fixed_c), sorted(titles), since,
            patched if not open_c else None)


# ---------------------------------------------------------------------------
#  Run
# ---------------------------------------------------------------------------
def run_watch(cur, cfg, wc_all, wname, w, fc, assets, hadrian, dns_map, exposed_aids, now, stats, published=None,
              dns_via=None):
    cves = [str(c).strip().upper() for c in as_list(w.get("cves")) if str(c).strip()]
    # staged: a watch set up ahead of an announced release whose CVE IDs aren't out yet. It shows the scope and
    # exposure now (every server "Not assessed"); add the CVEs to the config once they're published.
    staged = not cves and bool(w.get("staged"))
    if not cves and not staged:
        raise RuntimeError(f"cve_watch.watches.{wname}: no cves listed (set `staged: true` to watch the "
                           "scope before the CVE IDs are published)")
    cat_re = re.compile(w.get("lm_categories_regex") or "(?!)")
    by_key, by_aid, egress, keys = assets
    ecfg = dict(wc_all.get("exposure") or {})
    ecfg.update(w.get("exposure") or {})

    lm = load_lm(cur, cat_re, keys)
    # role scope (server_roles, Falcon first): every server holding the role, plus any the category regex adds
    role = str(w.get("role") or "").strip()
    scope: Dict[str, Optional[str]] = {}       # host_key -> scope evidence label
    app_only: Set[str] = set()                 # role from an installed-app record only (see UNCONFIRMED)
    if role:
        rh = role_hosts(cur, role)
        if not rh:
            raise RuntimeError(f"cve_watch.watches.{wname}: role {role!r} has no servers in server_roles "
                               "(has the server_roles collector run? is the role name right?)")
        scope = {hk: sources_label(v["sources"]) for hk, v in rh.items()}
        # the role rests on an installed-app record alone (and the category doesn't add the server)
        app_only = {hk for hk, v in rh.items() if hk not in lm and v["evidence"]
                    and all(str(e).startswith("app:") for e in v["evidence"])}
        for hk in app_only:
            scope[hk] = f"{scope[hk] or 'Falcon'} (installed app only)"
        for hk in lm:
            scope.setdefault(hk, "LogicMonitor")
        lm_all = load_lm(cur, None, keys)
        lm = {hk: lm_all[hk] for hk in scope if hk in lm_all}
    recs = pull_spotlight(fc, cves, int(wc_all["page_size"])) if cves else []
    per_aid: Dict[str, List[Dict[str, Any]]] = collections.defaultdict(list)
    cve_open, cve_fixed = collections.defaultdict(set), collections.defaultdict(set)
    host_info: Dict[str, Dict[str, Any]] = {}
    for r in recs:
        aid = r.get("aid")
        if not aid:
            continue
        per_aid[aid].append(r)
        host_info.setdefault(aid, r.get("host_info") or {})
        cid = ((r.get("cve") or {}).get("id") or r.get("vulnerability_id") or "").upper()
        st = (r.get("status") or "").lower()
        if st in ("open", "reopen"):
            cve_open[cid].add(aid)
        elif st == "closed":
            cve_fixed[cid].add(aid)
    assessed = {c for c in cves if cve_open[c] or cve_fixed[c]}
    rules = {str(k).strip().upper(): v or {} for k, v in (w.get("fixed_by") or {}).items()}
    # build / KB rules apply per server until Spotlight has a record for that CVE on THAT server: Spotlight
    # assesses the estate over hours, and switching every server over at its first record turned the not-yet-
    # assessed ones into "No finding" (2026-12-12)
    fb_cves = [c for c in cves if c in rules]

    # population: LM servers running the service, then servers only Falcon knows about
    hosts: Dict[str, Dict[str, Any]] = {}
    in_src = "Role" if role else "LogicMonitor"      # in scope; "Falcon only" = Spotlight flags it, outside scope
    for hk in (scope if role else lm):
        hosts[hk] = {"lm": lm.get(hk), "asset": by_key.get(hk), "source": in_src, "scope": scope.get(hk),
                     "app_only": hk in app_only}
    only_types = {t.lower() for t in wc_all["falcon_only_product_types"]}
    for aid, rs in per_aid.items():
        hi = host_info[aid]
        a = by_aid.get(aid)
        hk = keys.falcon(aid, hi.get("hostname") or (a or {}).get("hostname")) if keys else \
            host_key(hi.get("hostname") or (a or {}).get("hostname"))
        if not hk:
            continue
        if hk in hosts:
            if hosts[hk]["asset"] is None or hosts[hk]["asset"]["aid"] != aid:
                # LM's hostname matched a different (older) sensor record, or none: trust Spotlight's aid
                hosts[hk]["asset"] = a or hosts[hk]["asset"]
            continue
        if (hi.get("product_type_desc") or "").lower() not in only_types:
            continue
        if not any((r.get("status") or "").lower() in ("open", "reopen", "closed") for r in rs):
            continue
        hosts[hk] = {"lm": None, "asset": a, "source": "Falcon only", "host_info": hi, "aid": aid}

    # servers only (owner, 2026-12-11): LogicMonitor monitors no workstations, but a hostname can still
    # match a workstation's sensor; Falcon's own product type decides
    ws = [hk for hk, h in hosts.items() if ((h["asset"] or {}).get("product_type") or "") == "workstation"]
    for hk in ws:
        del hosts[hk]

    # Live, for just these servers: sensor last seen + build, installed KBs + reboot required. Whatever
    # the live calls don't return falls back to last night's copy, server by server.
    aids = sorted({(h["asset"] or {}).get("aid") or h.get("aid") for h in hosts.values()} - {None})
    live: Dict[str, Dict[str, Any]] = {}
    live_patch_n = 0
    patches = load_patches(cur, aids)
    if aids:
        try:
            live = live_hosts(fc, aids)
        except Exception as e:   # Hosts scope or API trouble: nightly last_seen / build
            stats["partial"] = True
            stats["live_hosts_error"] = f"{type(e).__name__}: {e}"[:300]
        try:
            lp = live_patches(fc, aids)
            patches.update(lp)
            live_patch_n = len(lp)
        except Exception as e:   # filter not accepted, scope: nightly installed-patch list
            stats["partial"] = True
            stats["live_patches_error"] = f"{type(e).__name__}: {e}"[:300]
    live_hosts_n = len(live)
    fb_count = {c: collections.Counter() for c in fb_cves}

    cur.execute("SELECT host_key, alerted_at FROM cve_watch_hosts WHERE watch = %s AND NOT retired", (wname,))
    alerted_before = dict(cur.fetchall())
    alert_tiers = set(as_list(wc_all["alert_tiers"]))
    ungrouped = cfg.get("ungrouped_label", "Ungrouped")
    rows, to_alert = [], []
    for hk, h in sorted(hosts.items()):
        a, l = h["asset"], h["lm"]
        aid = (a or {}).get("aid") or h.get("aid")
        lv = live.get(aid) or {}
        if a and lv:
            seen = max(x for x in (lv.get("last_seen"), a.get("last_seen")) if x) if (
                lv.get("last_seen") or a.get("last_seen")) else None
            a = dict(a, last_seen=seen, kernel_version=lv.get("kernel_version") or a.get("kernel_version"))
        pt = patches.get(aid) or {}
        rs = per_aid.get(aid, []) if aid else []
        hi = host_info.get(aid) or {}
        fb = {}
        # role from an installed-app record only, and Spotlight silent: don't infer from the build / KB rule
        unconfirmed = bool(h.get("app_only")) and not any(
            (r.get("status") or "").lower() in ("open", "reopen", "closed") for r in rs)
        if a and fb_cves and not unconfirmed:
            on_host = {((r.get("cve") or {}).get("id") or r.get("vulnerability_id") or "").upper() for r in rs
                       if (r.get("status") or "").lower() in ("open", "reopen", "closed")}
            fb = {c: fixed_by_evidence(rules[c], a.get("kernel_version"), pt.get("kbs"))
                  for c in fb_cves if c not in on_host}
            for c, (st_, _) in fb.items():
                if h["source"] != "Falcon only":
                    fb_count[c][st_] += 1
        status, detail, oc, fx, titles, since, patched = classify_status(
            a, rs, assessed, cves, float(wc_all["stale_sensor_days"]), now, fb)
        if unconfirmed and status not in (STALE, NO_SENSOR):
            status, detail = UNCONFIRMED, (
                f"{role} only from an installed-application record (Discover): never seen running, no LogicMonitor "
                f"category, no Spotlight record for these CVEs. Check by hand (IIS Express is reported the same "
                f"way); not counted as vulnerable")
        # open, and no update exists for this server's OS: patching can't close it (replace, isolate, filter)
        no_fix = sorted({no_fix_os(rules.get(c), (a or {}).get("kernel_version")) for c in oc} - {None})
        if no_fix and "no fix released" not in detail:   # already said, while the CVE is judged by build
            detail += f"; no fix released for {', '.join(no_fix)}"
        falcon_exp = (aid in exposed_aids) or str(hi.get("internet_exposure") or "").lower() == "yes"
        tier, reason, ext_names = classify_exposure(hk, a, l, hadrian, egress, dns_map, falcon_exp, ecfg,
                                                    int(wc_all["nat_max_hosts"]), published, dns_via)
        qualifies = status == VULN and tier in alert_tiers
        prev = alerted_before.get(hk)
        alerted = (prev or now) if qualifies else None
        site = (l or {}).get("site_label") or (a or {}).get("site_label") or ungrouped
        row = {
            "watch": wname, "host_key": hk,
            "hostname": (a or {}).get("hostname") or (l or {}).get("display_name") or hi.get("hostname") or hk,
            "aid": aid, "lm_device_ids": (l or {}).get("device_ids"), "source": h["source"],
            "scope_evidence": h.get("scope"),
            "site_label": site, "team": (l or {}).get("team"),
            "patch_group": (l or {}).get("patch_group"), "patch_deadline": (l or {}).get("patch_deadline"),
            "os": (a or {}).get("os_version") or (l or {}).get("os"),
            "status": status, "status_detail": detail, "open_cves": oc, "fixed_cves": fx, "fix_titles": titles,
            "exposure": tier, "exposure_reason": reason, "external_names": ext_names,
            "sensor_last_seen": (a or {}).get("last_seen"), "reboot_required": pt.get("reboot_required"),
            "no_fix": bool(no_fix), "vulnerable_since": since, "patched_at": patched,
            "alerted_at": alerted, "checked_at": now, "retired": False,
        }
        rows.append(row)
        if qualifies and not prev:
            to_alert.append(row)

    cols = list(rows[0].keys()) if rows else []
    if rows:
        execute_values(cur, f"""
            INSERT INTO cve_watch_hosts ({', '.join(cols)}) VALUES %s
            ON CONFLICT (watch, host_key) DO UPDATE SET
            {', '.join(f'{c} = EXCLUDED.{c}' for c in cols if c not in ('watch', 'host_key'))}""",
            [tuple(r[c] for c in cols) for r in rows])
    cur.execute("UPDATE cve_watch_hosts SET retired = TRUE, alerted_at = NULL "
                "WHERE watch = %s AND checked_at < %s AND NOT retired", (wname, now))
    # progress chart: servers LogicMonitor says run the service. "Falcon only" can be every Windows server
    # when the CVE sits in a shared component (.NET Framework), which would bury the servers that matter.
    counts = collections.Counter((r["exposure"], r["status"], r["team"] or NO_TEAM, donut_slice(r))
                                 for r in rows if r["source"] != "Falcon only")
    if counts:
        execute_values(cur, "INSERT INTO cve_watch_counts (watch, checked_at, exposure, status, team, slice, hosts) "
                            "VALUES %s", [(wname, now, e, s, t, sl, n) for (e, s, t, sl), n in counts.items()])
    cur.execute("DELETE FROM cve_watch_cves WHERE watch = %s", (wname,))
    execute_values(cur, "INSERT INTO cve_watch_cves (watch, cve_id, open_hosts, fixed_hosts, by_build_missing, "
                        "by_build_fixed, by_build_unknown, checked_at) VALUES %s",
                   [(wname, c, len(cve_open[c]), len(cve_fixed[c]),
                     *((fb_count[c]["missing"], fb_count[c]["fixed"], fb_count[c]["unknown"]) if c in fb_count
                       else (None, None, None)), now) for c in cves])

    stats[wname] = {"hosts": len(rows), "lm_hosts": len(lm), "spotlight_records": len(recs),
                    **({"staged": True} if staged else {}),
                    **({"role": role, "role_hosts": len(scope),
                        "by_scope_evidence": dict(collections.Counter(scope.values()))} if role else {}),
                    "live_hosts": live_hosts_n, "live_patch_hosts": live_patch_n,
                    "falcon_only": sum(1 for r in rows if r["source"] == "Falcon only"),
                    "workstations_skipped": len(ws),
                    "not_assessed_cves": [c for c in cves if c not in assessed],
                    "checked_by_build_kb": {c: dict(n) for c, n in fb_count.items()},

                    "by_status": dict(collections.Counter(r["status"] for r in rows)),
                    "by_exposure": dict(collections.Counter(r["exposure"] for r in rows)),
                    "matched_external_names": sum(1 for r in rows if r["external_names"]),
                    "alerts": len(to_alert)}
    return w.get("title") or wname, to_alert


def donut_slice(r: Dict[str, Any]) -> str:
    """The dashboard donut's slice for a host row (one each, no overlap)."""
    if r["status"] == VULN:
        return "No fix" if r.get("no_fix") else "Restart pending" if r.get("reboot_required") else "Unpatched"
    return {PATCHED: "Patched", NO_FINDING: "No finding"}.get(r["status"], "Can't tell")


def send_alert(cfg, title: str, rows: List[Dict[str, Any]], max_hosts: int) -> bool:
    tiers = sorted({r["exposure"].lower() for r in rows})
    lines = [f"{r['hostname']} ({r['site_label']})"
             + (f" as {', '.join(r['external_names'][:3])}" if r["external_names"] else "")
             + f": {', '.join(r['open_cves'])}" + (" (no fix for its OS)" if r.get("no_fix") else "")
             for r in rows[:max_hosts]]
    if len(rows) > max_hosts:
        lines.append(f"... and {len(rows) - max_hosts} more")
    noun = "server" if len(rows) == 1 else "servers"
    return notify.send(cfg, f"{title}: {len(rows)} {' / '.join(tiers)} {noun} vulnerable",
                       "\n".join(lines) + "\n\nSee the CVE watch dashboard.", notify.HIGH)


def _tables_ready(cur) -> List[str]:
    cur.execute("SELECT " + ", ".join(f"to_regclass('{t}') IS NOT NULL" for t in TABLES))
    return [t for t, ok in zip(TABLES, cur.fetchone()) if not ok]


def run(cfg) -> int:
    wc = _cfg(cfg)
    if not wc.get("enabled"):
        print("[cve_watch] disabled; nothing to do")
        return 0
    # A broken watches file fails the run below, inside the error path: nothing is retired (every watch would
    # look removed), the dashboard keeps the last good rows, and one alert goes out.
    # No watches at all while enabled fails the same way (owner, 2026-12-22): it used to exit quietly, so a
    # misplaced watches_file froze the dashboard on its last rows with no run recorded and no alert.
    try:
        all_watches = load_watches(cfg, wc)
        watches: Optional[Dict[str, Any]] = {k: v for k, v in all_watches.items() if (v or {}).get("enabled", True)}
        file_err: Optional[WatchFileError] = None if all_watches else NoWatches(no_watches_message(cfg, wc))
    except WatchFileError as e:
        watches, file_err = None, e
    misplaced = misplaced_settings(cfg)
    conn = pg_connect(cfg)
    cur = conn.cursor()
    cur.execute("SET lock_timeout = %s", (str(wc["lock_timeout"]),))
    missing = _tables_ready(cur)
    if missing:
        print(f"[cve_watch] tables missing: {missing}. Deploy first (deploy.sh runs ensure_schema).",
              file=sys.stderr)
        return 2
    started = dt.datetime.now(dt.timezone.utc)
    cur.execute("SELECT status, stats FROM collector_runs WHERE collector = %s AND status <> 'running' "
                "ORDER BY started_at DESC LIMIT 1", (NAME,))
    prev = cur.fetchone()
    prev_failed = set(((prev[1] or {}) if prev else {}).get("failed_watches") or [])
    cur.execute("INSERT INTO collector_runs (collector, started_at, status) VALUES (%s, %s, 'running') RETURNING id",
                (NAME, started))
    run_id = cur.fetchone()[0]
    conn.commit()

    if file_err is None and not watches:
        # every watch disabled: a deliberate state. Their rows leave the dropdown; no vendor calls.
        cur.execute("UPDATE cve_watch_hosts SET retired = TRUE, alerted_at = NULL WHERE NOT retired")
        stats0 = {"enabled_watches": 0, "retired_watch_rows": cur.rowcount}
        cur.execute("UPDATE collector_runs SET finished_at = now(), status = 'ok', stats = %s WHERE id = %s",
                    (Json(stats0), run_id))
        conn.commit()
        conn.close()
        print(f"[cve_watch] every watch is disabled; nothing to check {json.dumps(stats0)}", flush=True)
        return 0

    stats: Dict[str, Any] = {}
    failed: Dict[str, str] = {}
    try:
        if file_err:
            raise file_err
        fc = FalconClient(cfg, wc)
        keys = HostKeys(cur)
        assets = load_assets(cur, keys)
        stats.update(keys.stats())
        hadrian = load_hadrian(cur)
        published = load_published(cur)
        stats["published_addresses"] = len(published)
        dns_map: Dict[str, Set[str]] = {}
        if wc["resolve_external_names"] and hadrian[1]:
            dns_map = resolve_internal([n for n, _ in hadrian[1].values()], int(wc["dns_workers"]),
                                       float(wc["dns_timeout_s"]), wc["dns_ignore_cidrs"])
        stats["external_names"] = len(hadrian[1])
        stats["external_names_resolving_internally"] = len({n for ns in dns_map.values() for n in ns})
        dns_map, dns_via = dns_through_front_ends(cur, dns_map)
        stats["external_names_via_load_balancer"] = len({n for _, n in dns_via})
        try:
            exposed = pull_exposed_aids(fc, wc["falcon_exposure_filter"])
            stats["falcon_exposed_hosts"] = len(exposed)
        except Exception as e:   # Assets scope missing or Discover down: the other signals still stand
            exposed = set()
            stats["partial"] = True
            stats["falcon_exposure_error"] = f"{type(e).__name__}: {e}"[:300]
            print(f"[cve_watch] Falcon internet-exposure lookup failed, skipped: {stats['falcon_exposure_error']}")
        alerts = []
        # Each watch stands alone (owner, 2026-12-17): one that fails (a bad regex, a role with no servers, a
        # CVE Spotlight rejects) rolls back to its savepoint and keeps its last rows; the others still run.
        for wname, w in watches.items():
            cur.execute("SAVEPOINT watch")
            try:
                alerts.append(run_watch(cur, cfg, wc, wname, w, fc, assets, hadrian, dns_map, exposed, started,
                                        stats, published, dns_via))
                cur.execute("RELEASE SAVEPOINT watch")
            except Exception as e:
                cur.execute("ROLLBACK TO SAVEPOINT watch")
                failed[wname] = f"{type(e).__name__}: {e}"[:600]
                stats[wname] = {"error": failed[wname]}
                print(f"[cve_watch] watch {wname} FAILED (its last rows kept):", file=sys.stderr)
                traceback.print_exc()
        if failed:
            stats["failed_watches"] = sorted(failed)
            stats["partial"] = True
            if len(failed) == len(watches):
                raise RuntimeError("every watch failed: " + "; ".join(f"{k}: {v}" for k, v in failed.items()))
        # a watch taken out of the config (or disabled) leaves the dropdown instead of showing frozen numbers;
        # its history in cve_watch_counts stays, and re-adding it brings its rows back
        cur.execute("UPDATE cve_watch_hosts SET retired = TRUE, alerted_at = NULL "
                    "WHERE NOT retired AND NOT (watch = ANY(%s))", (list(watches),))
        stats["retired_watch_rows"] = cur.rowcount
        conn.commit()     # store first: a Pushover outage mustn't lose the run, nor re-alert next time
        for title, rows in alerts:
            if rows and not send_alert(cfg, title, rows, int(wc["alert_max_hosts"])):
                print(f"[cve_watch] alert for {title} not sent (notify disabled or Pushover failed)")
        # a watch failing alone: one alert when it starts failing (the whole run failing has its own, below)
        new_fail = sorted(set(failed) - prev_failed)
        if new_fail:
            notify.send(cfg, f"CVE watch: {len(new_fail)} watch{'es' if len(new_fail) > 1 else ''} failing",
                        "\n".join(f"{(watches[k] or {}).get('title') or k}: {failed[k][:300]}" for k in new_fail)
                        + "\n\nThe other watches still run; the failing ones keep their last rows. "
                          "See logs/cve_watch.log, or run cve_watch.py --check.", notify.HIGH)
        if misplaced:
            stats["misplaced_settings"] = misplaced
            stats["partial"] = True
            print("[cve_watch] config: " + "; ".join(misplaced), file=sys.stderr)
            if not ((prev[1] or {}) if prev else {}).get("misplaced_settings"):
                notify.send(cfg, "CVE watch: a setting is in the wrong place",
                            "\n".join(misplaced) + "\n\nThe watches found still run; any others aren't being "
                            "checked. Run cve_watch.py --check after fixing config.yaml.", notify.HIGH)
        status, err = ("partial" if stats.get("partial") else "ok"), None
    except Exception as e:
        conn.rollback()
        status, err = "error", f"{type(e).__name__}: {e}"
        traceback.print_exc()
        if not prev or prev[0] != "error":
            notify.send(cfg, "CVE watch failing", f"{err[:600]}\n\nSee logs/cve_watch.log. "
                        "No further alerts until it recovers.", notify.HIGH)
    cur.execute("UPDATE collector_runs SET finished_at = now(), status = %s, stats = %s, error = %s WHERE id = %s",
                (status, Json(stats, dumps=lambda o: json.dumps(o, default=str)), err and err[:4000], run_id))
    conn.commit()
    conn.close()
    print(f"[cve_watch] {status} {json.dumps(stats, default=str)}", flush=True)
    return 0 if status != "error" else 1


GAP_TEMPLATE = """SELECT DISTINCT ON (lower(split_part(hostname, '.', 1)))
                        source_asset_id AS aid, lower(split_part(hostname, '.', 1)) AS host_key
                 FROM assets WHERE source = 'falcon' AND NOT retired AND hostname IS NOT NULL
                   AND product_type IN ('server', 'domain_controller') AND last_seen > now() - interval '7 days'
                   AND ({excl})
                 ORDER BY lower(split_part(hostname, '.', 1)), last_seen DESC NULLS LAST"""


def scope_gap(cur, wname: str, w: Dict[str, Any], in_scope: Set[str], cfg: Optional[Dict[str, Any]] = None) -> None:
    """Counts only: servers Falcon suggests run the service that LogicMonitor's category leaves out, and why
    (not in LogicMonitor at all, or in it without the category). Evidence: this watch's 'Falcon only' rows
    (Spotlight flags the CVE), Falcon's computed asset roles, Spotlight product families on the server."""
    GAP_SERVERS = GAP_TEMPLATE.format(excl=gap_exclusion_sql(cur, cfg or {}))   # noqa: N806
    n_ex = excluded_count(cur, cfg or {})
    if n_ex:
        print(f"[{wname}] scope gap leaves out {n_ex} servers (server_roles.gap_exclude_falcon_groups / _tags)")
    role_re = w.get("falcon_roles_regex") or r"(?i)(\bweb\b|iis)"
    prod_re = w.get("spotlight_product_regex") or r"(?i)(\biis\b|internet information)"
    cur.execute("SELECT DISTINCT host_key FROM lm_devices WHERE NOT retired AND host_key IS NOT NULL")
    in_lm = {r[0] for r in cur.fetchall()}
    cur.execute(f"SELECT count(*) FROM ({GAP_SERVERS}) s")
    n_srv = cur.fetchone()[0]
    cur.execute(f"SELECT host_key FROM ({GAP_SERVERS}) s")
    falcon_keys = {r[0] for r in cur.fetchall()}
    print(f"[{wname}] scope gap: active Falcon servers {n_srv}; watch scope {len(in_scope)}, of which "
          f"with an active Falcon server {len(in_scope & falcon_keys)}")

    def split(keys: Set[str]) -> str:
        keys = keys - in_scope
        return (f"{len(keys)} outside the scope: {len(keys - in_lm)} not in LogicMonitor, "
                f"{len(keys & in_lm)} in LogicMonitor without the category")
    cur.execute("SELECT host_key FROM cve_watch_hosts WHERE watch = %s AND source = 'Falcon only' AND NOT retired",
                (wname,))
    print(f"[{wname}]   Spotlight flags the CVE ('Falcon only' rows): "
          + split({r[0] for r in cur.fetchall()} & falcon_keys))
    cur.execute(f"""SELECT r, s.host_key FROM ({GAP_SERVERS}) s JOIN host_insights h ON h.aid = s.aid,
                           unnest(h.asset_roles) r""")
    roles = collections.defaultdict(set)
    for r, hk in cur.fetchall():
        roles[r].add(hk)
    hit = {r: ks for r, ks in roles.items() if re.search(role_re, r or "")}
    print(f"[{wname}]   Falcon asset roles matching {role_re} ("
          + (", ".join(f"{r}={len(ks)}" for r, ks in sorted(hit.items())) or "none") + "): "
          + split(set().union(*hit.values()) if hit else set()))
    cur.execute(f"""SELECT concat_ws(' / ', v.product_family, v.product_key), s.host_key FROM vuln_findings v
                    JOIN ({GAP_SERVERS}) s ON s.aid = v.source_asset_id
                    WHERE v.source = 'falcon_spotlight'
                      AND coalesce(v.product_family, v.product_key) IS NOT NULL
                    GROUP BY 1, 2""")
    prods = collections.defaultdict(set)
    for f, hk in cur.fetchall():
        if re.search(prod_re, f or ""):
            prods[f].add(hk)
    print(f"[{wname}]   Spotlight products (family / key) matching {prod_re} ("
          + (", ".join(f"{f}={len(ks)}" for f, ks in sorted(prods.items())) or "none") + "): "
          + split(set().union(*prods.values()) if prods else set()))
    every = set().union(*hit.values(), *prods.values()) if (hit or prods) else set()
    print(f"[{wname}]   any Falcon evidence: {split(every)}; scope + these = {len(in_scope | every)}")


def probe(cfg) -> int:
    """Read-only: what would a run see? Counts only (safe to paste back)."""
    wc = _cfg(cfg)
    wc["watches"] = load_watches(cfg, wc)
    conn = pg_connect(cfg)
    cur = conn.cursor()
    cur.execute("SELECT max(collected_at), count(*) FROM lm_devices WHERE NOT retired")
    when, n = cur.fetchone()
    print(f"lm_devices: {n} current devices, last collected {when}")
    cur.execute("""SELECT c, count(*) FROM lm_devices, unnest(categories) c WHERE NOT retired
                   GROUP BY c ORDER BY 2 DESC""")
    cats = cur.fetchall()
    fc = FalconClient(cfg, wc)
    keys = HostKeys(cur)
    print(f"short hostnames two domains share (keyed by FQDN, LogicMonitor matched by address): "
          f"{len(keys.clashing)}")
    for wname, w in (wc.get("watches") or {}).items():
        cat_re = re.compile(w.get("lm_categories_regex") or "(?!)")
        hits = [(c, k) for c, k in cats if cat_re.search(c or "")]
        print(f"\n[{wname}] LM categories matching {cat_re.pattern!r}: "
              + (", ".join(f"{c}={k}" for c, k in hits) or "NONE"))
        lm = load_lm(cur, cat_re, keys)
        print(f"[{wname}] servers in scope from LogicMonitor: {len(lm)}")
        in_scope = set(lm)
        role = str(w.get("role") or "").strip()
        if role:
            rh = role_hosts(cur, role)
            in_scope |= set(rh)
            by = collections.Counter(sources_label(v["sources"]) for v in rh.values())
            print(f"[{wname}] role {role!r} (server_roles): {len(rh)} servers ("
                  + (", ".join(f"{k}={n}" for k, n in sorted(by.items(), key=str)) or "NONE: run the collector")
                  + f"); in scope with the category: {len(in_scope)}")
            weak = [hk for hk, v in rh.items() if hk not in lm and v["evidence"]
                    and all(str(e).startswith("app:") for e in v["evidence"])]
            print(f"[{wname}]   of those, from an installed-app record only (Role unconfirmed unless Spotlight has a "
                  f"record): {len(weak)}")
        scope_gap(cur, wname, w, in_scope, cfg)
        cur.execute("""SELECT a.source_asset_id FROM assets a WHERE a.source = 'falcon' AND NOT a.retired
                       AND lower(split_part(a.hostname, '.', 1)) = ANY(%s) LIMIT 5""", (list(in_scope),))
        sample = [r[0] for r in cur.fetchall()]
        for label, fn in (("live host details", lambda: live_hosts(fc, sample)),
                          ("live installed patches (filter by aid)", lambda: live_patches(fc, sample))):
            try:
                print(f"[{wname}] {label}: OK, {len(fn())} of {len(sample)} sample servers returned")
            except Exception as e:
                print(f"[{wname}] {label}: FAILED {type(e).__name__}: {str(e)[:300]}")
        cur.execute("""SELECT coalesce(substring(a.kernel_version from '^\\d+\\.\\d+\\.(\\d+)'), '(none)'),
                              count(DISTINCT a.source_asset_id)
                       FROM assets a WHERE a.source = 'falcon' AND NOT a.retired
                         AND lower(split_part(a.hostname, '.', 1)) = ANY(%s) GROUP BY 1 ORDER BY 2 DESC""",
                    (list(in_scope),))
        print(f"[{wname}] their Windows builds (for fixed_by.min_build): "
              + (", ".join(f"{b}={n}" for b, n in cur.fetchall()) or "none matched"))
        cves = [str(c).upper() for c in as_list(w.get("cves"))]
        if not cves:
            print(f"[{wname}] no CVEs listed" + (" (staged): Spotlight not queried" if w.get("staged") else
                                               ": the run would fail; set `staged: true` or list the CVEs"))
            continue
        try:
            recs = pull_spotlight(fc, cves, int(wc["page_size"]))
            by = collections.Counter(((r.get("cve") or {}).get("id"), r.get("status")) for r in recs)
            print(f"[{wname}] Spotlight records: {len(recs)} -> "
                  + (", ".join(f"{c} {s}={k}" for (c, s), k in sorted(by.items(), key=str)) or "none yet"))
        except Exception as e:
            print(f"[{wname}] Spotlight query FAILED: {type(e).__name__}: {str(e)[:300]}")
    if not any(re.search((w.get("lm_categories_regex") or "(?!)"), c or "")
               for w in (wc.get("watches") or {}).values() for c, _ in cats):
        print("\nNo category matched. Most common LM categories (to pick a regex from):")
        print(", ".join(f"{c}={k}" for c, k in cats[:40]))
    try:
        print(f"\nFalcon internet-exposed managed hosts: {len(pull_exposed_aids(fc, wc['falcon_exposure_filter']))}")
    except Exception as e:
        print(f"\nFalcon internet-exposure lookup FAILED: {type(e).__name__}: {str(e)[:300]}")
    cur.execute("""SELECT count(DISTINCT aid), count(*), count(*) FILTER (WHERE p->>'id' ~* '^(KB)?\\d{6,8}$'),
                          count(DISTINCT p->>'status')
                   FROM host_patch_status, jsonb_array_elements(coalesce(installed_patches, '[]')) p""")
    hosts_n, ids_n, kb_like, statuses = cur.fetchone()
    cur.execute("""SELECT DISTINCT p->>'status' FROM host_patch_status,
                   jsonb_array_elements(coalesce(installed_patches, '[]')) p ORDER BY 1 LIMIT 20""")
    print(f"\nInstalled-patch list: {hosts_n} hosts, {ids_n} entries, {kb_like} look like KB numbers; "
          f"status values: {', '.join(str(r[0]) for r in cur.fetchall())}")
    cur.execute("SELECT count(*), max(collected_at) FROM external_assets WHERE NOT retired")
    n, when = cur.fetchone()
    print(f"external_assets (Hadrian): {n} current, last collected {when}")
    _, names, _ = load_hadrian(cur)
    if wc["resolve_external_names"] and names:
        t0 = dt.datetime.now()
        m = resolve_internal([v[0] for v in names.values()], int(wc["dns_workers"]), float(wc["dns_timeout_s"]),
                             wc["dns_ignore_cidrs"])
        by_ip_kind = collections.Counter("public" if is_public_ip(ip) else "internal" for ip in m)
        print(f"Internal DNS: {len({x for v in m.values() for x in v})} of {len(names)} external hostnames resolve "
              f"here ({by_ip_kind['internal']} internal / {by_ip_kind['public']} public addresses), "
              f"{(dt.datetime.now() - t0).total_seconds():.1f}s")
    conn.close()
    return 0


CVE_ID = re.compile(r"^CVE-\d{4}-\d{4,}$", re.I)
WATCH_KEYS = {"title", "cves", "staged", "role", "lm_categories_regex", "fixed_by", "exposure", "enabled"}
FIXED_BY_KEYS = {"min_build", "kbs", "absent_kb_is_missing", "no_fix_builds"}
EXPOSURE_KEYS = {"public_hosts", "possible_hosts", "inference_tier", "wan_tier", "shared_nat_counts_as_possible",
                 "dmz"}


def check(cfg) -> int:
    """Validate the watches without calling any vendor or writing anything: run after editing them, before
    cron picks the edit up. The database is read (role scope) if it can be reached. Exit 1 on any error."""
    wc = _cfg(cfg)
    errors: List[str] = []
    warns: List[str] = []
    path = watches_path(cfg, wc)
    print(f"watches from: {'config.yaml' + (' + ' + path if path else '')}")
    try:
        watches = load_watches(cfg, wc)
    except WatchFileError as e:
        print(f"ERROR {e}")
        return 1
    if not wc.get("enabled"):
        warns.append("cve_watch.enabled is false: cron runs do nothing")
    errors += [f"config: {m}" for m in misplaced_settings(cfg)]
    if wc.get("enabled") and not watches:
        errors.append("config: " + no_watches_message(cfg, wc))
    roles = load_roles(cfg)
    cur = None
    try:
        cur = pg_connect(cfg).cursor()
    except Exception as e:
        warns.append(f"database not reachable ({type(e).__name__}): role scope not checked")
    for wname, w in watches.items():
        e, wn = [], []
        unknown = sorted(set(w) - WATCH_KEYS)
        if unknown:
            e.append(f"unknown key(s) {', '.join(unknown)} (known: {', '.join(sorted(WATCH_KEYS))})")
        raw = as_list(w.get("cves"))
        cves = [str(c).strip().upper() for c in raw if str(c).strip()]
        badc = [str(c) for c in cves if not CVE_ID.match(c)]
        if badc:
            e.append(f"not CVE IDs: {', '.join(badc)}")
        if len(set(cves)) != len(cves):
            wn.append("a CVE is listed twice")
        if not cves and not w.get("staged"):
            e.append("no cves: list them, or set `staged: true` until they're published")
        if cves and w.get("staged"):
            wn.append("staged: true with CVEs listed: it runs as a normal watch; drop `staged`")
        rx = w.get("lm_categories_regex")
        if rx:
            try:
                re.compile(rx)
            except re.error as x:
                e.append(f"lm_categories_regex doesn't compile: {x}")
        role = str(w.get("role") or "").strip()
        if role and role not in roles:
            e.append(f"role {role!r} isn't defined (roles: {', '.join(sorted(roles))})")
        elif role and cur is not None:
            try:
                n = len(role_hosts(cur, role))
                if not n:
                    e.append(f"role {role!r} has no servers in server_roles: run "
                             "`collect.py --only server_roles` first, or the watch fails")
                else:
                    print(f"[{wname}] role {role!r}: {n} servers")
            except Exception as x:
                cur.connection.rollback()
                wn.append(f"role scope not checked ({type(x).__name__}: {str(x)[:120]})")
        if not role and not rx:
            e.append("no scope: give `role:` or `lm_categories_regex:`")
        fb = w.get("fixed_by") or {}
        if not isinstance(fb, dict):
            e.append("fixed_by must be a mapping of CVE -> rule")
            fb = {}
        for c, rule in fb.items():
            if str(c).strip().upper() not in cves:
                wn.append(f"fixed_by {c} isn't one of the watch's cves: ignored")
            extra = sorted(set(rule or {}) - FIXED_BY_KEYS)
            if extra:
                e.append(f"fixed_by {c}: unknown key(s) {', '.join(extra)}")
        ex = sorted(set(w.get("exposure") or {}) - EXPOSURE_KEYS)
        if ex:
            e.append(f"exposure: unknown key(s) {', '.join(ex)}")
        state = "disabled" if not w.get("enabled", True) else "staged" if not cves else f"{len(cves)} CVE(s)"
        print(f"[{wname}] {w.get('title') or wname}: {state}"
              + "".join(f"\n  ERROR {x}" for x in e) + "".join(f"\n  warning {x}" for x in wn))
        errors += [f"{wname}: {x}" for x in e]
    for x in warns:
        print(f"warning {x}")
    for x in errors:
        if x.startswith("config: "):
            print(f"ERROR {x[8:]}")
    print(f"\n{len(watches)} watch(es), {len(errors)} error(s)" + (": fix before the next cron run" if errors else ""))
    return 1 if errors else 0


def main() -> int:
    ap = argparse.ArgumentParser(description="CVE watch: vulnerable + exposed servers for urgent CVEs")
    ap.add_argument("--config", default="config.yaml")
    ap.add_argument("--probe", action="store_true", help="read-only: print counts of what a run would see")
    ap.add_argument("--check", action="store_true",
                    help="validate the watches (no vendor calls, writes nothing); exit 1 on an error")
    args = ap.parse_args()
    cfg = config_mod.load_config(args.config)
    return check(cfg) if args.check else probe(cfg) if args.probe else run(cfg)


if __name__ == "__main__":
    sys.exit(main())
