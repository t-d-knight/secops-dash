#!/usr/bin/env python3
"""
Keep Falcon grouping tags on servers in step with LogicMonitor: which SCCM
patch group a server is in, and which team manages it.

    FalconGroupingTags/Patch-T1        Tier 1
    FalconGroupingTags/Patch-T2-B      Tier 2, Group B
    FalconGroupingTags/Patch-<Name>    an update group with no tier in its name
    FalconGroupingTags/Patch-None      monitored in LogicMonitor, in no update group
    FalconGroupingTags/Team-<Name>     lm_devices.team (collectors.logicmonitor.team_property;
                                       falcon_tag_sync.team_property still works as a fallback)
    FalconGroupingTags/Exposure-<Scope>   a firewall / load balancer publishes it (published_services),
                                          only with exposure_tags: true. One tag, the BROADEST scope of
                                          anything published to the server:
        Exposure-Unrestricted   any source (all / any / a negated blocklist)
        Exposure-Geo            geo-restricted (country objects)
        Exposure-Broad          cloud / SaaS provider ranges, large ranges, unclassified sources
        Exposure-Strict         named hosts, FQDNs, small subnets only
        Exposure-WAN            published only from a WAN interface (or "any"), and the external scan
                                doesn't see its external address: WAN available, not shown internet-facing
                                (owner, 2026-12-12). Any internet-facing service outranks it.

    FalconGroupingTags/Risk-<Kind>   update-push targeting, only with risk_tags: true (owner, 2026-12-22):
        Risk-Unsupported        the OS is past vendor end of support (os_lifecycle.py +
                                reporting.os_end_of_support)
        Risk-KEV                an open Spotlight finding seen in the last reporting.days_last_seen
                                days has a CVE on CISA's Known Exploited list
        Risk-NoPatch90          Falcon's last confirmed patch is older than risk_nopatch_days (90; the
                                tag carries the number). No patch data at all is not tagged: unknown
                                isn't unpatched.

    FalconGroupingTags/Role-<Name>   what the server does, only for the roles listed in role_tags
                                     (owner approved the prefix 2026-12-12, allow-list 2026-12-22): from
                                     the server_roles table (collectors/server_roles.py: Falcon process,
                                     installed app, product type, groups / tags; LogicMonitor category as
                                     fallback). A server can carry several. Only the listed Role- values are
                                     managed: a Role- tag for a role not in the list (made by hand, or a role
                                     taken off the list) is never added or removed.

Exposure- tags are for Falcon host groups (and the policies on them). They come
only from the edge's own config, never from inference (Hadrian, DNS), so a
tag means the server IS published. Managed only when falcon_tag_sync.exposure_tags
is true, and only after a complete, recent published_services run (a partial or
stale one would strip tags from servers still published).

THE ONE PLACE THIS REPO WRITES TO A VENDOR (see AGENTS.md rule 4). Limits:
  - Only managed Falcon hosts whose type is server or domain controller.
  - Only tags under the managed prefixes (Patch-, Team-, Exposure- when
    enabled, owner approved 2026-12-11; Risk- when enabled, 2026-12-22; Role-<Name> for the
    allow-listed roles, 2026-12-22) are ever added or removed. Every other tag (Owner-*, PilotGroup, ...) is left alone.
  - Dry run by default: prints the plan and writes it to a CSV. --apply sends it.
  - Refuses to run on stale LogicMonitor data, and stops if the plan changes
    more hosts than --max-changes (a mass change is more likely a bug or a bad
    LogicMonitor pull than a real reorganisation).
  - Uses its own API client (falcon_tag_sync.client_id / client_secret in
    secrets.yaml, scope Hosts: Write), never the collectors' read-only one.
  - A server seen as several LogicMonitor devices takes the SCCM group from the
    entry that has one, and every team listed ("Applications, Database" is two
    Team tags). Two DIFFERENT groups is a conflict: that server is skipped.
  - Patch-None means LogicMonitor holds no SCCM group for the server. That can
    be "not in any update group" or the SCCM sync not matching it; check before
    treating it as unpatched.

Reads the current tags from the assets table (last night's falcon_hosts run),
so run it after the nightly collection. Changes show up in the database after
the next run.

  venv/bin/python3 tools/falcon_tag_sync.py --config config.yaml           # plan only
  venv/bin/python3 tools/falcon_tag_sync.py --config config.yaml --apply --host SRV01 --host SRV02  # pilot
  venv/bin/python3 tools/falcon_tag_sync.py --config config.yaml --apply   # send it

Every run is a differential: it compares what each server should carry with
what it carries now and sends only the difference, so a daily run with nothing
changed in LogicMonitor or SCCM sends nothing.
"""
import argparse
import collections
import csv
import datetime as dt
import os
import re
import sys
from typing import Dict, List, Optional, Set, Tuple

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import config as config_mod  # noqa: E402
import os_lifecycle  # noqa: E402
import server_roles  # noqa: E402
from hostkeys import HostKeys  # noqa: E402
from collectors.falcon_client import FalconClient, access_problem  # noqa: E402
from db import pg_connect  # noqa: E402

PREFIX = "FalconGroupingTags/"
MANAGED = ("Patch-", "Team-")
EXPOSURE = "Exposure-"
RISK = "Risk-"
# Risk- tags rest on these feeds: a failed or stale one would strip tags from servers that still earn them
RISK_FEEDS = {"falcon_hosts": ("ok", "partial"), "falcon_spotlight": ("ok", "partial"), "falcon_patches": ("ok",)}
ROLE = "Role-"
TAG_PATH = "/devices/entities/devices/tags/v1"
BATCH = 100


def slug(v: Optional[str]) -> Optional[str]:
    """'Power BI' -> 'PowerBI'; Falcon tags allow letters, digits, - and _ only."""
    if not v:
        return None
    v = re.sub(r"\(.*?\)", " ", str(v))
    words = re.findall(r"[A-Za-z0-9]+", v)
    s = "".join(w[:1].upper() + w[1:] for w in words)
    return s[:60] or None


def patch_tag(in_lm: bool, group: Optional[str], tier: Optional[int], sub: Optional[str]) -> Optional[str]:
    if not in_lm:
        return None                       # not monitored: we know nothing, so say nothing
    if tier is not None:
        return f"Patch-T{tier}" + (f"-{sub}" if sub else "")
    if group:
        return f"Patch-{slug(group) or 'Unnamed'}"
    return "Patch-None"


def team_tags(v: Optional[str]) -> Set[str]:
    """'Applications, Database' -> {Team-Applications, Team-Database}."""
    return {f"Team-{s}" for s in (slug(p) for p in re.split(r"[,;/&]", v or "")) if s}


def is_managed(tag: str, managed=MANAGED, exact=()) -> bool:
    """Under a managed prefix, or one of the `exact` tag values (the allow-listed Role- tags)."""
    t = tag[len(PREFIX):] if tag.lower().startswith(PREFIX.lower()) else None
    return bool(t) and (any(t.lower().startswith(m.lower()) for m in managed)
                        or t.lower() in {e.lower() for e in exact})


SCOPE_TAG = {"unrestricted": "Exposure-Unrestricted", "geo": "Exposure-Geo", "broad": "Exposure-Broad",
             "strict": "Exposure-Strict", "wan": "Exposure-WAN"}
# broadest first: anything internet-facing outranks WAN-only (owner, 2026-12-12)
TAG_ORDER = ("unrestricted", "geo", "broad", "strict", "wan")


def exposure_tags(conn) -> Dict[str, str]:
    """aid -> Exposure- tag for the broadest scope of anything published to one of its NIC addresses.
    A service published from a WAN interface only, which the external scan doesn't see, is 'wan'
    (view published_exposure), below every internet scope."""
    cur = conn.cursor()
    cur.execute("""SELECT a.source_asset_id,
                          min(array_position(%s, CASE WHEN p.exposure_reach = 'wan' THEN 'wan' ELSE p.scope END))
                   FROM assets a JOIN published_exposure p ON NOT p.retired AND p.int_ip = ANY(a.ips)
                   WHERE a.source = 'falcon' AND NOT a.retired GROUP BY 1""", (list(TAG_ORDER),))
    return {aid: SCOPE_TAG[TAG_ORDER[rank - 1]] for aid, rank in cur.fetchall() if rank}


def published_freshness(conn, collector: str = "published_services") -> Tuple[Optional[str], Optional[dt.datetime]]:
    cur = conn.cursor()
    cur.execute("""SELECT status, finished_at FROM collector_runs WHERE collector = %s
                   AND status <> 'running' ORDER BY started_at DESC LIMIT 1""", (collector,))
    r = cur.fetchone()
    return (r[0], r[1]) if r else (None, None)


def exposure_blocker(conn, max_h: float) -> Optional[str]:
    """Why Exposure- tags can't be managed now, or None. Needs the published_exposure view, a complete recent
    published_services run, and -- when any service is published from a WAN interface -- a complete recent
    external scan (hadrian): without it, WAN services the scan sees would drop to Exposure-WAN."""
    cur = conn.cursor()
    cur.execute("SELECT to_regclass('published_exposure') IS NOT NULL")
    if not cur.fetchone()[0]:
        return "view published_exposure is missing: run the nightly collection (schema step) first"
    now = dt.datetime.now(dt.timezone.utc)
    status, finished = published_freshness(conn)
    if status != "ok" or not finished or now - finished > dt.timedelta(hours=max_h):
        return (f"the last published_services run is {status or 'missing'} (finished {finished}); Exposure- tags "
                f"need a complete run within {max_h:g}h. Fix the source")
    cur.execute("SELECT count(*) FROM published_exposure WHERE NOT retired AND fw_reach = 'wan'")
    if cur.fetchone()[0]:
        status, finished = published_freshness(conn, "hadrian")
        if status != "ok" or not finished or now - finished > dt.timedelta(hours=max_h):
            return (f"services are published from WAN interfaces, and whether they count as internet-facing "
                    f"depends on the external scan, but the last hadrian run is {status or 'missing'} "
                    f"(finished {finished}); it must be complete within {max_h:g}h. Fix the hadrian collector")
    return None


def risk_blocker(conn, max_h: float) -> Optional[str]:
    """Why Risk- tags can't be managed now, or None: every feed they rest on needs a good run within max_h."""
    now = dt.datetime.now(dt.timezone.utc)
    for feed, good in RISK_FEEDS.items():
        status, finished = published_freshness(conn, feed)
        if status not in good or not finished or now - finished > dt.timedelta(hours=max_h):
            return (f"the last {feed} run is {status or 'missing'} (finished {finished}); Risk- tags need "
                    f"{' or '.join(good)} within {max_h:g}h")
    return None


def risk_tags(conn, cfg: dict, tcfg: dict) -> Dict[str, Set[str]]:
    """aid -> Risk- tags it earns (servers and domain controllers; build_plan only looks at those)."""
    out: Dict[str, Set[str]] = collections.defaultdict(set)
    cur = conn.cursor()
    rep_cfg = cfg.get("reporting") or {}
    eos = os_lifecycle.table(rep_cfg.get("os_end_of_support"))
    today = dt.date.today()
    cur.execute("""SELECT source_asset_id, os_version FROM assets WHERE source = 'falcon' AND NOT retired
                   AND product_type IN ('server', 'domain_controller')""")
    servers = set()
    for aid, osv in cur.fetchall():
        servers.add(aid)
        d = os_lifecycle.lookup(osv, eos)
        if d and d <= today:
            out[aid].add("Risk-Unsupported")
    cur.execute("""SELECT DISTINCT vf.source_asset_id FROM vuln_findings vf
                   JOIN vuln_finding_cves fc ON fc.finding_id = vf.id
                   JOIN cisa_kev k ON k.cve_id = fc.cve
                   WHERE vf.source = 'falcon_spotlight' AND vf.state IN ('OPEN', 'REOPENED')
                     AND vf.last_found >= now() - make_interval(days => %s)""",
                (int(rep_cfg.get("days_last_seen", 30)),))
    for (aid,) in cur.fetchall():
        if aid in servers:
            out[aid].add("Risk-KEV")
    days = int(tcfg.get("risk_nopatch_days", 90))
    cur.execute("SELECT aid FROM host_patch_status WHERE last_patch_confirmed < now() - make_interval(days => %s)",
                (days,))
    for (aid,) in cur.fetchall():
        if aid in servers:
            out[aid].add(f"Risk-NoPatch{days}")
    return dict(out)


def role_names(cfg: dict, allow) -> Tuple[List[str], List[str]]:
    """-> (allow-listed role names as server_roles spells them, names that aren't a known role)."""
    known = {k.lower(): k for k in server_roles.load_roles(cfg)}
    names, unknown = [], []
    for a in allow or []:
        a = str(a).strip()
        if a.lower().startswith(ROLE.lower()):
            a = a[len(ROLE):]
        (names.append(known[a.lower()]) if a.lower() in known else unknown.append(a))
    return sorted(set(names)), unknown


def role_blocker(conn, max_h: float) -> Optional[str]:
    """Why Role- tags can't be managed now, or None. A partial server_roles run keeps every row (it retires
    nothing), so ok or partial will do; a failed or stale one might not reflect what servers do now."""
    status, finished = published_freshness(conn, "server_roles")
    if status not in ("ok", "partial") or not finished or \
            dt.datetime.now(dt.timezone.utc) - finished > dt.timedelta(hours=max_h):
        return (f"the last server_roles run is {status or 'missing'} (finished {finished}); Role- tags need ok or "
                f"partial within {max_h:g}h (collectors.server_roles.enabled: true, then a nightly run)")
    return None


def role_tags(conn, names: List[str]) -> Tuple[Dict[str, Set[str]], Dict[str, Tuple[int, int]]]:
    """-> (aid -> Role- tags, role -> (servers tagged, of which LogicMonitor-only evidence)). Only servers with
    a Falcon sensor (a LogicMonitor-only row has no aid to tag); build_plan keeps servers / DCs only."""
    out: Dict[str, Set[str]] = collections.defaultdict(set)
    counts: Dict[str, List[int]] = {n: [0, 0] for n in names}
    cur = conn.cursor()
    cur.execute("""SELECT r.aid, r.role, r.sources FROM server_roles r
                   JOIN assets a ON a.source = 'falcon' AND NOT a.retired AND a.source_asset_id = r.aid
                    AND a.product_type IN ('server', 'domain_controller')
                   WHERE NOT r.retired AND r.role = ANY(%s)""", (names,))
    srcs: Dict[Tuple[str, str], Set[str]] = collections.defaultdict(set)   # one server can have two host keys
    for aid, role, sources in cur.fetchall():
        srcs[(aid, role)].update(sources or [])
    for (aid, role), src in srcs.items():
        out[aid].add(f"{ROLE}{role}")
        counts[role][0] += 1
        counts[role][1] += src == {"lm"}
    return dict(out), {k: (v[0], v[1]) for k, v in counts.items()}


def build_plan(conn, team_property: Optional[str], exposure: Optional[Dict[str, str]] = None,
               risk: Optional[Dict[str, Set[str]]] = None, roles: Optional[Dict[str, Set[str]]] = None,
               role_list: List[str] = ()):
    """`exposure`: aid -> Exposure- tag; `risk`: aid -> Risk- tags; `roles`: aid -> Role- tags, managing only
    the Role- values in `role_list`. None leaves that prefix alone (not managed)."""
    managed = MANAGED + ((EXPOSURE,) if exposure is not None else ()) + ((RISK,) if risk is not None else ())
    exact = [f"{ROLE}{n}" for n in role_list] if roles is not None else []
    cur = conn.cursor()
    # a short name two domains share (hostkeys.py): the LogicMonitor device must share an address with the sensor,
    # or each server would take both devices' patch groups and teams
    clashing = sorted(HostKeys(cur).clashing)
    cur.execute("""
        SELECT a.source_asset_id, a.hostname, coalesce(a.tags, '{}'),
               l.device_id, l.patch_group, l.patch_tier, l.patch_subgroup,
               coalesce(l.team, CASE WHEN %(tp)s IS NULL THEN NULL ELSE l.properties ->> %(tp)s END)
        FROM assets a
        LEFT JOIN lm_devices l
               ON NOT l.retired AND l.host_key = lower(split_part(a.hostname, '.', 1))
              AND (NOT l.host_key = ANY(%(clash)s::text[]) OR l.ips && a.ips)
        WHERE a.source = 'falcon' AND NOT a.retired
          AND a.product_type IN ('server', 'domain_controller')
    """, {"tp": team_property, "clash": clashing})
    hosts: Dict[str, dict] = {}
    for aid, host, tags, dev, group, tier, sub, team in cur.fetchall():
        h = hosts.setdefault(aid, {"hostname": host, "tags": list(tags), "patch": set(), "teams": set()})
        p = patch_tag(dev is not None, group, tier, sub)
        if p:
            h["patch"].add(p)
        h["teams"].update(team_tags(team))

    plan, skipped = [], []
    for aid, h in sorted(hosts.items(), key=lambda kv: (kv[1]["hostname"] or "", kv[0])):
        # One server seen as several LogicMonitor devices (cluster name, IP-monitored
        # duplicate...): the entry that carries an SCCM group wins over one that doesn't,
        # teams are combined, and two DIFFERENT groups is a conflict we leave alone.
        patch = h["patch"] - {"Patch-None"} or h["patch"]
        if len(patch) > 1:
            skipped.append((aid, h["hostname"], "LogicMonitor devices disagree: " + ", ".join(sorted(patch))))
            continue
        want = {PREFIX + t for t in patch | h["teams"]}
        if exposure is not None and exposure.get(aid):
            want.add(PREFIX + exposure[aid])
        if risk is not None:
            want.update(PREFIX + t for t in risk.get(aid, ()))
        if roles is not None:
            want.update(PREFIX + t for t in roles.get(aid, ()))
        have = {t for t in h["tags"] if is_managed(t, managed, exact)}
        have_l = {t.lower() for t in have}
        add = sorted(t for t in want if t.lower() not in have_l)
        want_l = {t.lower() for t in want}
        remove = sorted(t for t in have if t.lower() not in want_l)
        if add or remove:
            plan.append((aid, h["hostname"], add, remove))
    return plan, skipped, len(hosts)


def lm_freshness(conn) -> Tuple[int, Optional[dt.datetime]]:
    cur = conn.cursor()
    cur.execute("SELECT count(*), max(collected_at) FROM lm_devices WHERE NOT retired")
    return cur.fetchone()


def write_csv(path: str, plan, skipped) -> None:
    os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
    with open(path, "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["aid", "hostname", "add", "remove", "skipped_reason"])
        for aid, host, add, rem in plan:
            w.writerow([aid, host, " ".join(add), " ".join(rem), ""])
        for aid, host, why in skipped:
            w.writerow([aid, host, "", "", why])


def apply_plan(fc: FalconClient, plan) -> List[str]:
    by_change: Dict[Tuple[str, str], List[str]] = collections.defaultdict(list)
    for aid, _, add, rem in plan:
        for t in add:
            by_change[("add", t)].append(aid)
        for t in rem:
            by_change[("remove", t)].append(aid)
    errors = []
    for (action, tag), aids in sorted(by_change.items()):
        for i in range(0, len(aids), BATCH):
            chunk = aids[i:i + BATCH]
            j = fc.patch(TAG_PATH, {"action": action, "device_ids": chunk, "tags": [tag]})
            for r in j.get("resources") or []:
                if r.get("code") not in (None, 200) or r.get("error"):
                    errors.append(f"{action} {tag} on {r.get('device_id')}: {r.get('code')} {r.get('error')}")
            for e in j.get("errors") or []:
                errors.append(f"{action} {tag}: {e}")
    return errors


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.strip().splitlines()[0])
    ap.add_argument("--config", default="config.yaml")
    ap.add_argument("--apply", action="store_true", help="send the changes (default: plan only)")
    ap.add_argument("--max-changes", type=int, help="stop if more hosts would change (default from config, else 100)")
    ap.add_argument("--out", help="plan CSV (default reports/falcon-tag-plan.csv)")
    ap.add_argument("--host", action="append", default=[],
                    help="only these servers (short hostname, repeatable): for a pilot run")
    args = ap.parse_args()

    cfg = config_mod.load_config(args.config)
    tcfg = cfg.get("falcon_tag_sync") or {}
    max_changes = args.max_changes if args.max_changes is not None else int(tcfg.get("max_changes", 100))
    max_age_h = float(tcfg.get("max_lm_age_hours", 36))
    out = args.out or tcfg.get("plan_out") or os.path.join(cfg.get("_config_dir", "."), "reports",
                                                           "falcon-tag-plan.csv")
    conn = pg_connect(cfg)

    n_lm, last = lm_freshness(conn)
    if not n_lm or not last or dt.datetime.now(dt.timezone.utc) - last > dt.timedelta(hours=max_age_h):
        print(f"LogicMonitor data missing or older than {max_age_h:g}h (devices={n_lm}, last pull={last}). "
              "Run the logicmonitor collector first.")
        return 2

    exposure = None
    if tcfg.get("exposure_tags"):
        why = exposure_blocker(conn, float(tcfg.get("max_published_age_hours", 36)))
        if why:
            print(f"exposure_tags is on, but {why} (or set exposure_tags: false to sync the other tags).")
            return 2
        exposure = exposure_tags(conn)
        print(f"Exposure- tags on: {len(exposure)} Falcon hosts reached by a published service")
    risk = None
    if tcfg.get("risk_tags"):
        why = risk_blocker(conn, float(tcfg.get("max_risk_age_hours", 36)))
        if why:
            print(f"risk_tags is on, but {why} (or set risk_tags: false to sync the other tags).")
            return 2
        risk = risk_tags(conn, cfg, tcfg)
        counts = collections.Counter(t for ts in risk.values() for t in ts)
        print("Risk- tags on: " + (", ".join(f"{t} {n}" for t, n in sorted(counts.items())) or "no server earns one"))
    roles, role_list = None, []
    if tcfg.get("role_tags"):
        role_list, unknown = role_names(cfg, tcfg.get("role_tags"))
        if unknown:
            print(f"role_tags lists roles that aren't defined (server_roles.py defaults or server_roles.roles): "
                  f"{', '.join(unknown)}. Fix the spelling or define the role.")
            return 2
        why = role_blocker(conn, float(tcfg.get("max_roles_age_hours", 36)))
        if why:
            print(f"role_tags is set, but {why} (or empty role_tags to sync the other tags).")
            return 2
        roles, rcounts = role_tags(conn, role_list)
        print("Role- tags on: " + ", ".join(
            f"{r} {n}" + (f" ({lm} on LogicMonitor evidence alone)" if lm else "") for r, (n, lm) in rcounts.items()))
    plan, skipped, n_servers = build_plan(conn, tcfg.get("team_property"), exposure, risk, roles, role_list)
    if args.host:
        only = {h.strip().lower().split(".")[0] for h in args.host if h.strip()}
        keep = lambda host: (host or "").lower().split(".")[0] in only  # noqa: E731
        plan = [x for x in plan if keep(x[1])]
        skipped = [x for x in skipped if keep(x[1])]
        print(f"limited to --host {sorted(only)}: {len(plan)} to change")
    write_csv(out, plan, skipped)
    adds = collections.Counter(t for _, _, a, _ in plan for t in a)
    rems = collections.Counter(t for _, _, _, r in plan for t in r)
    print(f"servers considered: {n_servers}; hosts to change: {len(plan)}; skipped (conflicts): {len(skipped)}")
    for t, n in sorted(adds.items()):
        print(f"  add    {t[len(PREFIX):]:<30} {n}")
    for t, n in sorted(rems.items()):
        print(f"  remove {t[len(PREFIX):]:<30} {n}")
    print(f"plan written to {out}")

    if not args.apply:
        print("dry run: nothing sent (use --apply)")
        return 0
    if len(plan) > max_changes:
        print(f"refusing: {len(plan)} hosts would change, over --max-changes {max_changes}. "
              "Check the plan, then rerun with a higher limit if it's right.")
        return 3
    if not plan:
        return 0
    if not tcfg.get("client_id") or not tcfg.get("client_secret"):
        print("falcon_tag_sync.client_id / client_secret missing from secrets.yaml "
              "(a separate API client with Hosts: Write; the collectors' client stays read-only)")
        return 2
    fc = FalconClient(cfg, {k: tcfg[k] for k in ("client_id", "client_secret", "base_url") if k in tcfg})
    try:
        errors = apply_plan(fc, plan)
    except Exception as e:
        why = access_problem(e, "falcon_tag_sync (secrets.yaml)", "Hosts: Read and Write")
        if not why:
            raise
        print(why)
        print("stopped at the first refusal: earlier tag batches may have been sent. A rerun after the fix "
              "sends the whole plan again (it's built from last night's host pull), including those batches.")
        return 2
    for e in errors:
        print("  ERROR", e)
    print(f"applied: {len(plan)} hosts, {sum(adds.values())} adds, {sum(rems.values())} removes, {len(errors)} errors")
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main())
