#!/usr/bin/env python3
"""
Create and maintain Falcon DYNAMIC host groups for the grouping tags
tools/falcon_tag_sync.py applies, so tagged servers land in groups (and the
policies on them) without building each group and its rule by hand.

    Auto Exposure-WAN    assignment rule  tags:'FalconGroupingTags/Exposure-WAN'
    Auto Role-SQL        assignment rule  tags:'FalconGroupingTags/Role-SQL'
    Auto IIS internet    (a combo from config: every listed tag)
                         tags:'FalconGroupingTags/Role-IIS'+tags:'FalconGroupingTags/Exposure-Unrestricted'
    Public Exposure      (a combo with any: true -- ANY listed tag -- and its own group_name)
                         tags:'FalconGroupingTags/Exposure-Unrestricted',tags:'FalconGroupingTags/Exposure-Geo',...
    KEV Flagged          tags:'FalconGroupingTags/Risk-KEV' (a tag with a display name, config `names`)

Which tags get a group: every value under `tag_prefixes` (default Exposure-
and Role-) that a Falcon host carries now (assets.tags, last night's pull),
plus the known Exposure- / Risk- values and the roles in falcon_tag_sync.role_tags
(so their groups exist before the first host is tagged), plus `extra_tags`. Combos are listed in config.

A VENDOR WRITER (AGENTS.md rule 4; owner asked for it 2026-12-12). Limits:
  - Only host groups this tool created: it marks them with MARKER in the
    description and only ever updates groups carrying it. A group of the same
    name without the marker is left alone and reported.
  - Creates dynamic groups and updates their name-matched rule / description.
    Never deletes a group, never changes static groups, never assigns policies
    or hosts directly. A managed group no longer needed is reported, not removed.
  - Dry run by default: prints the plan and writes it to a CSV. --apply sends it.
  - Stops if the plan changes more groups than --max-changes.
  - Credentials: falcon_group_sync.client_id / client_secret (scope Host groups:
    Read + Write), else falcon_tag_sync's writer client, never the collectors'
    read-only one. A dry run only reads groups (Host groups: Read).

  venv/bin/python3 tools/falcon_group_sync.py --config config.yaml            # plan only
  venv/bin/python3 tools/falcon_group_sync.py --config config.yaml --rules    # existing tag rules, to compare syntax
  venv/bin/python3 tools/falcon_group_sync.py --config config.yaml --apply

UNVERIFIED against the live API (built 2026-12-12 from the documented host
group endpoints): the assignment-rule syntax for grouping tags, and the create
/ update body shape. Run --rules first: if a group you built by hand on a tag
shows a different rule form, set `rule_template` to match.
"""
import argparse
import csv
import os
import sys
from typing import Any, Dict, List, Optional, Tuple

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import config as config_mod  # noqa: E402
from collectors.falcon_client import FalconClient, access_problem  # noqa: E402
from db import pg_connect  # noqa: E402
import server_roles  # noqa: E402

PREFIX = "FalconGroupingTags/"
MARKER = "[secops-dash]"
GROUPS_PATH = "/devices/entities/host-groups/v1"
KNOWN = {"Exposure-": ["Exposure-Unrestricted", "Exposure-Geo", "Exposure-Broad", "Exposure-Strict", "Exposure-WAN"],
         "Risk-": ["Risk-Unsupported", "Risk-KEV", "Risk-NoPatch90"]}
DEFAULTS = {"tag_prefixes": ["Exposure-", "Role-"], "name_prefix": "Auto ", "max_changes": 50,
            "rule_template": "tags:'{tag}'", "extra_filter": "", "extra_tags": [], "combos": [], "names": {}}


def _cfg(cfg: Dict[str, Any]) -> Dict[str, Any]:
    g = dict(DEFAULTS)
    g.update({k: v for k, v in (cfg.get("falcon_group_sync") or {}).items() if v is not None})
    return g


def rule_for(tags: List[str], g: Dict[str, Any], any_of: bool = False) -> str:
    """Every tag (FQL '+'), or with any_of any one of them (FQL ','; UNVERIFIED for host group rules, like
    rule_template -- compare with --rules). An extra_filter applies to the whole: (a,b)+filter."""
    parts = [g["rule_template"].format(tag=PREFIX + t) for t in tags]
    rule = ",".join(parts) if any_of else "+".join(parts)
    if g.get("extra_filter"):
        rule = (f"({rule})" if any_of and len(parts) > 1 else rule) + "+" + str(g["extra_filter"]).lstrip("+")
    return rule


def description(tags: List[str], any_of: bool = False) -> str:
    return (f"{MARKER} hosts tagged " + (" or " if any_of else " and ").join(PREFIX + t for t in tags)
            + ". Made by secops-dash tools/falcon_group_sync.py: rule edits here are overwritten.")


def tags_in_use(conn, prefixes: List[str]) -> List[str]:
    cur = conn.cursor()
    cur.execute("""SELECT DISTINCT substr(t, %s) FROM assets, unnest(coalesce(tags, '{}')) t
                   WHERE source = 'falcon' AND NOT retired AND t ILIKE %s""",
                (len(PREFIX) + 1, PREFIX.replace("_", r"\_") + "%"))
    pl = [p.lower() for p in prefixes]
    return sorted(t for (t,) in cur.fetchall() if t and any(t.lower().startswith(p) for p in pl))


def wanted(conn, g: Dict[str, Any]) -> Dict[str, Tuple[List[str], str, str]]:
    """group name -> (tags, rule, description)."""
    tags = set(tags_in_use(conn, g["tag_prefixes"]))
    for p in g["tag_prefixes"]:
        tags.update(KNOWN.get(p, []))
    if g.get("_nopatch_tag") and "Risk-NoPatch90" in tags and g["_nopatch_tag"] != "Risk-NoPatch90":
        tags.discard("Risk-NoPatch90")   # the known value follows falcon_tag_sync.risk_nopatch_days
        tags.add(g["_nopatch_tag"])
    if any(p.lower() == "role-" for p in g["tag_prefixes"]):
        tags.update(f"Role-{r}" for r in g.get("_role_tags") or [])   # falcon_tag_sync.role_tags, made up front
    tags.update(str(t).replace(PREFIX, "") for t in g["extra_tags"] or [])
    names = {str(k).replace(PREFIX, "").lower(): str(v) for k, v in (g.get("names") or {}).items()}
    out = {}
    for t in sorted(tags):
        out[names.get(t.lower()) or f"{g['name_prefix']}{t}"] = ([t], rule_for([t], g), description([t]))
    for c in g["combos"] or []:
        ts = [str(t).replace(PREFIX, "") for t in c.get("tags") or []]
        if not c.get("name") or not ts:
            raise RuntimeError(f"falcon_group_sync.combos: each needs a name and tags ({c})")
        any_of = bool(c.get("any"))
        name = str(c.get("group_name") or f"{g['name_prefix']}{c['name']}")
        out[name] = (ts, rule_for(ts, g, any_of), description(ts, any_of))
    return out


def existing_groups(fc: FalconClient) -> List[Dict[str, Any]]:
    out, offset = [], 0
    while True:
        j = fc.get("/devices/combined/host-groups/v1", {"limit": 500, "offset": offset})
        res = j.get("resources") or []
        out.extend(res)
        offset += len(res)
        total = (j.get("meta", {}).get("pagination") or {}).get("total")
        if not res or (total is not None and offset >= total):
            return out


def build_plan(want: Dict[str, Tuple[List[str], str, str]], groups: List[Dict[str, Any]]):
    """-> (creates, updates, skipped, unneeded). creates/updates: (name, rule, desc[, id])."""
    by_name = {str(gr.get("name") or "").lower(): gr for gr in groups}
    creates, updates, skipped = [], [], []
    for name, (_tags, rule, desc) in sorted(want.items()):
        gr = by_name.get(name.lower())
        if gr is None:
            creates.append((name, rule, desc))
        elif MARKER not in (gr.get("description") or ""):
            skipped.append((name, "a group with this name exists that this tool didn't create: left alone"))
        elif str(gr.get("group_type") or "dynamic").lower() != "dynamic":
            skipped.append((name, f"managed group is {gr.get('group_type')}, not dynamic: left alone"))
        elif (gr.get("assignment_rule") or "") != rule or (gr.get("description") or "") != desc:
            updates.append((name, rule, desc, gr.get("id")))
    wl = {n.lower() for n in want}
    unneeded = sorted(gr.get("name") for gr in groups
                      if MARKER in (gr.get("description") or "") and str(gr.get("name") or "").lower() not in wl)
    return creates, updates, skipped, unneeded


def write_csv(path, creates, updates, skipped, unneeded):
    os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
    with open(path, "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["action", "group", "assignment_rule", "note"])
        for n, r, _ in creates:
            w.writerow(["create", n, r, ""])
        for n, r, _, _ in updates:
            w.writerow(["update", n, r, ""])
        for n, why in skipped:
            w.writerow(["skip", n, "", why])
        for n in unneeded:
            w.writerow(["unneeded", n, "", "managed group whose tag is gone: not deleted, remove by hand if unused"])


def apply_plan(fc: FalconClient, creates, updates) -> List[str]:
    errors = []
    for name, rule, desc in creates:
        try:
            j = fc.post(GROUPS_PATH, {"resources": [{"name": name, "description": desc, "group_type": "dynamic",
                                                     "assignment_rule": rule}]})
            errors += [f"create {name}: {e}" for e in j.get("errors") or []]
        except Exception as e:   # keep going: one bad group shouldn't stop the rest
            if access_problem(e, "", ""):
                raise            # ...but a missing scope fails every one: stop at the first
            errors.append(f"create {name}: {type(e).__name__}: {str(e)[:300]}")
    for name, rule, desc, gid in updates:
        try:
            j = fc.patch(GROUPS_PATH, {"resources": [{"id": gid, "description": desc, "assignment_rule": rule}]})
            errors += [f"update {name}: {e}" for e in j.get("errors") or []]
        except Exception as e:
            if access_problem(e, "", ""):
                raise
            errors.append(f"update {name}: {type(e).__name__}: {str(e)[:300]}")
    return errors


def client(cfg: Dict[str, Any], need_write: bool) -> Tuple[Optional[FalconClient], str]:
    """-> (client, which one: named in access errors)."""
    for block in ("falcon_group_sync", "falcon_tag_sync"):
        b = cfg.get(block) or {}
        if b.get("client_id") and b.get("client_secret"):
            return (FalconClient(cfg, {k: b[k] for k in ("client_id", "client_secret", "base_url") if k in b}),
                    f"{block} (secrets.yaml)")
    if need_write:
        return None, ""
    # reading groups for a plan: the read-only client will do if it has Host groups: Read
    return FalconClient(cfg), "collectors' read-only (secrets.yaml crowdstrike; no writer client is set)"


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.strip().splitlines()[0])
    ap.add_argument("--config", default="config.yaml")
    ap.add_argument("--apply", action="store_true", help="send the changes (default: plan only)")
    ap.add_argument("--rules", action="store_true",
                    help="list existing dynamic groups whose rule mentions tags (to check the rule syntax), then stop")
    ap.add_argument("--max-changes", type=int, help="stop if more groups would change (default from config, else 50)")
    ap.add_argument("--out", help="plan CSV (default reports/falcon-group-plan.csv)")
    args = ap.parse_args()
    cfg = config_mod.load_config(args.config)
    g = _cfg(cfg)
    known = {k.lower(): k for k in server_roles.load_roles(cfg)}   # spelt as the tag sync writes them
    g["_role_tags"] = [known.get(n.lower(), n) for n in
                       (str(r)[5:] if str(r).lower().startswith("role-") else str(r)
                        for r in (cfg.get("falcon_tag_sync") or {}).get("role_tags") or [])]
    g["_nopatch_tag"] = f"Risk-NoPatch{int((cfg.get('falcon_tag_sync') or {}).get('risk_nopatch_days', 90))}"

    fc, which = client(cfg, need_write=args.apply)
    if fc is None:
        print("falcon_group_sync (or falcon_tag_sync) client_id / client_secret missing from secrets.yaml "
              "(a writer client with Host groups: Write; the collectors' client stays read-only)")
        return 2
    try:
        groups = existing_groups(fc)
    except Exception as e:
        why = access_problem(e, which, "Host groups: Read (and Write, for --apply)")
        if not why:
            raise
        print(why)
        return 2
    if args.rules:
        rows = [gr for gr in groups if "tags" in (gr.get("assignment_rule") or "").lower()]
        print(f"host groups: {len(groups)}; dynamic groups with a tag rule: {len(rows)}")
        for gr in sorted(rows, key=lambda x: str(x.get("name"))):
            print(f"  {gr.get('name')}{' (managed)' if MARKER in (gr.get('description') or '') else ''}: "
                  f"{gr.get('assignment_rule')}")
        print(f"this tool would write rules like: {rule_for(['Exposure-WAN'], g)}")
        return 0

    conn = pg_connect(cfg)
    want = wanted(conn, g)
    conn.close()
    creates, updates, skipped, unneeded = build_plan(want, groups)
    out = args.out or os.path.join(os.path.dirname(os.path.abspath(args.config)), "reports", "falcon-group-plan.csv")
    write_csv(out, creates, updates, skipped, unneeded)
    print(f"tags with a group: {len(want)} ({len(groups)} host groups exist)")
    for n, r, _ in creates:
        print(f"  create {n}: {r}")
    for n, r, _, _ in updates:
        print(f"  update {n}: {r}")
    for n, why in skipped:
        print(f"  skip   {n}: {why}")
    for n in unneeded:
        print(f"  unneeded (not deleted) {n}")
    print(f"plan written to {out}")
    n_changes = len(creates) + len(updates)
    if not args.apply:
        print("dry run: nothing sent (use --apply)")
        return 0
    max_changes = args.max_changes if args.max_changes is not None else int(g["max_changes"])
    if n_changes > max_changes:
        print(f"refusing: {n_changes} groups would change, over --max-changes {max_changes}.")
        return 3
    try:
        errors = apply_plan(fc, creates, updates)
    except Exception as e:
        why = access_problem(e, which, "Host groups: Write")
        if not why:
            raise
        print(why)
        print("stopped at the first refusal: any groups listed before it were sent; a rerun picks up the rest.")
        return 2
    for e in errors:
        print("  ERROR", e)
    print(f"applied: {len(creates)} created, {len(updates)} updated, {len(errors)} errors")
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main())
