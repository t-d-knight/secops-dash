"""
Server roles: shared pieces for working out what each server does (Falcon first,
LogicMonitor filling gaps). The nightly role collector will live here; for now,
the exclusions the gap analyses share.

Config (server_roles):
  gap_exclude_falcon_groups: []   # regexes over Falcon host group names, e.g. a VDI / session-host group
  gap_exclude_falcon_tags: []     # regexes over Falcon tags (FalconGroupingTags/...), e.g. "(?i)/HSD$"

Servers matching either are left out of gap analyses (not in LogicMonitor, no
category, outside a CVE watch's scope): fleets such as hosted-desktop session
hosts that are deliberately monitored differently and would swamp the counts.
They are still servers; only the gap counts skip them.
"""
from typing import Any, Dict


def _patterns(cfg: Dict[str, Any], key: str):
    return [str(p) for p in ((cfg.get("server_roles") or {}).get(key) or []) if str(p).strip()]


def gap_exclusion_sql(cur, cfg: Dict[str, Any], alias: str = "") -> str:
    """An SQL condition (safe to embed) that is TRUE for assets rows NOT excluded from gap analyses.
    `alias`: the assets table alias with its dot, e.g. "a."; "" when unaliased."""
    groups = _patterns(cfg, "gap_exclude_falcon_groups")
    tags = _patterns(cfg, "gap_exclude_falcon_tags")
    if not groups and not tags:
        return "TRUE"
    return cur.mogrify(
        f"""NOT EXISTS (SELECT 1 FROM unnest(coalesce({alias}groups, '{{}}')) g, unnest(%s::text[]) r
                         WHERE g ~ r)
            AND NOT EXISTS (SELECT 1 FROM unnest(coalesce({alias}tags, '{{}}')) t, unnest(%s::text[]) r
                         WHERE t ~ r)""", (groups or [], tags or [])).decode()


def excluded_count(cur, cfg: Dict[str, Any]) -> int:
    """Active Falcon servers the gap exclusions leave out."""
    cond = gap_exclusion_sql(cur, cfg)
    if cond == "TRUE":
        return 0
    cur.execute(f"""SELECT count(DISTINCT lower(split_part(hostname, '.', 1))) FROM assets
                    WHERE source = 'falcon' AND NOT retired AND hostname IS NOT NULL
                      AND product_type IN ('server', 'domain_controller') AND last_seen > now() - interval '7 days'
                      AND NOT ({cond})""")
    return cur.fetchone()[0]
