#!/usr/bin/env python3
"""
What the programme-impact views measure: the nightly counts (METRICS) and the
scorecard built from them (SCORECARD). No database imports, so the Grafana
dashboard builder can use it as well as impact.py / impact_report.py.
"""
from typing import Dict, List, Optional, Tuple

EXCLUDE_SITES = ("TEST",)   # default for impact.exclude_sites: kept out of region totals

# key -> description (what each nightly count is)
METRICS: Dict[str, str] = {
    "servers_active": "Servers + DCs with a sensor seen in 7 days",
    "servers_patched_35d": "...of those, last patch confirmed within 35 days",
    "servers_unpatched_90d": "...last patch confirmed 90+ days ago",
    "servers_up_35d": "...not restarted in 35+ days",
    "dcs_active": "Domain controllers seen in 7 days",
    "dcs_attention": "...not patched in 35+ days or on an unsupported OS",
    "hosts_active": "Managed devices seen in 7 days",
    "hosts_with_kev": "...with an open known-exploited (KEV) vulnerability",
    "kev_open": "Open KEV findings",
    "crit_open": "Open critical findings (seen in the reporting window)",
    "crit_past_sla": "...past the critical SLA",
    "high_open": "Open high findings",
    "high_past_sla": "...past the high SLA",
    "unsupported_os": "Devices on an unsupported OS",
    "missing_sensors": "In-use AD machines with no Falcon sensor",
    "stale_sensors": "Managed hosts silent 7+ days (legacy single limit)",
    "silent_sensors": "Sensors not reporting (sensor_health: per-type limit, or machine still in use)",
    "silent_in_use": "...on machines still logging on (sensor broken or removed)",
    "managed_hosts": "Managed hosts (any last-seen)",
    "enabled_accounts": "Enabled accounts (all kinds)",
    "stale_accounts": "...flagged stale",
    "people_accounts": "People's main accounts",
    "people_no_mfa": "People without MFA",
    "unused_access_accounts": "Unused shared-domain VPN / remote-app accounts",
    "compromise_indicators": "Accounts with compromise indicators",
    "identity_triage": "Identity detections (high/medium) awaiting triage",
    "ext_confirmed_open": "Confirmed external risks open",
    "ext_crit_high_open": "Critical/high external risks open",
    "ext_crit_high_overdue": "...open past their SLA",
    "leaked_creds": "Infostealer leaks naming an enabled account",
    # attack surface (2026-12-24): the same definitions as the Attack surface dashboard (ATTACK_SURFACE_MEASURES,
    # view attack_surface_items; EXPOSED_HOST on asset_exposure)
    "pub_internet": "Internet-facing published services",
    "pub_unrestricted": "...open to any internet source",
    "pub_unused": "Unused VIPs on the firewalls",
    "ext_assets": "External assets the external scan sees",
    "exposed_hosts": "Managed hosts rated Public / Possibly public, or published",
    "exposed_hosts_kev": "...with an open known-exploited (KEV) vulnerability",
}

# The Attack surface dashboard's measures: (key in attack_surface_items.measures, label). The pub_* / ext_assets
# keys double as METRICS keys, counted from the same view, so the dashboard and the impact trend can't disagree.
ATTACK_SURFACE_MEASURES: List[Tuple[str, str]] = [
    ("pub_internet", "Internet-facing published services"),
    ("pub_unrestricted", "...open to anyone"),
    ("pub_geo", "...geo-restricted"),
    ("pub_broad", "...broad sources"),
    ("pub_strict", "...strict (named sources)"),
    ("pub_wan", "Published to the WAN only"),
    ("pub_unused", "Unused VIPs"),
    ("ext_assets", "External assets (external scan)"),
    ("ext_open", "External risks open"),
    ("ext_confirmed", "...confirmed"),
    ("ext_crit_high", "...critical or high"),
]
# METRICS rebuilt for past days from attack_surface_items (impact.py --backfill-attack-surface)
ATTACK_SURFACE_METRICS = ("pub_internet", "pub_unrestricted", "pub_unused", "ext_assets")
# An exposed host, on asset_exposure aliased xe (joined to the managed Falcon asset)
EXPOSED_HOST = "(xe.tier <> 'Internal' OR xe.published)"

# What the dashboard / report show: (key, label, numerator, denominator or None, good direction)
SCORECARD: List[Tuple[str, str, str, Optional[str], str]] = [
    ("srv_patched", "Servers patched within 35 days", "servers_patched_35d", "servers_active", "up"),
    ("srv_90", "Servers not patched in 90+ days", "servers_unpatched_90d", None, "down"),
    ("srv_up", "Servers not restarted in 35+ days", "servers_up_35d", None, "down"),
    ("dc_attention", "Domain controllers needing attention", "dcs_attention", None, "down"),
    ("kev_hosts", "Devices with a known-exploited vulnerability", "hosts_with_kev", "hosts_active", "down"),
    ("crit_sla", "Open critical past SLA", "crit_past_sla", "crit_open", "down"),
    ("high_sla", "Open high past SLA", "high_past_sla", "high_open", "down"),
    ("unsupported", "Devices on an unsupported OS", "unsupported_os", None, "down"),
    ("missing", "Machines missing a sensor", "missing_sensors", None, "down"),
    ("silent_sensors", "Sensors not reporting", "silent_sensors", "managed_hosts", "down"),
    ("silent_in_use", "...on machines still in use", "silent_in_use", None, "down"),
    ("stale_accts", "Enabled accounts that are stale", "stale_accounts", "enabled_accounts", "down"),
    ("no_mfa", "People without MFA", "people_no_mfa", None, "down"),
    ("access", "Unused VPN / remote-app accounts", "unused_access_accounts", None, "down"),
    ("triage", "Identity detections awaiting triage", "identity_triage", None, "down"),
    ("ext", "Confirmed external risks open", "ext_confirmed_open", None, "down"),
    ("leaks", "Leaked credentials (enabled accounts)", "leaked_creds", None, "down"),
    ("pub", "Internet-facing published services", "pub_internet", None, "down"),
    ("pub_open", "...open to anyone", "pub_unrestricted", None, "down"),
    ("unused_vips", "Unused VIPs on the firewalls", "pub_unused", None, "down"),
    ("exp_kev", "Exposed hosts with a known-exploited vulnerability", "exposed_hosts_kev", None, "down"),
]

# Action-log outcomes. Accepted risk is not remediation, and "Done" only counts as
# remediated with evidence: a closed date plus a ticket ref or an evidence note. An
# accepted risk needs an approver and a review date, and is due for review once that
# date passes. Policy set by the programme owner, 2026-11-11.
#   (key, label, colour role) -- in display order, open first
OUTCOMES: List[Tuple[str, str, str]] = [
    ("open", "Open / in progress", "open"),
    ("done_unverified", "Done, no evidence recorded", "warn"),
    ("accepted_review", "Risk accepted: review due or details missing", "warn"),
    ("accepted", "Risk accepted", "neutral"),
    ("remediated", "Remediated", "good"),
]
OUTCOME_LABEL: Dict[str, str] = {k: label for k, label, _ in OUTCOMES}

_SET = "NULLIF(btrim({}), '') IS NOT NULL"
OUTCOME_SQL = f"""CASE
    WHEN status = 'Done' AND closed IS NOT NULL
         AND ({_SET.format('ticket_ref')} OR {_SET.format('evidence')}) THEN 'remediated'
    WHEN status = 'Done' THEN 'done_unverified'
    WHEN status = 'Accepted risk' AND review_date IS NOT NULL AND review_date >= current_date
         AND {_SET.format('approved_by')} THEN 'accepted'
    WHEN status = 'Accepted risk' THEN 'accepted_review'
    ELSE 'open' END"""

# Patch Tuesday cohort targets: % of a cohort's findings fixed by the end of each window -> (amber from, green from).
# Below amber is red. The bar rises with the window: most of the fleet by week two, one full cycle by 30 days, and by
# 60 days what's left is the stuck tail rather than normal rollout. The 7-day and "fixed so far" columns are left
# uncoloured (the first week is still collecting; "so far" means something different at each cohort age).
# Edit here and rebuild the dashboards (grafana/build_dashboards.py); the monthly impact report reads it too.
COHORT_TARGETS: Dict[str, Tuple[float, float]] = {
    "closed_14": (50, 70),
    "closed_30": (75, 90),
    "closed_60": (85, 95),
}


def cohort_band(key: str, pct: Optional[float]) -> Optional[str]:
    """'red' / 'amber' / 'green' for a cohort percentage, or None (no target, or no value yet)."""
    if pct is None or key not in COHORT_TARGETS:
        return None
    amber, green = COHORT_TARGETS[key]
    return "green" if pct >= green else "amber" if pct >= amber else "red"
