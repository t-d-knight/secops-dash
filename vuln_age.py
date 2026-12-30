"""
Age bands and device types for open vulnerabilities: one definition shared by the nightly rollup
(rollup_daily_metrics.py: dash_vuln_age, daily_vuln_age_metrics) and the Vulnerability Management dashboard
(grafana/build_dashboards.py), so the donut, the table, its trend and the host list behind a number all agree.

Age = time since the finding was first found (as the "backlog = open 30+ days" figures count it, against now()).
Owner, 2026-12-30: split at 7 / 14 / 30 / 60 / 90 days. A band includes its lower bound: a finding first found
exactly 30 days ago is in "30-60 days", the same one the 30+ day backlog counts.
"""

# (label, lower bound in days); each band runs to the next one's lower bound
AGE_BANDS = [("Under 7 days", 0), ("7-14 days", 7), ("14-30 days", 14), ("30-60 days", 30),
             ("60-90 days", 60), ("90+ days", 90)]
AGE_LABELS = [label for label, _ in AGE_BANDS]

# Device type, from the Falcon host record (assets.product_type), not the finding's asset_type: Spotlight
# writes 'internet' there for hosts Falcon flags as internet-exposed, which hides whether they're a server or a
# workstation. Domain controllers count as servers (as the Servers dashboard does). Hadrian's risks are External.
DEVICE_TYPES = ["Server", "Workstation", "External", "Other"]


def sql_age_band(first_found: str) -> str:
    """SQL CASE: the age band label of a finding first found at `first_found`."""
    whens = " ".join(f"WHEN {first_found} > now() - interval '{nxt} days' THEN '{label}'"
                     for (label, _), (_, nxt) in zip(AGE_BANDS, AGE_BANDS[1:]))
    return f"CASE {whens} ELSE '{AGE_BANDS[-1][0]}' END"


def sql_age_order(col: str) -> str:
    """SQL: sort position of an age band label (1 = youngest)."""
    return "array_position(ARRAY[%s]::text[], %s)" % (", ".join(f"'{label}'" for label in AGE_LABELS), col)


def sql_device_type(source: str, product_type: str, asset_type: str) -> str:
    """SQL CASE: device type of a finding. `product_type` is the Falcon host record's (may be NULL when the
    host isn't in assets); the finding's own `asset_type` is the fallback."""
    pt = f"coalesce({product_type}, {asset_type})"
    return (f"CASE WHEN {source} = 'hadrian' THEN 'External' "
            f"WHEN {pt} IN ('server', 'domain_controller') THEN 'Server' "
            f"WHEN {pt} = 'workstation' THEN 'Workstation' ELSE 'Other' END")
