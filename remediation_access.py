"""
Restricted read access for the Grafana orgs other than the cyber team's
(knowledge-base/grafana-access.md).

Grafana OSS can't stop a viewer sending any SQL through a data source, so each
restricted org's data source logs in as its own Postgres role, and that role can
only read its own schema: one view per table its dashboards read, named like
the table. With the role's search_path set to `<schema>, public`, the
dashboards' unqualified SQL resolves to these views and runs unchanged. Nothing
in `public` is granted to it.

Profiles (PROFILES):
  remediation  technicians (Entra sign-in): servers, patching, vulnerabilities.
               Identity, USB, email, alerts and the action log stay out of reach;
               `assets` drops managed workstations (and their last-logon names).
  guest        anyone on the network, no sign-in (Grafana anonymous access): the
               CVE watch dashboard only. Its role can read the cve_watch_* tables,
               the site list and cve_watch's own collector_runs rows, nothing else.

Each profile is opt-in: set grafana.<profile>_role in config.yaml to a role a
DBA has created (see the doc). Without it, or if the role doesn't exist yet,
nothing happens for that profile. ensure_schema() calls ensure_views() last, in
its own transaction, so views dropped by the schema DDL (CASCADE) come straight
back; the nightly dash_* rebuild drops and recreates its views around each
table swap.

Module-level SCHEMA / DASHBOARDS / OBJECTS / FILTERS are the remediation
profile's, as before.
"""
from typing import Any, Dict, List

from psycopg2 import sql

PROFILES: Dict[str, Dict[str, Any]] = {
    "remediation": {
        "schema": "remediation",
        # grafana/*.json files without .json: the dashboards this org gets
        "dashboards": ("secops-servers", "secops-patch-compliance", "vuln-dashboard", "vuln-fix-devices"),
        # Every relation those dashboards read (tests/run_e2e.py runs their SQL as a
        # role that can only see these, so a missing one fails the test).
        "objects": (
            "assets", "dim_site", "host_insights", "host_patch_status", "vuln_findings", "sla_policy",
            "dash_asset_risk", "dash_nvd_coverage", "dash_patch_impact", "dash_vuln_kev_epss",
            "dash_vuln_site_summary", "daily_epss_metrics", "daily_kev_metrics", "daily_mttr_metrics",
            "daily_product_metrics", "daily_site_metrics", "daily_sla_metrics", "daily_vuln_flow_metrics",
            "lm_devices", "lm_device_patch", "server_patch_compliance", "server_patch_compliance_status",
            "asset_exposure", "daily_exposure_metrics", "daily_exposure_flow",
            "dash_vuln_age", "dash_vuln_age_fix", "daily_vuln_age_metrics",
        ),
        "filters": {
            # servers, DCs, cloud and external assets, and unmanaged machines (missing sensors); not managed workstations
            "assets": "NOT (source = 'falcon' AND product_type = 'workstation')",
            "asset_exposure": "product_type IS DISTINCT FROM 'workstation'",
        },
    },
    "guest": {
        "schema": "guest",
        "dashboards": ("secops-cve-watch",),
        "objects": ("cve_watch_hosts", "cve_watch_counts", "cve_watch_cves", "dim_site", "collector_runs"),
        "filters": {
            # only the watch's own run history ("Last checked"); other feeds' errors stay private
            "collector_runs": "collector = 'cve_watch'",
        },
    },
}

_R = PROFILES["remediation"]
SCHEMA, DASHBOARDS, OBJECTS, FILTERS = _R["schema"], _R["dashboards"], _R["objects"], _R["filters"]


def role_name(cfg: Dict[str, Any], profile: str = "remediation") -> str:
    return str((cfg.get("grafana") or {}).get(f"{profile}_role") or "").strip()


def _schema_exists(cur, schema: str) -> bool:
    cur.execute("SELECT 1 FROM pg_namespace WHERE nspname = %s", (schema,))
    return cur.fetchone() is not None


def _create_view(cur, profile: str, name: str, grantees: List[str]) -> None:
    p = PROFILES[profile]
    where = p["filters"].get(name)
    q = sql.SQL("CREATE VIEW {s}.{v} {opt} AS SELECT * FROM public.{v}").format(
        s=sql.Identifier(p["schema"]), v=sql.Identifier(name),
        opt=sql.SQL("WITH (security_barrier)" if where else ""))
    if where:
        q = q + sql.SQL(" WHERE " + where)
    cur.execute(sql.SQL("DROP VIEW IF EXISTS {s}.{v}").format(s=sql.Identifier(p["schema"]), v=sql.Identifier(name)))
    cur.execute(q)
    for g in grantees:
        cur.execute(sql.SQL("GRANT SELECT ON {s}.{v} TO {g}").format(
            s=sql.Identifier(p["schema"]), v=sql.Identifier(name), g=sql.Identifier(g)))


def set_aside(cur) -> Dict[str, List[str]]:
    """Start of ensure_schema(): drop every profile's schema (its views would block the DDL
    that drops and recreates the tables and views underneath) and return, per profile, the
    roles that could use it, so ensure_views() gives them the same access back in the same
    transaction."""
    kept: Dict[str, List[str]] = {}
    for profile, p in PROFILES.items():
        if not _schema_exists(cur, p["schema"]):
            continue
        cur.execute("SELECT DISTINCT g.rolname FROM pg_namespace n CROSS JOIN LATERAL aclexplode(n.nspacl) a "
                    "JOIN pg_roles g ON g.oid = a.grantee WHERE n.nspname = %s AND a.privilege_type = 'USAGE' "
                    "AND g.rolname <> current_user", (p["schema"],))
        kept[profile] = [r[0] for r in cur.fetchall()]
        cur.execute(sql.SQL("DROP SCHEMA {s} CASCADE").format(s=sql.Identifier(p["schema"])))
    return kept


def _ensure_profile(cur, cfg: Dict[str, Any], profile: str, keep_roles: List[str]) -> str:
    p = PROFILES[profile]
    roles = sorted({r for r in [role_name(cfg, profile), *keep_roles] if r})
    if not roles:
        return f"{profile} access: off (grafana.{profile}_role not set)"
    cur.execute("SAVEPOINT restricted_views")
    try:
        cur.execute("SELECT rolname FROM pg_roles WHERE rolname = ANY(%s)", (roles,))
        found = {r[0] for r in cur.fetchall()}
        missing = [r for r in roles if r not in found]
        roles = [r for r in roles if r in found]
        if not roles:
            cur.execute("RELEASE SAVEPOINT restricted_views")
            return (f"{profile} access: role {missing[0]!r} doesn't exist yet -- create it "
                    "(knowledge-base/grafana-access.md)")
        s = sql.Identifier(p["schema"])
        cur.execute(sql.SQL("CREATE SCHEMA IF NOT EXISTS {s}").format(s=s))
        cur.execute(sql.SQL("REVOKE ALL ON SCHEMA {s} FROM PUBLIC").format(s=s))
        for r in roles:
            cur.execute(sql.SQL("GRANT USAGE ON SCHEMA {s} TO {r}").format(s=s, r=sql.Identifier(r)))
        for name in p["objects"]:
            _create_view(cur, profile, name, roles)
        cur.execute("RELEASE SAVEPOINT restricted_views")
        return f"{profile} access: {len(p['objects'])} views in schema {p['schema']} for role(s) {', '.join(roles)}"
    except Exception as e:  # noqa: BLE001 -- report and carry on
        cur.execute("ROLLBACK TO SAVEPOINT restricted_views")
        return f"{profile} access: FAILED ({type(e).__name__}: {e})".splitlines()[0]


def ensure_views(cur, cfg: Dict[str, Any], keep_roles: Dict[str, List[str]] = None) -> str:
    """Create or refresh every profile's schema for its configured role, plus any roles that
    already had it (`keep_roles`, from set_aside()). Returns one status line per profile.
    Never raises: a problem here mustn't stop collectors.
    To withdraw access: unset the role in config and DROP SCHEMA <schema> CASCADE."""
    keep_roles = keep_roles or {}
    return "\n".join(_ensure_profile(cur, cfg, profile, keep_roles.get(profile) or [])
                     for profile in PROFILES)


def grantees(cur, name: str, profile: str = "remediation") -> List[str]:
    cur.execute("SELECT DISTINCT grantee FROM information_schema.role_table_grants "
                "WHERE table_schema = %s AND table_name = %s AND privilege_type = 'SELECT' "
                "AND grantee <> current_user", (PROFILES[profile]["schema"], name))
    return [r[0] for r in cur.fetchall()]


def drop_view(cur, name: str) -> Dict[str, List[str]]:
    """Before a table swap: drop every profile's view on it (it would block DROP TABLE)
    and return, per profile, who had SELECT on it, for recreate_view()."""
    kept: Dict[str, List[str]] = {}
    for profile, p in PROFILES.items():
        if name not in p["objects"] or not _schema_exists(cur, p["schema"]):
            continue
        kept[profile] = grantees(cur, name, profile)
        cur.execute(sql.SQL("DROP VIEW IF EXISTS {s}.{v}").format(s=sql.Identifier(p["schema"]),
                                                                 v=sql.Identifier(name)))
    return kept


def recreate_view(cur, name: str, kept: Dict[str, List[str]]) -> None:
    for profile, g in (kept or {}).items():
        if name in PROFILES[profile]["objects"] and g and _schema_exists(cur, PROFILES[profile]["schema"]):
            _create_view(cur, profile, name, g)
