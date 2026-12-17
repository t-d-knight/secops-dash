"""
Server roles: what each server does, Falcon first, LogicMonitor filling gaps.
The nightly collector (collectors/server_roles.py) stores one row per server and
role in `server_roles`; cve_watch.py scopes a watch by role (`role: IIS`).

Evidence per role (any one is enough; every piece found is kept on the row):
  process   a role process seen starting on the server (NG-SIEM ProcessRollup2),
            remembered for collectors.server_roles.process_keep_days. Best for
            processes that start on demand (w3wp.exe); a service that runs for
            months only shows once it restarts, so sightings accumulate.
  app       an installed application matching the role (Falcon Discover)
  product   Falcon's product type (domain controllers)
  group/tag a Falcon host group or tag matching the role (config only)
  lm        a LogicMonitor system.category matching the role: the fallback for
            servers Falcon has no evidence for, and for servers without a sensor

Owner, 2026-12-12: Falcon is the better source of truth (it runs everywhere;
LogicMonitor only knows what's configured), LogicMonitor fills gaps. Live probe
the same day: IIS by LogicMonitor 246, w3wp.exe 284, Discover IIS 297 against
an external register of 289.

Roles (DEFAULT_ROLES, keyed by the name used in Role- tags and watch scopes)
can be changed or added in config `server_roles.roles`, e.g. a vendor product
by its process or application name; `RoleName: null` drops a default.

Config (server_roles):
  gap_exclude_falcon_groups: []   # regexes over Falcon host group names, e.g. a VDI / session-host group
  gap_exclude_falcon_tags: []     # regexes over Falcon tags (FalconGroupingTags/...), e.g. "(?i)/HSD$"

Servers matching either are left out of gap analyses (not in LogicMonitor, no
category, outside a CVE watch's scope): fleets such as hosted-desktop session
hosts that are deliberately monitored differently and would swamp the counts.
They are still servers; only the gap counts skip them.
"""
import re
from typing import Any, Dict, List, Optional

# name -> evidence. processes: lower-case image names; apps: regex over "vendor name" from Discover;
# lm_categories: regex over one LogicMonitor category; product_types: assets.product_type values.
DEFAULT_ROLES: Dict[str, Dict[str, Any]] = {
    "IIS": {"label": "IIS web server", "processes": ["w3wp.exe"],
            "apps": r"(?i)^(microsoft( corporation)? )?internet information services$",
            "lm_categories": r"(?i)^microsoftiis$"},
    "SQL": {"label": "SQL Server (database engine)", "processes": ["sqlservr.exe"],
            "apps": r"(?i)^(microsoft( corporation)? )?(microsoft )?sql server( \d{4})?( windows nt)?$",
            "lm_categories": r"(?i)^(mssql|sql_node)$"},
    "Exchange": {"label": "Exchange server",
                 "processes": ["msexchangetransport.exe", "microsoft.exchange.servicehost.exe"],
                 "apps": r"(?i)^(microsoft( corporation\.?)? )?microsoft(\u00ae|\(r\))? exchange"
                         r"( server( \d{4}| subscription edition)?)?$",
                 "lm_categories": r"(?i)^(msexchange|microsoftexchange\d*)$"},
    "DC": {"label": "Domain controller", "product_types": ["domain_controller"],
           "lm_categories": r"(?i)^microsoftdomaincontroller$"},
    "DNS": {"label": "DNS server", "processes": ["dns.exe"], "lm_categories": r"(?i)^windows_dns$"},
    "DHCP": {"label": "DHCP server", "lm_categories": r"(?i)^windows_dhcp$"},
    "Print": {"label": "Print server", "lm_categories": r"(?i)^printserver$"},
    "Cluster": {"label": "Failover cluster node", "lm_categories": r"(?i)^wsfc_node$"},
    "HyperV": {"label": "Hyper-V host", "processes": ["vmms.exe"], "lm_categories": r"(?i)^hyperv$"},
    "CA": {"label": "Certificate Authority", "processes": ["certsrv.exe"]},
    "ADFS": {"label": "AD FS", "processes": ["microsoft.identityserver.servicehost.exe"]},
    "RDBroker": {"label": "RD Connection Broker", "processes": ["tssdis.exe"]},
    "WSUS": {"label": "WSUS", "processes": ["wsusservice.exe"]},
    "ConfigMgr": {"label": "Configuration Manager site server", "processes": ["smsexec.exe"]},
    "SSRS": {"label": "SQL Reporting Services", "processes": ["reportingservicesservice.exe"]},
    "SSAS": {"label": "SQL Analysis Services", "processes": ["msmdsrv.exe"]},
    # PHP (2026-12-17, staged ahead of a PHP security release). Windows: the FastCGI worker IIS starts, or the
    # CLI; a zip-extracted PHP has no installed-app record, so the process is the main Windows evidence.
    # Linux: the process search is Windows-only, so distro packages (Discover) are the evidence: php, php-fpm,
    # php8.3-cli, libapache2-mod-php8.2, SCL rh-php73-php-fpm, remi php81-php-fpm. ASSUMED app names, unverified
    # against Discover: check with tools/role_probe.py. Linux distros backport fixes, so a package's version
    # number doesn't say whether it's fixed: leave patch status to Spotlight.
    "PHP": {"label": "PHP runtime", "processes": ["php-cgi.exe", "php.exe", "php-win.exe"],
            "apps": r"(?i)(^|\s)((rh-)?php\d*(\.\d+)?(-php)?(-(fpm|cli|cgi|common))?"
                    r"|libapache2-mod-php\d*(\.\d+)?)$"},
}
ROLE_NAME = re.compile(r"^[A-Za-z0-9_-]{1,40}$")   # it becomes a Falcon tag (Role-<name>)


def load_roles(cfg: Dict[str, Any]) -> Dict[str, Dict[str, Any]]:
    """DEFAULT_ROLES with config server_roles.roles applied: a dict merges into the default of that name (or
    adds a role), null drops it. Regexes are compiled; bad names or regexes raise."""
    roles = {k: dict(v) for k, v in DEFAULT_ROLES.items()}
    for name, spec in (((cfg.get("server_roles") or {}).get("roles")) or {}).items():
        name = str(name)
        if spec is None:
            roles.pop(name, None)
            continue
        if not ROLE_NAME.match(name):
            raise ValueError(f"server_roles.roles: {name!r} isn't usable as a tag (letters, digits, - and _)")
        roles[name] = dict(roles.get(name) or {}, **dict(spec))
    out = {}
    for name, spec in roles.items():
        out[name] = {
            "label": spec.get("label") or name,
            "processes": sorted({str(p).lower() for p in (spec.get("processes") or [])}),
            "apps": re.compile(spec["apps"]) if spec.get("apps") else None,
            "lm_categories": re.compile(spec["lm_categories"]) if spec.get("lm_categories") else None,
            "product_types": [str(t) for t in (spec.get("product_types") or [])],
            "falcon_groups": [re.compile(str(p)) for p in (spec.get("falcon_groups") or [])],
            "falcon_tags": [re.compile(str(p)) for p in (spec.get("falcon_tags") or [])],
        }
    return out


def role_hosts(cur, role: str) -> Dict[str, Dict[str, Any]]:
    """host_key -> {aid, evidence, sources} for the current rows of one role (server_roles table)."""
    cur.execute("""SELECT host_key, aid, evidence, sources FROM server_roles
                   WHERE role = %s AND NOT retired""", (role,))
    return {hk: {"aid": aid, "evidence": list(ev or []), "sources": list(src or [])}
            for hk, aid, ev, src in cur.fetchall()}


def sources_label(sources: List[str]) -> Optional[str]:
    """['falcon', 'lm'] -> 'Falcon + LogicMonitor' (for a row's scope evidence)."""
    names = [n for k, n in (("falcon", "Falcon"), ("lm", "LogicMonitor")) if k in (sources or [])]
    return " + ".join(names) or None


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
