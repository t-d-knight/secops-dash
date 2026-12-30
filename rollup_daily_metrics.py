#!/usr/bin/env python3
"""
Derives the daily snapshot tables from the collected data via SQL
aggregation: the vuln snapshots (daily_site_metrics, daily_sla_metrics,
daily_product_metrics, daily_kev_metrics, daily_epss_metrics,
daily_mttr_metrics) from vuln_findings, plus daily_source_metrics,
daily_asset_metrics, daily_alert_metrics, daily_identity_metrics and
daily_email_metrics from the other collectors' tables, instead of each being computed by its
own independent vendor pull. Table names/columns for the first three are
unchanged from before, so existing Power BI reports keep working.

daily_mttr_metrics tracks mean/median time-to-remediate per site+severity
per day, plus SLA compliance rate of what got fixed -- the "asset_risk_summary"
view (db_schema.py) covers the complementary "worst devices right now" hit
list; it's a live view, not a daily snapshot, since it's a ranking of
current state rather than a trend.

Staleness policy (reporting.days_last_seen) is applied HERE, uniformly,
to every rollup — not baked into ingestion — so vuln_findings itself stays
a complete, unfiltered mirror of vendor state.

fixed_* counts are windowed off vuln_findings.last_fixed (state='FIXED'),
fixing the previous fill_daily_product_metrics.py bug where fixed_* counted
ALL-TIME fixed findings every single day instead of "fixed since N days ago".
Those are still rolling windows, though -- never SUM them across days. For
"how many opened/fixed in this period", sum daily_vuln_flow_metrics, which
(like daily_mttr_metrics, daily_alert_metrics' new_*/closed_today and
daily_email_metrics) is keyed by the day the event happened and recomputed
--flow-lookback-days back every run.

--dry-run prints the computed rollup for today without writing, so it can be
diffed against the old scripts' output during a validation window before
cutover (see the plan / README for the rollout sequence).
"""
import argparse
import datetime as dt
from typing import Any, Dict, List, Tuple

import config as config_mod
import db_schema
import identity_categories as ic
import os_lifecycle
import remediation_access
import sensor_health
import vuln_age
from db import pg_connect

SEVERITIES = ("critical", "high", "medium", "low")


def _site_labels(cfg: Dict[str, Any]) -> List[Tuple[str, str]]:
    site_cfg = {s["key"]: s["label"] for s in cfg.get("sites", [])}
    ungrouped = cfg.get("ungrouped_label", "Ungrouped")
    label_to_tag = {v: k for k, v in site_cfg.items()}
    labels = list(site_cfg.values()) + [ungrouped]
    return [(lab, label_to_tag.get(lab, "UNGROUPED" if lab == ungrouped else lab)) for lab in labels]


# ------------------------------------------------------------
#  SITE METRICS
# ------------------------------------------------------------

def rollup_site_metrics(cur, cfg: Dict[str, Any], snapshot_date: dt.date, days_last_seen: int) -> Dict[str, Dict[str, Any]]:
    cur.execute(
        """
        SELECT
            site_label,
            max(site_tag) AS site_tag,
            count(*) FILTER (WHERE severity = 'critical') AS crit,
            count(*) FILTER (WHERE severity = 'high') AS high,
            count(*) FILTER (WHERE severity = 'medium') AS medium,
            count(*) FILTER (WHERE severity = 'low') AS low,
            count(*) AS total,
            count(*) FILTER (WHERE severity = 'critical' AND is_remote_no_auth) AS remote_crit,
            count(*) FILTER (WHERE severity = 'high' AND is_remote_no_auth) AS remote_high,
            count(DISTINCT source_asset_id) AS assets
        FROM vuln_findings
        WHERE state IN ('OPEN','REOPENED')
          AND last_found >= now() - (%(days)s || ' days')::interval
        GROUP BY site_label
        """,
        {"days": days_last_seen},
    )
    cols = [d.name for d in cur.description]
    rows = {r[0]: dict(zip(cols, r)) for r in cur.fetchall()}

    out: Dict[str, Dict[str, Any]] = {}
    for lab, tag in _site_labels(cfg):
        r = rows.get(lab)
        if r:
            out[lab] = {**r, "site_tag": r.get("site_tag") or tag}
        else:
            out[lab] = {
                "site_tag": tag, "crit": 0, "high": 0, "medium": 0, "low": 0,
                "total": 0, "remote_crit": 0, "remote_high": 0, "assets": 0,
            }
    return out


def write_site_metrics(cur, snapshot_date: dt.date, data: Dict[str, Dict[str, Any]]) -> None:
    for lab, d in data.items():
        cur.execute(
            """
            INSERT INTO daily_site_metrics (
                snapshot_date, site_label, site_tag,
                crit, high, medium, low, total,
                remote_crit, remote_high, assets
            ) VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)
            ON CONFLICT (snapshot_date, site_label) DO UPDATE SET
                site_tag = EXCLUDED.site_tag, crit = EXCLUDED.crit, high = EXCLUDED.high,
                medium = EXCLUDED.medium, low = EXCLUDED.low, total = EXCLUDED.total,
                remote_crit = EXCLUDED.remote_crit, remote_high = EXCLUDED.remote_high,
                assets = EXCLUDED.assets;
            """,
            (snapshot_date.isoformat(), lab, d["site_tag"], d["crit"], d["high"],
             d["medium"], d["low"], d["total"], d["remote_crit"], d["remote_high"], d["assets"]),
        )


# ------------------------------------------------------------
#  SLA METRICS
# ------------------------------------------------------------

def rollup_sla_metrics(cur, days_last_seen: int) -> List[Dict[str, Any]]:
    cur.execute(
        """
        SELECT
            vf.site_label,
            max(vf.site_tag) AS site_tag,
            initcap(vf.severity) AS risk,
            count(*) AS total_vulns,
            count(*) FILTER (
                WHERE EXTRACT(EPOCH FROM now() - vf.first_found) / 86400.0 > sp.threshold_days
            ) AS sla_breaches,
            count(*) FILTER (WHERE vf.is_remote_no_auth) AS remote_no_auth_vulns,
            count(*) FILTER (
                WHERE vf.is_remote_no_auth AND
                EXTRACT(EPOCH FROM now() - vf.first_found) / 86400.0 > sp.threshold_days
            ) AS remote_no_auth_breaches
        FROM vuln_findings vf
        JOIN sla_policy sp ON sp.severity = vf.severity
        WHERE vf.state IN ('OPEN','REOPENED')
          AND vf.last_found >= now() - (%(days)s || ' days')::interval
        GROUP BY vf.site_label, vf.severity
        """,
        {"days": days_last_seen},
    )
    cols = [d.name for d in cur.description]
    return [dict(zip(cols, r)) for r in cur.fetchall()]


def write_sla_metrics(cur, snapshot_date: dt.date, rows: List[Dict[str, Any]]) -> None:
    for r in rows:
        cur.execute(
            """
            INSERT INTO daily_sla_metrics (
                snapshot_date, site_label, site_tag, risk,
                total_vulns, sla_breaches, remote_no_auth_vulns, remote_no_auth_breaches
            ) VALUES (%s,%s,%s,%s,%s,%s,%s,%s)
            ON CONFLICT (snapshot_date, site_label, risk) DO UPDATE SET
                site_tag = EXCLUDED.site_tag, total_vulns = EXCLUDED.total_vulns,
                sla_breaches = EXCLUDED.sla_breaches,
                remote_no_auth_vulns = EXCLUDED.remote_no_auth_vulns,
                remote_no_auth_breaches = EXCLUDED.remote_no_auth_breaches;
            """,
            (snapshot_date.isoformat(), r["site_label"], r["site_tag"], r["risk"],
             r["total_vulns"], r["sla_breaches"], r["remote_no_auth_vulns"], r["remote_no_auth_breaches"]),
        )


# ------------------------------------------------------------
#  PRODUCT METRICS
# ------------------------------------------------------------

def rollup_product_metrics(cur, days_last_seen: int, new_window_days: int) -> List[Dict[str, Any]]:
    cur.execute(
        """
        SELECT
            site_label,
            max(site_tag) AS site_tag,
            coalesce(product_key, 'Unknown') AS product,
            max(product_vendor) AS vendor,
            max(product_family) AS product_family,
            count(*) FILTER (WHERE state IN ('OPEN','REOPENED') AND severity='critical') AS open_crit,
            count(*) FILTER (WHERE state IN ('OPEN','REOPENED') AND severity='high') AS open_high,
            count(*) FILTER (WHERE state IN ('OPEN','REOPENED') AND severity='medium') AS open_medium,
            count(*) FILTER (WHERE state IN ('OPEN','REOPENED') AND severity='low') AS open_low,
            count(*) FILTER (WHERE state IN ('OPEN','REOPENED')) AS open_total,
            count(*) FILTER (WHERE state IN ('OPEN','REOPENED') AND severity='critical'
                              AND first_found >= now() - (%(new_days)s || ' days')::interval) AS new_crit,
            count(*) FILTER (WHERE state IN ('OPEN','REOPENED') AND severity='high'
                              AND first_found >= now() - (%(new_days)s || ' days')::interval) AS new_high,
            count(*) FILTER (WHERE state IN ('OPEN','REOPENED') AND severity='medium'
                              AND first_found >= now() - (%(new_days)s || ' days')::interval) AS new_medium,
            count(*) FILTER (WHERE state IN ('OPEN','REOPENED') AND severity='low'
                              AND first_found >= now() - (%(new_days)s || ' days')::interval) AS new_low,
            count(*) FILTER (WHERE state IN ('OPEN','REOPENED')
                              AND first_found >= now() - (%(new_days)s || ' days')::interval) AS new_total,
            count(*) FILTER (WHERE state='FIXED' AND severity='critical'
                              AND last_fixed >= now() - (%(new_days)s || ' days')::interval) AS fixed_crit,
            count(*) FILTER (WHERE state='FIXED' AND severity='high'
                              AND last_fixed >= now() - (%(new_days)s || ' days')::interval) AS fixed_high,
            count(*) FILTER (WHERE state='FIXED' AND severity='medium'
                              AND last_fixed >= now() - (%(new_days)s || ' days')::interval) AS fixed_medium,
            count(*) FILTER (WHERE state='FIXED' AND severity='low'
                              AND last_fixed >= now() - (%(new_days)s || ' days')::interval) AS fixed_low,
            count(*) FILTER (WHERE state='FIXED'
                              AND last_fixed >= now() - (%(new_days)s || ' days')::interval) AS fixed_total
        FROM vuln_findings
        WHERE (state IN ('OPEN','REOPENED') AND last_found >= now() - (%(days)s || ' days')::interval)
           OR state = 'FIXED'
        GROUP BY site_label, coalesce(product_key, 'Unknown')
        """,
        {"days": days_last_seen, "new_days": new_window_days},
    )
    cols = [d.name for d in cur.description]
    return [dict(zip(cols, r)) for r in cur.fetchall()]


def write_product_metrics(cur, snapshot_date: dt.date, rows: List[Dict[str, Any]]) -> None:
    for r in rows:
        cur.execute(
            """
            INSERT INTO daily_product_metrics (
                snapshot_date, site_label, site_tag, product, vendor, product_family,
                open_crit, open_high, open_medium, open_low, open_total,
                new_crit, new_high, new_medium, new_low, new_total,
                fixed_crit, fixed_high, fixed_medium, fixed_low, fixed_total
            ) VALUES (
                %(snapshot_date)s, %(site_label)s, %(site_tag)s, %(product)s, %(vendor)s, %(product_family)s,
                %(open_crit)s, %(open_high)s, %(open_medium)s, %(open_low)s, %(open_total)s,
                %(new_crit)s, %(new_high)s, %(new_medium)s, %(new_low)s, %(new_total)s,
                %(fixed_crit)s, %(fixed_high)s, %(fixed_medium)s, %(fixed_low)s, %(fixed_total)s
            )
            ON CONFLICT (snapshot_date, site_label, product) DO UPDATE SET
                site_tag = EXCLUDED.site_tag, vendor = EXCLUDED.vendor, product_family = EXCLUDED.product_family,
                open_crit = EXCLUDED.open_crit, open_high = EXCLUDED.open_high,
                open_medium = EXCLUDED.open_medium, open_low = EXCLUDED.open_low, open_total = EXCLUDED.open_total,
                new_crit = EXCLUDED.new_crit, new_high = EXCLUDED.new_high,
                new_medium = EXCLUDED.new_medium, new_low = EXCLUDED.new_low, new_total = EXCLUDED.new_total,
                fixed_crit = EXCLUDED.fixed_crit, fixed_high = EXCLUDED.fixed_high,
                fixed_medium = EXCLUDED.fixed_medium, fixed_low = EXCLUDED.fixed_low, fixed_total = EXCLUDED.fixed_total;
            """,
            {**r, "snapshot_date": snapshot_date.isoformat()},
        )


# ------------------------------------------------------------
#  KEV METRICS
# ------------------------------------------------------------

def rollup_kev_metrics(cur, cfg: Dict[str, Any], days_last_seen: int) -> Dict[str, Dict[str, Any]]:
    cur.execute(
        """
        SELECT
            vf.site_label,
            max(vf.site_tag) AS site_tag,
            count(*) FILTER (WHERE k.cve_id IS NOT NULL) AS kev_open_total,
            count(*) FILTER (WHERE k.cve_id IS NOT NULL AND vf.severity='critical') AS kev_open_crit,
            count(*) FILTER (WHERE k.cve_id IS NOT NULL AND vf.severity='high') AS kev_open_high,
            count(*) FILTER (WHERE k.cve_id IS NOT NULL AND vf.severity='medium') AS kev_open_medium,
            count(*) FILTER (WHERE k.cve_id IS NOT NULL AND vf.severity='low') AS kev_open_low,
            count(*) FILTER (WHERE k.known_ransomware_campaign_use = 'Known') AS kev_ransomware_total,
            count(*) FILTER (WHERE k.due_date IS NOT NULL AND k.due_date < CURRENT_DATE) AS kev_past_due_total,
            count(*) FILTER (WHERE k.cve_id IS NULL) AS non_kev_open_total
        FROM vuln_findings vf
        LEFT JOIN LATERAL (
            SELECT k.cve_id, k.due_date, k.known_ransomware_campaign_use
            FROM vuln_finding_cves fc
            JOIN cisa_kev k ON k.cve_id = fc.cve
            WHERE fc.finding_id = vf.id
            ORDER BY k.date_added DESC
            LIMIT 1
        ) k ON TRUE
        WHERE vf.state IN ('OPEN','REOPENED')
          AND vf.last_found >= now() - (%(days)s || ' days')::interval
        GROUP BY vf.site_label
        """,
        {"days": days_last_seen},
    )
    cols = [d.name for d in cur.description]
    rows = {r[0]: dict(zip(cols, r)) for r in cur.fetchall()}

    out: Dict[str, Dict[str, Any]] = {}
    for lab, tag in _site_labels(cfg):
        r = rows.get(lab)
        if r:
            out[lab] = {**r, "site_tag": r.get("site_tag") or tag}
        else:
            out[lab] = {
                "site_tag": tag, "kev_open_total": 0, "kev_open_crit": 0, "kev_open_high": 0,
                "kev_open_medium": 0, "kev_open_low": 0, "kev_ransomware_total": 0,
                "kev_past_due_total": 0, "non_kev_open_total": 0,
            }
    return out


def write_kev_metrics(cur, snapshot_date: dt.date, data: Dict[str, Dict[str, Any]]) -> None:
    for lab, d in data.items():
        cur.execute(
            """
            INSERT INTO daily_kev_metrics (
                snapshot_date, site_label, site_tag,
                kev_open_total, kev_open_crit, kev_open_high, kev_open_medium, kev_open_low,
                kev_ransomware_total, kev_past_due_total, non_kev_open_total
            ) VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)
            ON CONFLICT (snapshot_date, site_label) DO UPDATE SET
                site_tag = EXCLUDED.site_tag,
                kev_open_total = EXCLUDED.kev_open_total, kev_open_crit = EXCLUDED.kev_open_crit,
                kev_open_high = EXCLUDED.kev_open_high, kev_open_medium = EXCLUDED.kev_open_medium,
                kev_open_low = EXCLUDED.kev_open_low, kev_ransomware_total = EXCLUDED.kev_ransomware_total,
                kev_past_due_total = EXCLUDED.kev_past_due_total, non_kev_open_total = EXCLUDED.non_kev_open_total;
            """,
            (snapshot_date.isoformat(), lab, d["site_tag"], d["kev_open_total"], d["kev_open_crit"],
             d["kev_open_high"], d["kev_open_medium"], d["kev_open_low"], d["kev_ransomware_total"],
             d["kev_past_due_total"], d["non_kev_open_total"]),
        )


# ------------------------------------------------------------
#  EPSS METRICS
#  "High EPSS" threshold (0.5 = coin-flip-or-better odds of exploitation
#  in the next 30 days) matches common risk-based-vuln-management practice
#  pairing EPSS with KEV. high_epss_non_kev_total is the predictive
#  watchlist: findings likely to be exploited soon that KEV hasn't
#  confirmed yet.
# ------------------------------------------------------------

HIGH_EPSS_THRESHOLD = 0.5


def rollup_epss_metrics(cur, cfg: Dict[str, Any], days_last_seen: int) -> Dict[str, Dict[str, Any]]:
    cur.execute(
        """
        SELECT
            vf.site_label,
            max(vf.site_tag) AS site_tag,
            avg(e.epss) AS avg_epss,
            max(e.epss) AS max_epss,
            count(*) FILTER (WHERE e.epss >= %(thresh)s) AS high_epss_open_total,
            count(*) FILTER (WHERE e.epss >= %(thresh)s AND k.cve_id IS NULL) AS high_epss_non_kev_total
        FROM vuln_findings vf
        LEFT JOIN LATERAL (
            SELECT es.epss
            FROM vuln_finding_cves fc
            JOIN epss_scores es ON es.cve_id = fc.cve
            WHERE fc.finding_id = vf.id
            ORDER BY es.epss DESC
            LIMIT 1
        ) e ON TRUE
        LEFT JOIN LATERAL (
            SELECT k.cve_id
            FROM vuln_finding_cves fc2
            JOIN cisa_kev k ON k.cve_id = fc2.cve
            WHERE fc2.finding_id = vf.id
            LIMIT 1
        ) k ON TRUE
        WHERE vf.state IN ('OPEN','REOPENED')
          AND vf.last_found >= now() - (%(days)s || ' days')::interval
        GROUP BY vf.site_label
        """,
        {"days": days_last_seen, "thresh": HIGH_EPSS_THRESHOLD},
    )
    cols = [d.name for d in cur.description]
    rows = {r[0]: dict(zip(cols, r)) for r in cur.fetchall()}

    out: Dict[str, Dict[str, Any]] = {}
    for lab, tag in _site_labels(cfg):
        r = rows.get(lab)
        if r:
            out[lab] = {**r, "site_tag": r.get("site_tag") or tag}
        else:
            out[lab] = {
                "site_tag": tag, "avg_epss": None, "max_epss": None,
                "high_epss_open_total": 0, "high_epss_non_kev_total": 0,
            }
    return out


def write_epss_metrics(cur, snapshot_date: dt.date, data: Dict[str, Dict[str, Any]]) -> None:
    for lab, d in data.items():
        cur.execute(
            """
            INSERT INTO daily_epss_metrics (
                snapshot_date, site_label, site_tag,
                avg_epss, max_epss, high_epss_open_total, high_epss_non_kev_total
            ) VALUES (%s,%s,%s,%s,%s,%s,%s)
            ON CONFLICT (snapshot_date, site_label) DO UPDATE SET
                site_tag = EXCLUDED.site_tag,
                avg_epss = EXCLUDED.avg_epss, max_epss = EXCLUDED.max_epss,
                high_epss_open_total = EXCLUDED.high_epss_open_total,
                high_epss_non_kev_total = EXCLUDED.high_epss_non_kev_total;
            """,
            (snapshot_date.isoformat(), lab, d["site_tag"], d["avg_epss"], d["max_epss"],
             d["high_epss_open_total"], d["high_epss_non_kev_total"]),
        )


# ------------------------------------------------------------
#  MTTR METRICS
#  Cohort = findings whose last_fixed date is exactly snapshot_date (not a
#  rolling window like daily_product_metrics.fixed_*), so this trends as a
#  proper daily time series: "of what closed today, how long did it take,
#  and did it beat its SLA band?" broken down by severity.
# ------------------------------------------------------------

def rollup_mttr_metrics(cur, start: dt.date, snapshot_date: dt.date) -> List[Dict[str, Any]]:
    """One row per (last_fixed day, site, severity) for every day in
    [start, snapshot_date] -- not just the run day, which an early-morning cron run
    would have almost nothing fixed on yet (and yesterday's fixes would
    never be counted). Late-arriving fixes land within the window."""
    cur.execute(
        """
        SELECT
            vf.last_fixed::date AS snapshot_date,
            vf.source,
            vf.site_label,
            max(vf.site_tag) AS site_tag,
            vf.severity,
            count(*) AS fixed_count,
            round(avg(EXTRACT(EPOCH FROM vf.last_fixed - vf.first_found) / 86400.0)::numeric, 2) AS avg_remediation_days,
            round((percentile_cont(0.5) WITHIN GROUP (
                ORDER BY EXTRACT(EPOCH FROM vf.last_fixed - vf.first_found) / 86400.0
            ))::numeric, 2) AS median_remediation_days,
            count(*) FILTER (
                WHERE EXTRACT(EPOCH FROM vf.last_fixed - vf.first_found) / 86400.0 <= sp.threshold_days
            ) AS sla_compliant_count
        FROM vuln_findings vf
        JOIN sla_policy sp ON sp.severity = vf.severity
        WHERE vf.state = 'FIXED'
          AND vf.last_fixed >= %(start)s::date
          AND vf.last_fixed <  %(snap)s::date + INTERVAL '1 day'
        GROUP BY vf.last_fixed::date, vf.source, vf.site_label, vf.severity
        """,
        {"start": start.isoformat(), "snap": snapshot_date.isoformat()},
    )
    cols = [d.name for d in cur.description]
    rows = [dict(zip(cols, r)) for r in cur.fetchall()]
    for r in rows:
        r["sla_compliance_rate"] = (
            round(100.0 * r["sla_compliant_count"] / r["fixed_count"], 2) if r["fixed_count"] else None
        )
    return rows


def write_mttr_metrics(cur, start: dt.date, snapshot_date: dt.date, rows: List[Dict[str, Any]]) -> None:
    # Replace the whole window, so a day whose fix was later reopened drops
    # back out instead of keeping a stale count.
    cur.execute("DELETE FROM daily_mttr_metrics WHERE snapshot_date BETWEEN %s AND %s", (start, snapshot_date))
    for r in rows:
        cur.execute(
            """
            INSERT INTO daily_mttr_metrics (
                snapshot_date, source, site_label, site_tag, severity,
                fixed_count, avg_remediation_days, median_remediation_days,
                sla_compliant_count, sla_compliance_rate
            ) VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)
            ON CONFLICT (snapshot_date, site_label, severity, source) DO UPDATE SET
                site_tag = EXCLUDED.site_tag,
                fixed_count = EXCLUDED.fixed_count,
                avg_remediation_days = EXCLUDED.avg_remediation_days,
                median_remediation_days = EXCLUDED.median_remediation_days,
                sla_compliant_count = EXCLUDED.sla_compliant_count,
                sla_compliance_rate = EXCLUDED.sla_compliance_rate;
            """,
            (r["snapshot_date"].isoformat(), r["source"], r["site_label"], r["site_tag"], r["severity"],
             r["fixed_count"], r["avg_remediation_days"], r["median_remediation_days"],
             r["sla_compliant_count"], r["sla_compliance_rate"]),
        )



# ------------------------------------------------------------
#  V2 DOMAINS (written as snapshot rows so every panel can trend)
#  Each is a single INSERT ... SELECT: recomputing a day overwrites it.
# ------------------------------------------------------------

def rollup_source_metrics(cur, snapshot_date: dt.date, days_last_seen: int) -> None:
    """Open vulns per site AND source -- splits endpoint (Spotlight) from
    external (Hadrian) so they can be trended separately."""
    cur.execute("DELETE FROM daily_source_metrics WHERE snapshot_date = %s", (snapshot_date,))
    cur.execute(
        """
        INSERT INTO daily_source_metrics
            (snapshot_date, site_label, source, crit, high, medium, low, total, kev, sla_breaches, assets,
             backlog, backlog_ch)
        SELECT %(snap)s, site_label, source,
            count(*) FILTER (WHERE severity='critical'),
            count(*) FILTER (WHERE severity='high'),
            count(*) FILTER (WHERE severity='medium'),
            count(*) FILTER (WHERE severity='low'),
            count(*),
            count(*) FILTER (WHERE has_kev),
            count(*) FILTER (WHERE sla_breach),
            count(DISTINCT source_asset_id),
            -- backlog: open 30+ days (as the Overview drill counts it, against now())
            count(*) FILTER (WHERE first_found < now() - interval '30 days'),
            count(*) FILTER (WHERE first_found < now() - interval '30 days' AND severity IN ('critical','high'))
        FROM fact_vuln_findings_current
        WHERE last_found >= now() - (%(days)s || ' days')::interval
        GROUP BY site_label, source
        """,
        {"snap": snapshot_date, "days": days_last_seen},
    )


def rollup_asset_metrics(cur, cfg: Dict[str, Any], snapshot_date: dt.date) -> None:
    stale = int(cfg.get("reporting", {}).get("stale_sensor_days", 7))   # legacy stale_sensors column only
    silent_days = sensor_health.days(cfg)
    eos = os_lifecycle.sql_eos("os_version", os_lifecycle.table(cfg.get("reporting", {}).get("os_end_of_support")))
    cur.execute("DELETE FROM daily_asset_metrics WHERE snapshot_date = %s", (snapshot_date,))
    cur.execute(
        f"""
        INSERT INTO daily_asset_metrics
            (snapshot_date, site_label, managed_hosts, stale_sensors, rfm_hosts, unmanaged_assets, external_assets,
             workstations, servers, domain_controllers, unsupported_os, os_ending_soon, external_domains, external_ips,
             silent_sensors, silent_in_use)
        SELECT %(snap)s, s.site_label,
            COALESCE(a.managed, 0), COALESCE(a.stale, 0), COALESCE(a.rfm, 0),
            COALESCE(a.unmanaged, 0), COALESCE(x.ext, 0),
            COALESCE(a.ws, 0), COALESCE(a.srv, 0), COALESCE(a.dc, 0), COALESCE(a.unsup, 0), COALESCE(a.soon, 0),
            COALESCE(x.domains, 0), COALESCE(x.ips, 0), COALESCE(a.silent, 0), COALESCE(a.in_use, 0)
        FROM sites s
        LEFT JOIN (
            SELECT site_label,
                count(*) FILTER (WHERE source = 'falcon') AS managed,
                count(*) FILTER (WHERE source = 'falcon' AND last_seen < now() - (%(stale)s || ' days')::interval) AS stale,
                count(*) FILTER (WHERE source = 'falcon' AND lower(rfm) = 'yes') AS rfm,
                count(*) FILTER (WHERE source = 'falcon_unmanaged') AS unmanaged,
                count(*) FILTER (WHERE source = 'falcon' AND product_type = 'workstation') AS ws,
                count(*) FILTER (WHERE source = 'falcon' AND product_type = 'server') AS srv,
                count(*) FILTER (WHERE source = 'falcon' AND product_type = 'domain_controller') AS dc,
                count(*) FILTER (WHERE source = 'falcon' AND {eos} < %(snap)s::date) AS unsup,
                count(*) FILTER (WHERE source = 'falcon' AND {eos} >= %(snap)s::date
                                   AND {eos} < %(snap)s::date + {os_lifecycle.ENDING_SOON_DAYS}) AS soon,
                count(*) FILTER (WHERE source = 'falcon' AND {sensor_health.not_reporting_sql("h", silent_days)}) AS silent,
                count(*) FILTER (WHERE source = 'falcon' AND {sensor_health.in_use_sql("h")}) AS in_use
            FROM assets h WHERE NOT retired GROUP BY site_label
        ) a ON a.site_label = s.site_label
        LEFT JOIN (
            SELECT site_label, count(*) AS ext,
                   count(*) FILTER (WHERE asset_type = 'Domain') AS domains,
                   count(*) FILTER (WHERE asset_type ILIKE '%%ip') AS ips
            FROM external_assets WHERE NOT retired GROUP BY site_label
        ) x ON x.site_label = s.site_label
        """,
        {"snap": snapshot_date, "stale": stale},
    )


def rollup_alert_metrics(cur, start: dt.date, snapshot_date: dt.date) -> None:
    """new_*/closed_today/median per EVENT day, recomputed for every day in
    [start, snapshot_date] -- counting only the run day itself lost nearly
    a full day of alerts to an early-morning cron run. open_* is point-in-time, so
    only the run day's row gets it; other days keep whatever their own run
    recorded (NULL if none ran -- see db_schema.py)."""
    cur.execute(
        """
        INSERT INTO daily_alert_metrics
            (snapshot_date, site_label, new_critical, new_high, new_medium, new_low,
             open_total, open_crit_high, closed_today, median_hours_to_close)
        SELECT d::date, s.site_label,
            count(*) FILTER (WHERE a.created_at::date = d AND a.severity='critical'),
            count(*) FILTER (WHERE a.created_at::date = d AND a.severity='high'),
            count(*) FILTER (WHERE a.created_at::date = d AND a.severity='medium'),
            count(*) FILTER (WHERE a.created_at::date = d AND a.severity='low'),
            NULL, NULL,
            count(*) FILTER (WHERE a.closed_at::date = d),
            round((percentile_cont(0.5) WITHIN GROUP (
                ORDER BY EXTRACT(EPOCH FROM a.closed_at - a.created_at) / 3600.0
            ) FILTER (WHERE a.closed_at::date = d))::numeric, 2)
        FROM generate_series(%(start)s::date, %(snap)s::date, INTERVAL '1 day') AS d
        CROSS JOIN sites s
        LEFT JOIN security_alerts a ON a.site_label = s.site_label
             AND (a.created_at::date = d::date OR a.closed_at::date = d::date)
        GROUP BY d, s.site_label
        ON CONFLICT (snapshot_date, site_label) DO UPDATE SET
            new_critical = EXCLUDED.new_critical, new_high = EXCLUDED.new_high,
            new_medium = EXCLUDED.new_medium, new_low = EXCLUDED.new_low,
            closed_today = EXCLUDED.closed_today,
            median_hours_to_close = EXCLUDED.median_hours_to_close
        """,
        {"start": start, "snap": snapshot_date},
    )
    cur.execute(
        """
        UPDATE daily_alert_metrics m SET open_total = o.open_total, open_crit_high = o.open_crit_high
        FROM (
            SELECT s.site_label,
                count(*) FILTER (WHERE a.status <> 'closed') AS open_total,
                count(*) FILTER (WHERE a.status <> 'closed' AND a.severity IN ('critical','high')) AS open_crit_high
            FROM sites s LEFT JOIN security_alerts a ON a.site_label = s.site_label
            GROUP BY s.site_label
        ) o
        WHERE m.snapshot_date = %(snap)s AND m.site_label = o.site_label
        """,
        {"snap": snapshot_date},
    )


def rollup_vuln_flow_metrics(cur, start: dt.date, snapshot_date: dt.date) -> None:
    """Vulns opened (first_found) and fixed (last_fixed) per EVENT day, for
    every day in [start, snapshot_date]. This is what "opened vs fixed this
    period" sums -- unlike daily_product_metrics.new_*/fixed_*, which are
    rolling N-day windows (every finding repeats across N snapshots, so
    summing them over a period overcounts ~N times). EXPIRED isn't
    "opened": Spotlight expires huge volumes of short-lived records.

    opened_new_host: findings first found on the day their host was first
    assessed (the host's earliest finding, any state) -- coverage growing,
    not new vulnerabilities. daily_vuln_coverage_metrics counts those hosts."""
    cur.execute("DELETE FROM daily_vuln_flow_metrics WHERE snapshot_date BETWEEN %s AND %s", (start, snapshot_date))
    cur.execute("DELETE FROM daily_vuln_coverage_metrics WHERE snapshot_date BETWEEN %s AND %s", (start, snapshot_date))
    cur.execute(
        """
        CREATE TEMP TABLE host_first ON COMMIT DROP AS
        SELECT source, source_asset_id, min(first_found)::date AS d, max(site_label) AS site_label
        FROM vuln_findings GROUP BY 1, 2
        """
    )
    cur.execute("CREATE INDEX ON host_first (source, source_asset_id)")
    cur.execute(
        """
        INSERT INTO daily_vuln_flow_metrics (snapshot_date, site_label, severity, source, opened, fixed, opened_new_host,
                                             fixed_backlog)
        SELECT d, site_label, severity, source, sum(opened), sum(fixed), sum(opened_new_host), sum(fixed_backlog) FROM (
            SELECT vf.first_found::date AS d, vf.site_label, vf.severity, vf.source, count(*) AS opened, 0 AS fixed,
                   count(*) FILTER (WHERE vf.first_found::date = hf.d) AS opened_new_host, 0 AS fixed_backlog
            FROM vuln_findings vf
            JOIN host_first hf ON hf.source = vf.source AND hf.source_asset_id = vf.source_asset_id
            WHERE vf.state IN ('OPEN','REOPENED','FIXED')
              AND vf.first_found >= %(start)s::date AND vf.first_found < %(snap)s::date + INTERVAL '1 day'
            GROUP BY 1, 2, 3, 4
            UNION ALL
            SELECT last_fixed::date, site_label, severity, source, 0, count(*), 0,
                   count(*) FILTER (WHERE last_fixed - first_found >= interval '30 days')   -- backlog fixes
            FROM vuln_findings
            WHERE state = 'FIXED'
              AND last_fixed >= %(start)s::date AND last_fixed < %(snap)s::date + INTERVAL '1 day'
            GROUP BY 1, 2, 3, 4
        ) x
        GROUP BY 1, 2, 3, 4
        """,
        {"start": start, "snap": snapshot_date},
    )
    cur.execute(
        """
        INSERT INTO daily_vuln_coverage_metrics (snapshot_date, site_label, source, new_hosts)
        SELECT d, site_label, source, count(*) FROM host_first
        WHERE d BETWEEN %(start)s AND %(snap)s GROUP BY 1, 2, 3
        """,
        {"start": start, "snap": snapshot_date},
    )


# ------------------------------------------------------------
#  EXPOSED ASSETS (the trend charts behind the Exposure filter)
# ------------------------------------------------------------
# Findings on exposed hosts only (asset_exposure: Public, Possibly public or published), plus Hadrian's risks as
# Public. Small next to the estate, so both tables are cheap; Internal hosts aren't stored (no filter shows them).
def _exposed(src: str) -> str:
    return f"""
        SELECT f.*, x.tier, x.published FROM {src} f
        JOIN asset_exposure x ON x.aid = f.source_asset_id AND f.source <> 'hadrian'
                             AND (x.tier <> 'Internal' OR x.published)
        UNION ALL
        SELECT f.*, 'Public', FALSE FROM {src} f WHERE f.source = 'hadrian'"""


def rollup_exposure_metrics(cur, start: dt.date, snapshot_date: dt.date, days_last_seen: int) -> None:
    cur.execute("DELETE FROM daily_exposure_metrics WHERE snapshot_date = %s", (snapshot_date,))
    cur.execute(
        f"""
        INSERT INTO daily_exposure_metrics (snapshot_date, site_label, tier, published, severity, open_n,
                                            remote_no_auth, kev, sla_breach)
        SELECT %(snap)s, site_label, tier, published, coalesce(severity, 'unknown'), count(*),
               count(*) FILTER (WHERE is_remote_no_auth), count(*) FILTER (WHERE has_kev),
               count(*) FILTER (WHERE sla_breach)
        FROM ({_exposed('fact_vuln_findings_current')}) e
        WHERE last_found >= now() - (%(days)s || ' days')::interval
        GROUP BY 2, 3, 4, 5
        """,
        {"snap": snapshot_date, "days": days_last_seen},
    )
    # opened / fixed per event day, as rollup_vuln_flow_metrics (same states, same "new host" rule)
    cur.execute("DELETE FROM daily_exposure_flow WHERE snapshot_date BETWEEN %s AND %s", (start, snapshot_date))
    cur.execute(
        f"""
        WITH e AS ({_exposed('vuln_findings')}),
             hf AS (SELECT source, source_asset_id, min(first_found)::date AS d FROM e GROUP BY 1, 2)
        INSERT INTO daily_exposure_flow (snapshot_date, site_label, tier, published, severity, opened, fixed,
                                         opened_new_host)
        SELECT d, site_label, tier, published, sev, sum(opened), sum(fixed), sum(onh) FROM (
            SELECT e.first_found::date AS d, e.site_label, e.tier, e.published,
                   coalesce(e.severity, 'unknown') AS sev, count(*) AS opened, 0 AS fixed,
                   count(*) FILTER (WHERE e.first_found::date = hf.d) AS onh
            FROM e JOIN hf ON hf.source = e.source AND hf.source_asset_id = e.source_asset_id
            WHERE e.state IN ('OPEN','REOPENED','FIXED')
              AND e.first_found >= %(start)s::date AND e.first_found < %(snap)s::date + INTERVAL '1 day'
            GROUP BY 1, 2, 3, 4, 5
            UNION ALL
            SELECT e.last_fixed::date, e.site_label, e.tier, e.published, coalesce(e.severity, 'unknown'),
                   0, count(*), 0
            FROM e WHERE e.state = 'FIXED'
              AND e.last_fixed >= %(start)s::date AND e.last_fixed < %(snap)s::date + INTERVAL '1 day'
            GROUP BY 1, 2, 3, 4, 5
        ) y GROUP BY 1, 2, 3, 4, 5
        """,
        {"start": start, "snap": snapshot_date},
    )


def rollup_identity_metrics(cur, snapshot_date: dt.date) -> None:
    """Long format (metric, value) so new risk-factor types need no schema change."""
    cur.execute("DELETE FROM daily_identity_metrics WHERE snapshot_date = %s", (snapshot_date,))
    cur.execute(
        """
        INSERT INTO daily_identity_metrics (snapshot_date, site_label, metric, value)
        SELECT %(snap)s, site_label, metric, sum(v)::int FROM (
            SELECT site_label, 'risk:' || COALESCE(risk_severity, 'unknown') AS metric, count(*) AS v
            FROM identity_entities WHERE NOT retired GROUP BY 1, 2
          UNION ALL
            SELECT e.site_label, 'factor:' || f.factor_type, count(DISTINCT e.entity_id)
            FROM identity_risk_factors f
            JOIN identity_entities e ON e.source = f.source AND e.entity_id = f.entity_id AND NOT e.retired
            GROUP BY 1, 2
          UNION ALL
            SELECT site_label, 'entra_risky:' || COALESCE(risk_level, 'unknown'), count(*)
            FROM entra_risky_users GROUP BY 1, 2
          UNION ALL
            SELECT site_label, 'mfa_users', count(*) FROM entra_mfa_registration GROUP BY 1
          UNION ALL
            SELECT site_label, 'mfa_registered', count(*) FILTER (WHERE is_mfa_registered)
            FROM entra_mfa_registration GROUP BY 1
        ) x
        GROUP BY site_label, metric
        """,
        {"snap": snapshot_date},
    )
    # The stakeholder categories (identity_categories.py): distinct enabled
    # accounts per category ("cat:<key>") and per group ("catgroup:<group>",
    # so an account in two compromise categories counts once), plus the
    # enabled-account denominators ("total:<key>").
    cur.execute(ic.counts_sql(by_site=True))
    keys = ([f"cat:{c.key}" for c in ic.CATEGORIES] + [f"catgroup:{g}" for g in ic.GROUPS]
            + [f"total:{k}" for k, _ in ic.TOTALS])
    rows = [(snapshot_date, r[0], k, int(v)) for r in cur.fetchall() for k, v in zip(keys, r[1:])]
    if rows:
        from psycopg2.extras import execute_values
        execute_values(cur, "INSERT INTO daily_identity_metrics (snapshot_date, site_label, metric, value) VALUES %s",
                       rows)


def rollup_email_metrics(cur, snapshot_date: dt.date, lookback_days: int = 3) -> None:
    """Per day the event was CREATED (not run day), recomputed over a short
    window because HEC events arrive/settle late."""
    start = snapshot_date - dt.timedelta(days=lookback_days)
    cur.execute("DELETE FROM daily_email_metrics WHERE snapshot_date >= %s", (start,))
    cur.execute(
        """
        INSERT INTO daily_email_metrics (snapshot_date, site_label, event_type, direction, events, high_plus)
        SELECT created_at::date, site_label, COALESCE(event_type, 'unknown'), COALESCE(direction, 'unknown'),
               count(*), count(*) FILTER (WHERE severity IN ('critical','high'))
        FROM email_events
        WHERE created_at::date >= %s AND created_at::date <= %s
        GROUP BY 1, 2, 3, 4
        """,
        (start, snapshot_date),
    )

# ------------------------------------------------------------
#  MAIN
# ------------------------------------------------------------
# Dashboard summary tables. The Grafana vuln panels used to query the
# fact_vuln_findings_current / asset_risk_summary / patch_impact_summary
# views live: KEV/EPSS/SLA computed for every open finding (millions) on
# every panel load, 1-2 minutes per panel. The data only changes once a
# night, so build the small answers here instead. Plain tables rebuilt and
# swapped in, not materialized views: ensure_schema() drops and recreates
# those views (CASCADE) on every script start, which would empty an MV.
# Exposure (asset_exposure, nightly) on each finding, for the dashboards' Exposure filter: Hadrian's external risks
# are Public by definition; a host the collector hasn't classified is Internal.
EXP_JOIN = "LEFT JOIN asset_exposure x ON f.source <> 'hadrian' AND x.aid = f.source_asset_id"
EXP_TIER = "CASE WHEN f.source = 'hadrian' THEN 'Public' ELSE coalesce(x.tier, 'Internal') END"
EXP_PUB = "coalesce(x.published, false)"

DASH_TABLES = {
    # counts by every dimension a vuln stat tile / the overview scorecard filters on
    "dash_vuln_site_summary": (f"""
        SELECT f.site_label, f.source, f.severity, f.has_kev, COALESCE(f.sla_breach, false) AS sla_breach,
               COALESCE(f.is_remote_no_auth, false) AS is_remote_no_auth,
               f.last_found >= now() - interval '30 days' AS seen_30d, {EXP_TIER} AS exp_tier,
               {EXP_PUB} AS exp_published, count(*)::bigint AS n
        FROM fact_vuln_findings_current f {EXP_JOIN} GROUP BY 1, 2, 3, 4, 5, 6, 7, 8, 9""", ["site_label"]),
    # the KEV / "likely next" (EPSS) tables' rows, unaggregated so their queries stay as they were
    "dash_vuln_kev_epss": (f"""
        SELECT f.site_label, f.source_asset_id, f.severity, f.cvss_score, f.product_family, f.is_remote_no_auth,
               f.age_days, f.has_kev, f.kev_cve_id, f.kev_due_date, f.kev_ransomware_use, f.epss_cve_id,
               f.epss_score, f.epss_percentile, {EXP_TIER} AS exp_tier, {EXP_PUB} AS exp_published
        FROM fact_vuln_findings_current f {EXP_JOIN} WHERE f.has_kev OR f.epss_score >= 0.5""", ["site_label"]),
    "dash_asset_risk": (f"""
        SELECT f.*, {EXP_TIER} AS exp_tier, {EXP_PUB} AS exp_published
        FROM asset_risk_summary f {EXP_JOIN}""", ["site_label", "risk_score DESC"]),
    # open findings per host and fix (the remediation that closes them, keyed as patch_impact_summary) by
    # severity, age band and device type (vuln_age.py): the Vulnerability Management age section's fixes list
    # and host list. Every open finding, as dash_vuln_site_summary. Straight from vuln_findings (no KEV/EPSS
    # needed), so it skips the view's per-finding lookups.
    "dash_vuln_age_fix": (f"""
        SELECT f.site_label, f.source, f.source_asset_id, max(f.hostname) AS hostname,
               {vuln_age.sql_device_type('f.source', 'a.product_type', 'f.asset_type')} AS device_type,
               coalesce(f.severity, 'unknown') AS severity, {vuln_age.sql_age_band('f.first_found')} AS age_band,
               {EXP_TIER} AS exp_tier, {EXP_PUB} AS exp_published,
               COALESCE(f.fix_id, 'product:' || f.product_key, f.source_rule_id) AS fix_key, count(*)::bigint AS n,
               round(max(EXTRACT(EPOCH FROM now() - f.first_found) / 86400)::numeric, 1) AS oldest_days
        FROM vuln_findings f {EXP_JOIN}
        LEFT JOIN assets a ON f.source <> 'hadrian' AND a.source = 'falcon' AND a.source_asset_id = f.source_asset_id
        WHERE f.state IN ('OPEN','REOPENED')
        GROUP BY 1, 2, 3, 5, 6, 7, 8, 9, 10""", ["site_label", "fix_key"]),
    # the same per host without the fix: the donut and table. Built from dash_vuln_age_fix (just rebuilt, above)
    # so the fixes list behind a cell always adds up to it.
    "dash_vuln_age": ("""
        SELECT site_label, source, source_asset_id, max(hostname) AS hostname, device_type, severity, age_band,
               exp_tier, exp_published, sum(n)::bigint AS n, max(oldest_days) AS oldest_days
        FROM dash_vuln_age_fix GROUP BY 1, 2, 3, 5, 6, 7, 8, 9""", ["site_label", "source_asset_id"]),
    "dash_patch_impact": ("SELECT * FROM patch_impact_summary", ["priority_score DESC"]),
    # one row: how much of the open CVE-backed estate has a CVSS vector (vendor or NVD)
    "dash_nvd_coverage": ("""
        WITH cve_findings AS (
            SELECT vf.id, vf.cvss_vector FROM vuln_findings vf
            WHERE vf.state IN ('OPEN','REOPENED')
              AND EXISTS (SELECT 1 FROM vuln_finding_cves fc WHERE fc.finding_id = vf.id))
        SELECT count(*) AS "CVE-Backed Open Findings",
               count(*) FILTER (WHERE cvss_vector IS NOT NULL) AS "With CVSS Vector",
               count(*) FILTER (WHERE cvss_vector IS NULL) AS "Missing Vector",
               (SELECT count(*) FROM nvd_cvss_cache WHERE found) AS "NVD: CVEs Found",
               (SELECT count(*) FROM nvd_cvss_cache WHERE NOT found) AS "NVD: Not Yet Scored"
        FROM cve_findings""", []),
}


def rebuild_dashboard_tables(cur) -> None:
    for name, (sql, indexes) in DASH_TABLES.items():
        t0 = dt.datetime.now()
        cur.execute(f"DROP TABLE IF EXISTS {name}_new")
        cur.execute(f"CREATE TABLE {name}_new AS {sql}")
        rows = cur.rowcount
        for i, cols in enumerate(indexes):
            cur.execute(f"CREATE INDEX {name}_new_i{i} ON {name}_new ({cols})")
        kept = remediation_access.drop_view(cur, name)   # a view on the old table blocks DROP TABLE
        cur.execute(f"DROP TABLE IF EXISTS {name}")
        cur.execute(f"ALTER TABLE {name}_new RENAME TO {name}")
        for i in range(len(indexes)):
            cur.execute(f"ALTER INDEX {name}_new_i{i} RENAME TO {name}_i{i}")
        cur.execute(f"ANALYZE {name}")
        remediation_access.recreate_view(cur, name, kept)
        print(f"[rollup] {name}: {rows:,} rows in {(dt.datetime.now() - t0).seconds}s")


def rollup_vuln_age_metrics(cur, snapshot_date: dt.date) -> None:
    """Tonight's dash_vuln_age, summed to site x device type x severity x age band x exposure: the history the
    age table's 7-day trend compares against. Run after rebuild_dashboard_tables(), so both say the same."""
    cur.execute("DELETE FROM daily_vuln_age_metrics WHERE snapshot_date = %s", (snapshot_date,))
    cur.execute(
        """
        INSERT INTO daily_vuln_age_metrics (snapshot_date, site_label, device_type, severity, age_band, exp_tier,
                                            exp_published, n)
        SELECT %s, site_label, device_type, severity, age_band, exp_tier, exp_published, sum(n)
        FROM dash_vuln_age GROUP BY 2, 3, 4, 5, 6, 7
        """,
        (snapshot_date,),
    )


def main():
    parser = argparse.ArgumentParser(description="Roll up vuln_findings into daily snapshot tables")
    parser.add_argument("--config", default="config.yaml")
    parser.add_argument("--new-window-days", type=int, default=7, help="new_*/fixed_* window in days")
    parser.add_argument("--flow-lookback-days", type=int, default=14,
                        help="per-event-day tables (vuln flow, mttr, alerts, email) are recomputed this many "
                             "days back every run, so late-arriving events land on their own day")
    parser.add_argument("--backfill-days", type=int,
                        help="one-off: recompute the per-event-day tables this far back instead (bounded by "
                             "source retention -- FIXED findings 180d, alerts/email 365d)")
    parser.add_argument("--dry-run", action="store_true", help="Print computed rollup without writing")
    parser.add_argument("--dashboard-tables-only", action="store_true",
                        help="only rebuild the Grafana summary tables (dash_*), e.g. after a manual collector run")
    args = parser.parse_args()

    cfg = config_mod.load_config(args.config)
    db_schema.ensure_schema(cfg)
    days_last_seen = cfg.get("reporting", {}).get("days_last_seen", 30)
    snapshot_date = dt.date.today()
    flow_start = snapshot_date - dt.timedelta(days=args.backfill_days or args.flow_lookback_days)

    conn = pg_connect(cfg)
    if args.dashboard_tables_only:
        cur = conn.cursor()
        rebuild_dashboard_tables(cur)
        rollup_vuln_age_metrics(cur, snapshot_date)   # today's age row, so it matches the rebuilt table
        conn.commit()
        conn.close()
        return
    if not args.dry_run:
        # Collectors rewrite every open finding each run, which clears the
        # visibility map -- so until vacuumed, the covering indexes the
        # rollups/reports rely on can't do index-only scans. Vacuum here
        # rather than waiting for autovacuum to get round to a ~20 GB table.
        conn.autocommit = True
        t0 = dt.datetime.now()
        conn.cursor().execute("VACUUM (ANALYZE) vuln_findings")
        print(f"[rollup] vacuum analyze vuln_findings: {(dt.datetime.now() - t0).seconds}s")
        conn.autocommit = False
    cur = conn.cursor()

    site_data = rollup_site_metrics(cur, cfg, snapshot_date, days_last_seen)
    sla_rows = rollup_sla_metrics(cur, days_last_seen)
    product_rows = rollup_product_metrics(cur, days_last_seen, args.new_window_days)
    kev_data = rollup_kev_metrics(cur, cfg, days_last_seen)
    epss_data = rollup_epss_metrics(cur, cfg, days_last_seen)
    mttr_rows = rollup_mttr_metrics(cur, flow_start, snapshot_date)

    if args.dry_run:
        print(f"[rollup] DRY RUN for {snapshot_date}")
        print(f"[rollup] site_metrics: {site_data}")
        print(f"[rollup] sla_metrics ({len(sla_rows)} rows): {sla_rows}")
        print(f"[rollup] product_metrics ({len(product_rows)} rows, showing up to 10): {product_rows[:10]}")
        print(f"[rollup] kev_metrics: {kev_data}")
        print(f"[rollup] epss_metrics: {epss_data}")
        print(f"[rollup] mttr_metrics ({len(mttr_rows)} rows): {mttr_rows}")
        conn.close()
        return

    write_site_metrics(cur, snapshot_date, site_data)
    write_sla_metrics(cur, snapshot_date, sla_rows)
    write_product_metrics(cur, snapshot_date, product_rows)
    write_kev_metrics(cur, snapshot_date, kev_data)
    write_epss_metrics(cur, snapshot_date, epss_data)
    write_mttr_metrics(cur, flow_start, snapshot_date, mttr_rows)
    rollup_vuln_flow_metrics(cur, flow_start, snapshot_date)
    rollup_exposure_metrics(cur, flow_start, snapshot_date, days_last_seen)

    rollup_source_metrics(cur, snapshot_date, days_last_seen)
    rollup_asset_metrics(cur, cfg, snapshot_date)
    rollup_alert_metrics(cur, flow_start, snapshot_date)
    rollup_identity_metrics(cur, snapshot_date)
    rollup_email_metrics(cur, snapshot_date, (snapshot_date - flow_start).days)
    conn.commit()   # snapshots are safe before the slower dashboard tables

    rebuild_dashboard_tables(cur)
    rollup_vuln_age_metrics(cur, snapshot_date)
    conn.commit()
    conn.close()
    print(f"[rollup] Wrote vuln snapshots (daily_site/sla/product/kev/epss/mttr, "
          f"{len(product_rows)} product rows, {len(mttr_rows)} mttr rows) and "
          f"daily_source/asset/alert/identity/email metrics for {snapshot_date}; "
          f"per-event-day tables (vuln flow, mttr, alerts, email) recomputed from {flow_start}.")


if __name__ == "__main__":
    main()
