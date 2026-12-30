#!/usr/bin/env python3
"""
Idempotent schema for everything the collectors and rollups write:

  core          sites, collector_runs, sla_policy
  vulns         vuln_findings (+cves), cisa_kev, epss_scores, nvd_cvss_cache
  assets        assets (Falcon managed/unmanaged), external_assets (Hadrian)
  detections    security_alerts (Falcon)
  identity      identity_entities, identity_risk_factors (Falcon IdP),
                entra_risky_users, entra_risk_detections, entra_mfa_registration
  email         email_events (Check Point HEC), dmarc_daily (parsedmarc)
  azure         azure_log_metrics (Log Analytics KQL rollups)
  daily_*       snapshot tables written by rollup_daily_metrics.py
  views         fact_vuln_findings_current, asset_risk_summary,
                patch_impact_summary, dim_site, dim_product, ...

Every per-entity table carries site_label / site_tag / site_matched_by so
the dashboard filters uniformly, and so per-site row-level security can be
layered on later without reshaping anything.

Safe to run repeatedly; existing (Tenable-era) databases are migrated in
place by the ALTER ... ADD COLUMN IF NOT EXISTS statements below.
"""
from typing import Any, Dict

import cvss
import remediation_access
from db import pg_connect

DDL_STATEMENTS = [
    # SLA policy: single source of truth for the remediation-window CASE
    # logic that used to be hardcoded (identically, and separately) in this
    # file's views AND rollup_daily_metrics.py's queries. Synced from
    # config.yaml's reporting.sla_days by sync_sla_policy() below every
    # time ensure_schema() runs -- changing it only affects queries run
    # from that point on, not past daily_sla_metrics/daily_mttr_metrics rows.
    """
    CREATE TABLE IF NOT EXISTS sla_policy (
        severity        TEXT PRIMARY KEY,
        threshold_days  INTEGER NOT NULL,
        updated_at      TIMESTAMPTZ NOT NULL DEFAULT now()
    );
    """,
    # Legacy snapshot tables (previously created by tenable_trend_collector.py
    # and fill_daily_product_metrics.py, now superseded by rollup_daily_metrics.py
    # but kept with their existing shape/types so old Power BI reports don't break).
    """
    CREATE TABLE IF NOT EXISTS daily_site_metrics (
        snapshot_date TEXT NOT NULL,
        site_label    TEXT NOT NULL,
        site_tag      TEXT NOT NULL,
        crit          INTEGER NOT NULL,
        high          INTEGER NOT NULL,
        medium        INTEGER NOT NULL,
        low           INTEGER NOT NULL,
        total         INTEGER NOT NULL,
        remote_crit   INTEGER NOT NULL,
        remote_high   INTEGER NOT NULL,
        assets        INTEGER NOT NULL,
        PRIMARY KEY (snapshot_date, site_label)
    );
    """,
    """
    CREATE TABLE IF NOT EXISTS daily_sla_metrics (
        snapshot_date           TEXT NOT NULL,
        site_label              TEXT NOT NULL,
        site_tag                TEXT NOT NULL,
        risk                    TEXT NOT NULL,
        total_vulns             INTEGER NOT NULL,
        sla_breaches            INTEGER NOT NULL,
        remote_no_auth_vulns    INTEGER NOT NULL,
        remote_no_auth_breaches INTEGER NOT NULL,
        PRIMARY KEY (snapshot_date, site_label, risk)
    );
    """,
    """
    CREATE TABLE IF NOT EXISTS daily_product_metrics (
        snapshot_date date NOT NULL,
        site_label text NOT NULL,
        site_tag text,
        product text NOT NULL,
        open_crit integer NOT NULL DEFAULT 0,
        open_high integer NOT NULL DEFAULT 0,
        open_medium integer NOT NULL DEFAULT 0,
        open_low integer NOT NULL DEFAULT 0,
        open_total integer NOT NULL DEFAULT 0,
        new_crit integer NOT NULL DEFAULT 0,
        new_high integer NOT NULL DEFAULT 0,
        new_medium integer NOT NULL DEFAULT 0,
        new_low integer NOT NULL DEFAULT 0,
        new_total integer NOT NULL DEFAULT 0,
        fixed_crit integer NOT NULL DEFAULT 0,
        fixed_high integer NOT NULL DEFAULT 0,
        fixed_medium integer NOT NULL DEFAULT 0,
        fixed_low integer NOT NULL DEFAULT 0,
        fixed_total integer NOT NULL DEFAULT 0,
        vendor text,
        product_family text,
        PRIMARY KEY (snapshot_date, site_label, product)
    );
    """,
    """
    CREATE TABLE IF NOT EXISTS vuln_findings (
        id                   BIGSERIAL PRIMARY KEY,
        source               TEXT NOT NULL,
        source_asset_id      TEXT NOT NULL,
        source_rule_id       TEXT NOT NULL,
        port                 INTEGER NOT NULL DEFAULT 0,
        protocol             TEXT NOT NULL DEFAULT '',

        state                TEXT NOT NULL,
        severity             TEXT NOT NULL,
        cvss_score           NUMERIC(3,1),
        cvss_vector          TEXT,

        title                TEXT,
        plugin_family        TEXT,
        synopsis             TEXT,
        solution             TEXT,

        is_remote_no_auth    BOOLEAN NOT NULL DEFAULT FALSE,
        exploit_available    BOOLEAN,
        exploited_by_malware BOOLEAN,
        has_patch            BOOLEAN,
        patch_published      TIMESTAMPTZ,

        product_key          TEXT,
        product_vendor       TEXT,
        product_family       TEXT,

        site_label           TEXT NOT NULL,
        site_tag             TEXT,
        asset_type           TEXT,
        hostname             TEXT,

        first_found          TIMESTAMPTZ NOT NULL,
        last_found            TIMESTAMPTZ NOT NULL,
        last_fixed             TIMESTAMPTZ,

        unified_asset_id       BIGINT,
        last_seen_in_export    TIMESTAMPTZ NOT NULL DEFAULT now(),
        created_at              TIMESTAMPTZ NOT NULL DEFAULT now(),
        updated_at              TIMESTAMPTZ NOT NULL DEFAULT now(),

        CONSTRAINT uq_vuln_findings_natural_key
            UNIQUE (source, source_asset_id, source_rule_id, port, protocol)
    );
    """,
    # --- v2 migration of the Tenable-era vuln_findings table -------------
    "ALTER TABLE vuln_findings ADD COLUMN IF NOT EXISTS site_matched_by TEXT;",
    "ALTER TABLE vuln_findings ADD COLUMN IF NOT EXISTS fix_id TEXT;",
    "ALTER TABLE vuln_findings ADD COLUMN IF NOT EXISTS fix_title TEXT;",
    "ALTER TABLE vuln_findings ADD COLUMN IF NOT EXISTS vendor_priority TEXT;",
    # One description per CVE (findings_store.FindingsWriter fills it from
    # NormalizedFinding.cve_description). Spotlight used to repeat the ~1.9 KB
    # text on every finding -- most of vuln_findings' size at 4.5M rows.
    """
    CREATE TABLE IF NOT EXISTS cve_descriptions (
        cve_id       TEXT PRIMARY KEY,
        description  TEXT,
        updated_at   TIMESTAMPTZ NOT NULL DEFAULT now()
    );
    """,
    # Hadrian riskType (Potential | Verified | UnpatchedTechnology |
    # InfectedDevice): separates confirmed external risks from unverified
    # "potential" ones. NULL for sources without the concept.
    "ALTER TABLE vuln_findings ADD COLUMN IF NOT EXISTS risk_type TEXT;",
    # Reopens: FindingsWriter adds one each time a finding comes back open after being fixed, or the vendor
    # flips it to Reopened, and stamps when. A finding first collected as REOPENED starts at 1 (the vendor has
    # reopened it at least once; when isn't known). Hadrian's open rows already REOPENED get that 1 here, once.
    "ALTER TABLE vuln_findings ADD COLUMN IF NOT EXISTS times_reopened INTEGER NOT NULL DEFAULT 0;",
    "ALTER TABLE vuln_findings ADD COLUMN IF NOT EXISTS last_reopened TIMESTAMPTZ;",
    "UPDATE vuln_findings SET times_reopened = 1 WHERE source = 'hadrian' AND state = 'REOPENED' AND times_reopened = 0;",
    "CREATE INDEX IF NOT EXISTS idx_vuln_findings_source_state ON vuln_findings (source, state);",
    "CREATE INDEX IF NOT EXISTS idx_vuln_findings_fix ON vuln_findings (source, fix_id) WHERE state IN ('OPEN','REOPENED');",
    # --- core ------------------------------------------------------------
    # Sites come from config.yaml (sync_sites below), not from whatever
    # labels happen to appear in data, so a site with zero findings still
    # shows in the $site picker -- and so a future per-site RLS policy has
    # one authoritative table to reference.
    """
    CREATE TABLE IF NOT EXISTS sites (
        site_tag    TEXT PRIMARY KEY,
        site_label  TEXT NOT NULL UNIQUE,
        contacts    TEXT[],
        synced_at   TIMESTAMPTZ NOT NULL DEFAULT now()
    );
    """,
    """
    CREATE TABLE IF NOT EXISTS collector_runs (
        id           BIGSERIAL PRIMARY KEY,
        collector    TEXT NOT NULL,
        started_at   TIMESTAMPTZ NOT NULL,
        finished_at  TIMESTAMPTZ,
        status       TEXT NOT NULL,            -- running | ok | partial | error
        stats        JSONB,
        error        TEXT
    );
    """,
    "CREATE INDEX IF NOT EXISTS idx_collector_runs_c ON collector_runs (collector, started_at DESC);",
    # --- assets ----------------------------------------------------------
    """
    CREATE TABLE IF NOT EXISTS assets (
        source             TEXT NOT NULL,      -- falcon | falcon_unmanaged
        source_asset_id    TEXT NOT NULL,
        hostname           TEXT,
        domain             TEXT,
        ous                TEXT[],
        ad_site            TEXT,
        platform           TEXT,
        os_version         TEXT,
        product_type       TEXT,
        managed            BOOLEAN NOT NULL DEFAULT TRUE,
        internet_exposure  TEXT,
        sensor_version     TEXT,
        rfm                TEXT,
        containment        TEXT,
        prevention_policy  TEXT,
        ips                TEXT[],
        external_ip        TEXT,
        groups             TEXT[],
        tags               TEXT[],
        first_seen         TIMESTAMPTZ,
        last_seen          TIMESTAMPTZ,
        site_label         TEXT NOT NULL,
        site_tag           TEXT,
        site_matched_by    TEXT,
        retired            BOOLEAN NOT NULL DEFAULT FALSE,
        collected_at       TIMESTAMPTZ NOT NULL DEFAULT now(),
        PRIMARY KEY (source, source_asset_id)
    );
    """,
    "CREATE INDEX IF NOT EXISTS idx_assets_site ON assets (site_label) WHERE NOT retired;",
    # Discover detail for telling real unsensored machines from noise (see
    # collectors/falcon_hosts.py classify_unmanaged). mac_addresses is also
    # filled for managed hosts (primary MAC) so an unmanaged record sharing a
    # managed host's MAC can be recognised as that host's secondary IP.
    "ALTER TABLE assets ADD COLUMN IF NOT EXISTS mac_addresses TEXT[];",
    # managed hosts: reboot / patch level / model / last user (servers dashboard)
    "ALTER TABLE assets ADD COLUMN IF NOT EXISTS last_reboot TIMESTAMPTZ;",
    "ALTER TABLE assets ADD COLUMN IF NOT EXISTS kernel_version TEXT;",     # Windows: 10.0.<build>.<UBR>
    "ALTER TABLE assets ADD COLUMN IF NOT EXISTS model TEXT;",              # system_product_name
    "ALTER TABLE assets ADD COLUMN IF NOT EXISTS last_login_user TEXT;",
    # --- patch status + server load (falcon_patches) ----------------------
    # Spotlight's installed-patches view, one row per managed host: the
    # console's "Last patch confirmed date", pending/active counts, reboot needed.
    """
    CREATE TABLE IF NOT EXISTS host_patch_status (
        aid                  TEXT PRIMARY KEY,
        hostname             TEXT,
        device_type          TEXT,
        reboot_required      BOOLEAN,
        active_patches       INTEGER,
        pending_patches      INTEGER,
        last_patch_confirmed TIMESTAMPTZ,
        installed_patches    JSONB,               -- [{id, status}]
        collected_at         TIMESTAMPTZ NOT NULL DEFAULT now()
    );
    """,
    # --- programme impact (impact.py) -------------------------------------
    """
    CREATE TABLE IF NOT EXISTS daily_impact_metrics (
        snapshot_date  DATE NOT NULL,
        site_label     TEXT NOT NULL,
        metric         TEXT NOT NULL,          -- impact.METRICS keys; rates derived at display
        value          BIGINT NOT NULL,
        PRIMARY KEY (snapshot_date, site_label, metric)
    );
    """,
    """
    CREATE TABLE IF NOT EXISTS patch_cohort_metrics (
        cohort        DATE NOT NULL,           -- Patch Tuesday (US date)
        site_label    TEXT NOT NULL,
        findings      INTEGER NOT NULL,
        hosts         INTEGER NOT NULL,
        closed_7      INTEGER,                 -- NULL until that many days have passed
        closed_14     INTEGER,
        closed_30     INTEGER,
        closed_60     INTEGER,
        closed_now    INTEGER NOT NULL,
        expired       INTEGER NOT NULL,        -- host gone from Spotlight: neither fixed nor open
        days_elapsed  INTEGER NOT NULL,
        computed_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
        PRIMARY KEY (cohort, site_label)
    );
    """,
    # The findings still open at day 60, per host, for cohorts at least 60 days old: whether the tail
    # is a few problem machines or spread across the fleet. EXPIRED findings are left out, as in the
    # cohort percentages, so per cohort and site: sum(open_at_60) = findings - expired - closed_60.
    """
    CREATE TABLE IF NOT EXISTS patch_cohort_stuck (
        cohort           DATE NOT NULL,
        source_asset_id  TEXT NOT NULL,
        site_label       TEXT NOT NULL,
        findings         INTEGER NOT NULL,     -- this host's cohort findings (EXPIRED left out)
        open_at_60       INTEGER NOT NULL,     -- ...not fixed within 60 days
        open_now         INTEGER NOT NULL,     -- ...still open today
        computed_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
        PRIMARY KEY (cohort, source_asset_id)
    );
    """,
    """
    CREATE TABLE IF NOT EXISTS impact_actions (
        row_no      INTEGER PRIMARY KEY,       -- row in the workbook
        found       DATE,
        what        TEXT NOT NULL,
        source      TEXT,
        site_label  TEXT,
        severity    TEXT,
        action      TEXT,
        owner_team  TEXT,
        status      TEXT,
        closed      DATE,
        ticket_ref  TEXT,
        notes       TEXT,
        loaded_at   TIMESTAMPTZ NOT NULL DEFAULT now()
    );
    """,
    # Evidence for "Done", and the approver / reason / review date for "Accepted risk"
    # (impact_spec.OUTCOME_SQL). Older workbooks without these columns load as NULLs.
    """
    ALTER TABLE impact_actions
        ADD COLUMN IF NOT EXISTS evidence      TEXT,
        ADD COLUMN IF NOT EXISTS approved_by   TEXT,
        ADD COLUMN IF NOT EXISTS accept_reason TEXT,
        ADD COLUMN IF NOT EXISTS review_date   DATE;
    """,
    # Discover system insights for servers: disk, CPU, memory, roles.
    """
    CREATE TABLE IF NOT EXISTS host_insights (
        aid                 TEXT PRIMARY KEY,
        disk_used_pct       NUMERIC,
        disk_total_gb       NUMERIC,
        disk_free_gb        NUMERIC,
        cpu_avg_pct         NUMERIC,
        cpu_max_pct         NUMERIC,
        mem_avg_pct         NUMERIC,
        mem_max_pct         NUMERIC,
        mem_total_mb        NUMERIC,
        asset_roles         TEXT[],               -- Falcon's computed roles (web, database, backup, ...)
        criticality         TEXT,
        os_is_eol           BOOLEAN,
        internet_exposure   TEXT,
        encryption_status   TEXT,
        form_factor         TEXT,                 -- Virtual machine | Desktop | ...
        collected_at        TIMESTAMPTZ NOT NULL DEFAULT now()
    );
    """,
    "ALTER TABLE assets ADD COLUMN IF NOT EXISTS mac_vendor TEXT;",
    "ALTER TABLE assets ADD COLUMN IF NOT EXISTS data_providers TEXT[];",
    "ALTER TABLE assets ADD COLUMN IF NOT EXISTS ad_uac INTEGER;",
    "ALTER TABLE assets ADD COLUMN IF NOT EXISTS ad_enabled BOOLEAN;",
    "ALTER TABLE assets ADD COLUMN IF NOT EXISTS ad_created TIMESTAMPTZ;",
    "ALTER TABLE assets ADD COLUMN IF NOT EXISTS description TEXT;",
    "ALTER TABLE assets ADD COLUMN IF NOT EXISTS discovery_class TEXT;",
    "ALTER TABLE assets ADD COLUMN IF NOT EXISTS managed_twin TEXT;",
    # --- LogicMonitor device inventory + patch schedule (collectors/logicmonitor.py)
    # patch_* come from the SCCM update group pushed into LogicMonitor custom
    # properties; window/deadline are that group's CURRENT deployment only.
    """
    CREATE TABLE IF NOT EXISTS lm_devices (
        device_id          BIGINT PRIMARY KEY,
        display_name       TEXT,
        hostname           TEXT,
        host_key           TEXT,              -- short lower-case name; joins assets
        domain             TEXT,
        ips                TEXT[],
        device_type        INTEGER,           -- LogicMonitor deviceType (0 = collector-monitored)
        host_status        TEXT,
        os                 TEXT,
        model              TEXT,
        categories         TEXT[],
        properties         JSONB,             -- only keep_properties; never credentials
        patch_group        TEXT,
        patch_tier         SMALLINT,
        patch_subgroup     TEXT,
        patch_window_start TIMESTAMPTZ,
        patch_deadline     TIMESTAMPTZ,
        created_on         TIMESTAMPTZ,
        last_data_at       TIMESTAMPTZ,
        site_label         TEXT NOT NULL,
        site_tag           TEXT,
        site_matched_by    TEXT,
        retired            BOOLEAN NOT NULL DEFAULT FALSE,
        collected_at       TIMESTAMPTZ NOT NULL DEFAULT now()
    );
    """,
    "CREATE INDEX IF NOT EXISTS idx_lm_devices_host_key ON lm_devices (host_key) WHERE NOT retired;",
    "ALTER TABLE lm_devices ADD COLUMN IF NOT EXISTS team TEXT;",   # team_property, "A, B" when several
    # One row per current LogicMonitor device with its patch schedule and the
    # matching managed Falcon host (if any) -- same short-name join as the collector.
    """
    CREATE OR REPLACE VIEW lm_device_patch AS
    SELECT l.device_id, l.display_name, l.host_key, l.site_label, l.os, l.device_type,
           l.patch_group, l.patch_tier, l.patch_subgroup, l.patch_window_start, l.patch_deadline,
           (l.patch_group IS NOT NULL) AS in_patch_group,
           a.source_asset_id AS falcon_aid, a.last_seen AS falcon_last_seen,
           a.product_type AS falcon_product_type, a.kernel_version AS falcon_kernel_version
    FROM lm_devices l
    LEFT JOIN LATERAL (
        SELECT * FROM assets a
        WHERE a.source = 'falcon' AND NOT a.retired AND l.host_key IS NOT NULL
          AND lower(split_part(a.hostname, '.', 1)) = l.host_key
        ORDER BY a.last_seen DESC NULLS LAST LIMIT 1
    ) a ON TRUE
    WHERE NOT l.retired;
    """,
    # Server patch compliance against the SCCM schedule (patch compliance dashboard).
    # One row per active Falcon server (sensor seen in 7 days). The schedule comes from
    # LogicMonitor (same short-hostname join and duplicate rule as tools/falcon_tag_sync.py:
    # the entry with an SCCM group wins, teams are combined). "Patched" = Falcon confirmed
    # a patch on or after the group's current window start. ASSUMED thresholds (no policy
    # yet): a window that started 45+ days ago is a stale deployment, not this month's;
    # with no current window, 35 days since the last confirmed patch = a missed monthly cycle.
    "DROP VIEW IF EXISTS server_patch_compliance;",
    """
    CREATE VIEW server_patch_compliance AS
    WITH srv AS (
        SELECT a.source_asset_id AS aid, a.hostname, a.site_label, a.os_version, a.product_type,
               a.last_reboot, lower(split_part(a.hostname, '.', 1)) AS host_key
        FROM assets a
        WHERE a.source = 'falcon' AND NOT a.retired AND a.product_type IN ('server', 'domain_controller')
          AND a.last_seen > now() - interval '7 days'
    ), lm AS (
        SELECT host_key,
               (array_agg(patch_group ORDER BY patch_group IS NULL, patch_window_start DESC NULLS LAST))[1] AS patch_group,
               (array_agg(patch_tier ORDER BY patch_group IS NULL, patch_window_start DESC NULLS LAST))[1] AS patch_tier,
               (array_agg(patch_subgroup ORDER BY patch_group IS NULL, patch_window_start DESC NULLS LAST))[1] AS patch_subgroup,
               (array_agg(patch_window_start ORDER BY patch_group IS NULL, patch_window_start DESC NULLS LAST))[1] AS window_start,
               (array_agg(patch_deadline ORDER BY patch_group IS NULL, patch_window_start DESC NULLS LAST))[1] AS deadline,
               (SELECT string_agg(DISTINCT trim(t), ', ' ORDER BY trim(t))
                FROM unnest(string_to_array(string_agg(team, ','), ',')) t WHERE trim(t) <> '') AS team
        FROM lm_devices WHERE NOT retired AND host_key IS NOT NULL
        GROUP BY host_key
    ), base AS (
        SELECT s.*, (lm.host_key IS NOT NULL) AS in_lm, coalesce(lm.team, '(no team)') AS team,
               lm.patch_group, lm.patch_tier, lm.patch_subgroup, lm.window_start, lm.deadline,
               CASE WHEN lm.patch_tier IS NOT NULL
                    THEN 'Tier ' || lm.patch_tier || coalesce(' / Group ' || lm.patch_subgroup, '')
                    ELSE lm.patch_group END AS schedule,
               p.last_patch_confirmed, p.reboot_required, p.pending_patches,
               floor(EXTRACT(EPOCH FROM now() - p.last_patch_confirmed) / 86400)::int AS days_since_patched,
               floor(EXTRACT(EPOCH FROM now() - s.last_reboot) / 86400)::int AS days_up,
               CASE WHEN lm.host_key IS NULL THEN 'Not in LogicMonitor'
                    WHEN lm.patch_group IS NULL THEN 'No patch group'
                    WHEN lm.window_start IS NULL OR lm.deadline IS NULL THEN 'Group has no dates'
                    WHEN lm.window_start < now() - interval '45 days' THEN 'Stale deployment'
                    WHEN now() < lm.window_start THEN 'Window not started'
                    WHEN now() <= lm.deadline THEN 'In window'
                    ELSE 'Past deadline' END AS schedule_state
        FROM srv s
        LEFT JOIN lm ON lm.host_key = s.host_key
        LEFT JOIN host_patch_status p ON p.aid = s.aid
    )
    SELECT b.*,
           CASE WHEN b.last_patch_confirmed IS NULL THEN 'No patch data'
                WHEN b.schedule_state IN ('In window', 'Past deadline') THEN
                     CASE WHEN b.last_patch_confirmed >= b.window_start AND coalesce(b.reboot_required, FALSE)
                               AND b.schedule_state = 'In window' THEN 'Patched, reboot pending (in window)'
                          WHEN b.last_patch_confirmed >= b.window_start AND coalesce(b.reboot_required, FALSE)
                               THEN 'Patched, reboot pending'
                          WHEN b.last_patch_confirmed >= b.window_start THEN 'Patched this cycle'
                          WHEN b.schedule_state = 'In window' THEN 'Not patched yet (in window)'
                          ELSE 'Overdue: past deadline' END
                WHEN b.last_patch_confirmed >= now() - interval '35 days' THEN 'Patched within 35 days'
                ELSE 'Behind: 35+ days' END AS status
    FROM base b;
    """,
    # status -> sort order and whether it counts as on track / judged at all
    """
    CREATE OR REPLACE VIEW server_patch_compliance_status AS
    SELECT * FROM (VALUES
        ('Overdue: past deadline',      1, FALSE, TRUE),
        ('Behind: 35+ days',            2, FALSE, TRUE),
        ('Patched, reboot pending',     3, FALSE, TRUE),
        ('Patched, reboot pending (in window)', 4, NULL, FALSE),
        ('Not patched yet (in window)', 4, NULL,  FALSE),
        ('No patch data',               5, NULL,  FALSE),
        ('Patched this cycle',          6, TRUE,  TRUE),
        ('Patched within 35 days',      7, TRUE,  TRUE)
    ) v(status, sort_order, on_track, judged);
    """,
    """
    CREATE TABLE IF NOT EXISTS external_assets (
        source           TEXT NOT NULL,
        asset_id         TEXT NOT NULL,
        name             TEXT,
        asset_type       TEXT,
        ips              TEXT[],
        ports            TEXT[],
        technologies     TEXT[],
        first_seen       TIMESTAMPTZ,
        last_seen        TIMESTAMPTZ,
        site_label       TEXT NOT NULL,
        site_tag         TEXT,
        site_matched_by  TEXT,
        retired          BOOLEAN NOT NULL DEFAULT FALSE,
        collected_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
        PRIMARY KEY (source, asset_id)
    );
    """,
    # --- detections ------------------------------------------------------
    """
    CREATE TABLE IF NOT EXISTS security_alerts (
        source           TEXT NOT NULL,
        alert_id         TEXT NOT NULL,
        created_at       TIMESTAMPTZ,
        updated_at       TIMESTAMPTZ,
        closed_at        TIMESTAMPTZ,
        severity         TEXT NOT NULL,       -- critical | high | medium | low | info
        severity_score   INTEGER,
        status           TEXT,                -- new | in_progress | closed
        disposition      TEXT,                -- raw vendor verdict: new | in_progress | reopened |
                                               -- closed | true_positive | false_positive | ignored
        name             TEXT,
        tactic           TEXT,
        technique        TEXT,
        product          TEXT,                -- epp | idp | ...
        hostname         TEXT,
        user_name        TEXT,
        source_asset_id  TEXT,
        site_label       TEXT NOT NULL,
        site_tag         TEXT,
        site_matched_by  TEXT,
        link             TEXT,
        PRIMARY KEY (source, alert_id)
    );
    """,
    "ALTER TABLE security_alerts ADD COLUMN IF NOT EXISTS disposition TEXT;",
    "CREATE INDEX IF NOT EXISTS idx_alerts_created ON security_alerts (created_at);",
    "CREATE INDEX IF NOT EXISTS idx_alerts_disposition ON security_alerts (source, disposition);",
    "ALTER TABLE security_alerts ADD COLUMN IF NOT EXISTS alert_type TEXT;",    # ods, ...
    "ALTER TABLE security_alerts ADD COLUMN IF NOT EXISTS scan_id TEXT;",       # ODS scan behind the detection
    "ALTER TABLE security_alerts ADD COLUMN IF NOT EXISTS file_name TEXT;",
    "ALTER TABLE security_alerts ADD COLUMN IF NOT EXISTS file_path TEXT;",
    "ALTER TABLE security_alerts ADD COLUMN IF NOT EXISTS quarantined BOOLEAN;",
    "CREATE INDEX IF NOT EXISTS idx_alerts_scan ON security_alerts (scan_id) WHERE scan_id IS NOT NULL;",
    # --- removable media (falcon_usb) ------------------------------------
    # Files written to USB/removable drives, rolled up per day x PC x user x
    # device x top folder x category (usb_categories.py). A day is replaced
    # whole on every pull, so the rows for a day are always one search's worth.
    """
    CREATE TABLE IF NOT EXISTS usb_file_writes_daily (
        day              DATE NOT NULL,
        aid              TEXT NOT NULL,
        user_key         TEXT NOT NULL,       -- lower(user_name); '' = no user (system/service writes)
        device_serial    TEXT NOT NULL,       -- '' when Falcon couldn't name the device
        folder           TEXT NOT NULL,       -- top two folders on the drive
        category         TEXT NOT NULL,       -- documents | data | email | clinical | archives | ...
        user_name        TEXT,
        display_name     TEXT,                -- from Falcon's user identity lookup
        title            TEXT,
        department       TEXT,
        hostname         TEXT,
        device_make      TEXT,
        device_model     TEXT,
        connection_type  TEXT,                -- USB | Storage spaces | PCIe
        platform         TEXT,
        files            INTEGER NOT NULL,
        bytes            BIGINT NOT NULL,
        first_write      TIMESTAMPTZ,
        last_write       TIMESTAMPTZ,
        sample_files     TEXT[],              -- largest file names in the group
        file_types       TEXT[],              -- distinct extensions
        site_label       TEXT NOT NULL,
        site_tag         TEXT,
        site_matched_by  TEXT,
        collected_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
        PRIMARY KEY (day, aid, user_key, device_serial, folder, category)
    );
    """,
    "CREATE INDEX IF NOT EXISTS idx_usb_writes_site_day ON usb_file_writes_daily (site_label, day);",
    # On-demand scans Falcon runs when a USB drive is plugged in (ODS initiated_from = auto_usb)
    """
    CREATE TABLE IF NOT EXISTS usb_scans (
        scan_id           TEXT PRIMARY KEY,
        aid               TEXT,
        hostname          TEXT,
        created_on        TIMESTAMPTZ,
        completed_on      TIMESTAMPTZ,
        last_updated      TIMESTAMPTZ,
        status            TEXT,               -- completed | incomplete (drive removed mid-scan) | running ...
        drives            TEXT[],
        files_traversed   INTEGER,
        files_scanned     INTEGER,
        files_malicious   INTEGER,
        files_quarantined INTEGER,
        site_label        TEXT NOT NULL,
        site_tag          TEXT,
        site_matched_by   TEXT,
        collected_at      TIMESTAMPTZ NOT NULL DEFAULT now()
    );
    """,
    "CREATE INDEX IF NOT EXISTS idx_usb_scans_site_created ON usb_scans (site_label, created_on);",
    # USB devices Device Control stopped (collectors/falcon_usb.py, usb_blocks.cql)
    """
    CREATE TABLE IF NOT EXISTS usb_blocks_daily (
        day              DATE NOT NULL,
        aid              TEXT NOT NULL,
        user_key         TEXT NOT NULL,       -- lower(user_name); '' when the event has no user
        device_id        TEXT NOT NULL,       -- serial, else VID_xxxx&PID_yyyy, else ''
        outcome          TEXT NOT NULL,       -- blocked (enforced) | violation (broke policy; monitor-only "would block")
        user_name        TEXT,
        display_name     TEXT,                -- from Falcon's user identity lookup
        title            TEXT,
        department       TEXT,
        hostname         TEXT,
        device_serial    TEXT,
        vendor_id        TEXT,                -- USB VID / PID, hex
        product_id       TEXT,
        device_make      TEXT,
        device_model     TEXT,
        platform         TEXT,
        events           INTEGER NOT NULL,    -- raw events (one plug-in can raise several, one per interface)
        attempts         INTEGER NOT NULL,    -- distinct minutes with an event: roughly, plug-ins
        first_seen       TIMESTAMPTZ,
        last_seen        TIMESTAMPTZ,
        site_label       TEXT NOT NULL,
        site_tag         TEXT,
        site_matched_by  TEXT,
        collected_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
        PRIMARY KEY (day, aid, user_key, device_id, outcome)
    );
    """,
    "CREATE INDEX IF NOT EXISTS idx_usb_blocks_site_day ON usb_blocks_daily (site_label, day);",
    # --- identity --------------------------------------------------------
    """
    CREATE TABLE IF NOT EXISTS identity_entities (
        source                TEXT NOT NULL,
        entity_id             TEXT NOT NULL,
        display_name          TEXT,
        upn                   TEXT,
        domain                TEXT,
        sam_account_name      TEXT,
        ou                    TEXT,
        enabled               BOOLEAN,
        entity_type           TEXT,
        risk_score            NUMERIC(6,3),
        risk_severity         TEXT,
        password_last_change  TIMESTAMPTZ,
        account_created       TIMESTAMPTZ,
        site_label            TEXT NOT NULL,
        site_tag              TEXT,
        site_matched_by       TEXT,
        retired               BOOLEAN NOT NULL DEFAULT FALSE,
        collected_at          TIMESTAMPTZ NOT NULL DEFAULT now(),
        PRIMARY KEY (source, entity_id)
    );
    """,
    # Account kind (identity_categories.classify_account): human / service /
    # mailbox / generic, plus Falcon's roles and the account's AD groups that
    # it was classified from.
    "ALTER TABLE identity_entities ADD COLUMN IF NOT EXISTS account_kind TEXT;",
    "ALTER TABLE identity_entities ADD COLUMN IF NOT EXISTS is_privileged BOOLEAN;",
    "ALTER TABLE identity_entities ADD COLUMN IF NOT EXISTS roles TEXT[];",
    "ALTER TABLE identity_entities ADD COLUMN IF NOT EXISTS ad_groups TEXT[];",
    # VPN / remote-app second accounts in the shared domain
    # (identity_categories.classify_access): vpn | rds | vpn+rds | legacy | NULL
    "ALTER TABLE identity_entities ADD COLUMN IF NOT EXISTS access_account TEXT;",
    # Falcon's mostRecentActivity, latest of the AD and Entra accounts.
    "ALTER TABLE identity_entities ADD COLUMN IF NOT EXISTS last_activity TIMESTAMPTZ;",
    # Roster fields for the action pack's All accounts tab (AD, or Entra for cloud-only).
    "ALTER TABLE identity_entities ADD COLUMN IF NOT EXISTS title TEXT;",
    "ALTER TABLE identity_entities ADD COLUMN IF NOT EXISTS department TEXT;",
    "ALTER TABLE identity_entities ADD COLUMN IF NOT EXISTS account_expires TIMESTAMPTZ;",
    "ALTER TABLE identity_entities ADD COLUMN IF NOT EXISTS password_never_expires BOOLEAN;",
    """
    CREATE TABLE IF NOT EXISTS identity_risk_factors (
        source           TEXT NOT NULL,
        entity_id        TEXT NOT NULL,
        factor_type      TEXT NOT NULL,
        factor_severity  TEXT,
        PRIMARY KEY (source, entity_id, factor_type)
    );
    """,
    """
    CREATE TABLE IF NOT EXISTS entra_risky_users (
        tenant             TEXT NOT NULL,
        user_id            TEXT NOT NULL,
        upn                TEXT,
        display_name       TEXT,
        risk_level         TEXT,
        risk_state         TEXT,
        risk_detail        TEXT,
        risk_last_updated  TIMESTAMPTZ,
        site_label         TEXT NOT NULL,
        site_tag           TEXT,
        site_matched_by    TEXT,
        collected_at       TIMESTAMPTZ NOT NULL DEFAULT now(),
        PRIMARY KEY (tenant, user_id)
    );
    """,
    """
    CREATE TABLE IF NOT EXISTS entra_risk_detections (
        tenant           TEXT NOT NULL,
        detection_id     TEXT NOT NULL,
        upn              TEXT,
        risk_event_type  TEXT,
        risk_level       TEXT,
        risk_state       TEXT,
        detected_at      TIMESTAMPTZ,
        ip_address       TEXT,
        country          TEXT,
        city             TEXT,
        site_label       TEXT NOT NULL,
        site_tag         TEXT,
        site_matched_by  TEXT,
        PRIMARY KEY (tenant, detection_id)
    );
    """,
    """
    CREATE TABLE IF NOT EXISTS entra_mfa_registration (
        tenant                   TEXT NOT NULL,
        user_id                  TEXT NOT NULL,
        upn                      TEXT,
        is_admin                 BOOLEAN,
        is_mfa_capable           BOOLEAN,
        is_mfa_registered        BOOLEAN,
        is_passwordless_capable  BOOLEAN,
        methods                  TEXT[],
        site_label               TEXT NOT NULL,
        site_tag                 TEXT,
        site_matched_by          TEXT,
        collected_at             TIMESTAMPTZ NOT NULL DEFAULT now(),
        PRIMARY KEY (tenant, user_id)
    );
    """,
    # --- email -----------------------------------------------------------
    """
    CREATE TABLE IF NOT EXISTS email_events (
        source            TEXT NOT NULL,
        event_id          TEXT NOT NULL,
        created_at        TIMESTAMPTZ,
        event_type        TEXT,
        severity          TEXT,
        state             TEXT,
        saas              TEXT,
        confidence        TEXT,
        sender            TEXT,
        sender_domain     TEXT,
        recipient_domain  TEXT,
        -- inbound/outbound/internal/unknown, relative to our own
        -- configured email_domains (see site_resolver.email_direction)
        direction         TEXT,
        action_taken      TEXT,
        description       TEXT,
        site_label        TEXT NOT NULL,
        site_tag          TEXT,
        site_matched_by   TEXT,
        link              TEXT,
        PRIMARY KEY (source, event_id)
    );
    """,
    "CREATE INDEX IF NOT EXISTS idx_email_events_created ON email_events (created_at);",
    "ALTER TABLE email_events ADD COLUMN IF NOT EXISTS direction TEXT;",
    "CREATE INDEX IF NOT EXISTS idx_email_events_direction ON email_events (direction);",
    """
    CREATE TABLE IF NOT EXISTS dmarc_daily (
        report_date         DATE NOT NULL,
        header_from         TEXT NOT NULL,
        source_ip           TEXT NOT NULL,
        source_base_domain  TEXT,
        source_name         TEXT,
        source_country      TEXT,
        messages            BIGINT NOT NULL DEFAULT 0,
        dmarc_pass          BIGINT NOT NULL DEFAULT 0,
        spf_aligned         BIGINT NOT NULL DEFAULT 0,
        dkim_aligned        BIGINT NOT NULL DEFAULT 0,
        quarantined         BIGINT NOT NULL DEFAULT 0,
        rejected            BIGINT NOT NULL DEFAULT 0,
        reporters           TEXT[],
        site_label          TEXT NOT NULL,
        site_tag            TEXT,
        site_matched_by     TEXT,
        PRIMARY KEY (report_date, header_from, source_ip)
    );
    """,
    # --- azure -----------------------------------------------------------
    """
    CREATE TABLE IF NOT EXISTS azure_log_metrics (
        snapshot_date  DATE NOT NULL,
        query_name     TEXT NOT NULL,
        site_label     TEXT NOT NULL,
        site_tag       TEXT,
        dimension      TEXT NOT NULL DEFAULT 'all',
        value          DOUBLE PRECISION NOT NULL,
        PRIMARY KEY (snapshot_date, query_name, site_label, dimension)
    );
    """,
    # --- daily snapshots for the new domains (rollup_daily_metrics.py) ----
    """
    CREATE TABLE IF NOT EXISTS daily_source_metrics (
        snapshot_date  DATE NOT NULL,
        site_label     TEXT NOT NULL,
        source         TEXT NOT NULL,
        crit           INTEGER NOT NULL DEFAULT 0,
        high           INTEGER NOT NULL DEFAULT 0,
        medium         INTEGER NOT NULL DEFAULT 0,
        low            INTEGER NOT NULL DEFAULT 0,
        total          INTEGER NOT NULL DEFAULT 0,
        kev            INTEGER NOT NULL DEFAULT 0,
        sla_breaches   INTEGER NOT NULL DEFAULT 0,
        assets         INTEGER NOT NULL DEFAULT 0,
        PRIMARY KEY (snapshot_date, site_label, source)
    );
    """,
    """
    CREATE TABLE IF NOT EXISTS daily_asset_metrics (
        snapshot_date       DATE NOT NULL,
        site_label          TEXT NOT NULL,
        managed_hosts       INTEGER NOT NULL DEFAULT 0,
        stale_sensors       INTEGER NOT NULL DEFAULT 0,
        rfm_hosts           INTEGER NOT NULL DEFAULT 0,
        unmanaged_assets    INTEGER NOT NULL DEFAULT 0,
        external_assets     INTEGER NOT NULL DEFAULT 0,
        PRIMARY KEY (snapshot_date, site_label)
    );
    """,
    # Estate page (exec_report.py): device mix, OS support status and
    # internet-facing assets per site per day, for trends.
    "ALTER TABLE daily_asset_metrics ADD COLUMN IF NOT EXISTS workstations INTEGER;",
    "ALTER TABLE daily_asset_metrics ADD COLUMN IF NOT EXISTS servers INTEGER;",
    "ALTER TABLE daily_asset_metrics ADD COLUMN IF NOT EXISTS domain_controllers INTEGER;",
    "ALTER TABLE daily_asset_metrics ADD COLUMN IF NOT EXISTS unsupported_os INTEGER;",
    "ALTER TABLE daily_asset_metrics ADD COLUMN IF NOT EXISTS os_ending_soon INTEGER;",
    "ALTER TABLE daily_asset_metrics ADD COLUMN IF NOT EXISTS external_domains INTEGER;",
    "ALTER TABLE daily_asset_metrics ADD COLUMN IF NOT EXISTS external_ips INTEGER;",
    # Sensors not reporting under sensor_health's per-type limits (silent_sensors), and
    # the subset on machines still logging on (silent_in_use: sensor broken or removed).
    # New columns rather than a redefined stale_sensors, so trends start fresh instead
    # of reading the change of definition as an improvement.
    "ALTER TABLE daily_asset_metrics ADD COLUMN IF NOT EXISTS silent_sensors INTEGER;",
    "ALTER TABLE daily_asset_metrics ADD COLUMN IF NOT EXISTS silent_in_use INTEGER;",
    """
    CREATE TABLE IF NOT EXISTS daily_alert_metrics (
        snapshot_date    DATE NOT NULL,
        site_label       TEXT NOT NULL,
        new_critical     INTEGER NOT NULL DEFAULT 0,
        new_high         INTEGER NOT NULL DEFAULT 0,
        new_medium       INTEGER NOT NULL DEFAULT 0,
        new_low          INTEGER NOT NULL DEFAULT 0,
        open_total       INTEGER NOT NULL DEFAULT 0,
        open_crit_high   INTEGER NOT NULL DEFAULT 0,
        closed_today     INTEGER NOT NULL DEFAULT 0,
        median_hours_to_close NUMERIC(10,2),
        PRIMARY KEY (snapshot_date, site_label)
    );
    """,
    # new_*/closed_today/median are per EVENT day (created_at/closed_at) and
    # recomputed over a lookback window every run, so past days get filled
    # in. open_* is a point-in-time count only the run day itself can know:
    # NULL on a day no run snapshotted (e.g. backfilled history), never a
    # fake 0.
    "ALTER TABLE daily_alert_metrics ALTER COLUMN open_total DROP NOT NULL;",
    "ALTER TABLE daily_alert_metrics ALTER COLUMN open_crit_high DROP NOT NULL;",
    # Vulns opened/fixed per EVENT day (first_found / last_fixed), recomputed
    # over a lookback window like daily_alert_metrics. Kept as its own
    # snapshot table (540-day retention) because maintenance.sh purges FIXED
    # findings after 180 days -- a quarter-on-quarter comparison can't be
    # recomputed from vuln_findings alone. EXPIRED findings are not counted
    # as opened (Spotlight expires huge volumes of short-lived records).
    """
    CREATE TABLE IF NOT EXISTS daily_vuln_flow_metrics (
        snapshot_date   DATE NOT NULL,
        site_label      TEXT NOT NULL,
        severity        TEXT NOT NULL,
        opened          INTEGER NOT NULL DEFAULT 0,
        fixed           INTEGER NOT NULL DEFAULT 0,
        PRIMARY KEY (snapshot_date, site_label, severity)
    );
    """,
    # Mail-flow funnel per local day (collectors/checkpoint_hec_flow.py):
    # long format like daily_identity_metrics. Metrics: incoming, ms_junk,
    # ms_quarantine, ms_quarantine_not_cp, not_cp_quarantined, cp_clean,
    # cp_graymail, cp_spam, cp_phishing, cp_suspicious_phishing, cp_malware,
    # cp_quarantined, restore_requested, restored, restore_declined,
    # monitor_mode. Counts emails (Check Point entities), not events.
    """
    CREATE TABLE IF NOT EXISTS daily_email_flow_metrics (
        snapshot_date  DATE NOT NULL,
        site_label     TEXT NOT NULL,
        metric         TEXT NOT NULL,
        value          INTEGER NOT NULL DEFAULT 0,
        PRIMARY KEY (snapshot_date, site_label, metric)
    );
    """,
    """
    CREATE TABLE IF NOT EXISTS daily_identity_metrics (
        snapshot_date   DATE NOT NULL,
        site_label      TEXT NOT NULL,
        metric          TEXT NOT NULL,   -- risk:<severity> | factor:<type> | entra_risky:<level> | mfa_registered | mfa_users
        value           INTEGER NOT NULL DEFAULT 0,
        PRIMARY KEY (snapshot_date, site_label, metric)
    );
    """,
    """
    CREATE TABLE IF NOT EXISTS daily_email_metrics (
        snapshot_date  DATE NOT NULL,
        site_label     TEXT NOT NULL,
        event_type     TEXT NOT NULL,
        -- inbound/outbound/internal/unknown; see email_events.direction
        direction      TEXT NOT NULL DEFAULT 'unknown',
        events         INTEGER NOT NULL DEFAULT 0,
        high_plus      INTEGER NOT NULL DEFAULT 0,
        PRIMARY KEY (snapshot_date, site_label, event_type, direction)
    );
    """,
    # Pre-existing (pre-direction) tables: backfill the column as 'unknown'
    # (matching every row's old implicit "direction wasn't tracked" state)
    # and widen the PK to include it -- safe even with existing rows since
    # the old PK was unique per (date, site, event_type) already, so adding
    # a column that's constant across those rows can't create duplicates.
    "ALTER TABLE daily_email_metrics ADD COLUMN IF NOT EXISTS direction TEXT NOT NULL DEFAULT 'unknown';",
    """
    DO $$ BEGIN
        ALTER TABLE daily_email_metrics DROP CONSTRAINT daily_email_metrics_pkey;
    EXCEPTION WHEN undefined_object THEN NULL;
    END $$;
    """,
    """
    DO $$ BEGIN
        ALTER TABLE daily_email_metrics ADD PRIMARY KEY (snapshot_date, site_label, event_type, direction);
    EXCEPTION WHEN invalid_table_definition THEN NULL;
    END $$;
    """,
    # Dropped 2026-10-14: every changed finding (~1.8M a night) updates every index, and
    # these three earn nothing back -- severity has four values, state is covered by
    # (source, state), and product breakdowns read the rollup tables. DROP INDEX IF
    # EXISTS so existing databases lose them too.
    "DROP INDEX IF EXISTS idx_vuln_findings_state;",
    "DROP INDEX IF EXISTS idx_vuln_findings_severity;",
    "CREATE INDEX IF NOT EXISTS idx_vuln_findings_product_key ON vuln_findings (product_key);",
    "DROP INDEX IF EXISTS idx_vuln_findings_product_family;",
    "CREATE INDEX IF NOT EXISTS idx_vuln_findings_first_found ON vuln_findings (first_found);",
    "CREATE INDEX IF NOT EXISTS idx_vuln_findings_last_fixed ON vuln_findings (last_fixed);",
    # Open endpoint findings only, covering what exec_report / action_pack
    # count per site: lets those answer from the index instead of scanning
    # the whole table (20 GB at ~4.7M rows once Spotlight covered the estate;
    # without it a region report took 15 min). Created CONCURRENTLY by hand
    # on the live DB first; IF NOT EXISTS makes this a no-op there.
    """
    CREATE INDEX IF NOT EXISTS idx_vuln_findings_open_endpoint ON vuln_findings
        (site_label, severity) INCLUDE (product_family, first_found, last_found, is_remote_no_auth, source)
        WHERE state IN ('OPEN','REOPENED') AND source <> 'hadrian';
    """,
    "CREATE INDEX IF NOT EXISTS idx_vuln_findings_source_asset ON vuln_findings (source_asset_id);",
    """
    CREATE INDEX IF NOT EXISTS idx_vuln_findings_open
        ON vuln_findings (site_label, severity)
        WHERE state IN ('OPEN','REOPENED');
    """,
    """
    CREATE TABLE IF NOT EXISTS vuln_finding_cves (
        finding_id BIGINT NOT NULL REFERENCES vuln_findings(id) ON DELETE CASCADE,
        cve        TEXT NOT NULL,
        PRIMARY KEY (finding_id, cve)
    );
    """,
    "CREATE INDEX IF NOT EXISTS idx_vuln_finding_cves_cve ON vuln_finding_cves (cve);",
    """
    CREATE TABLE IF NOT EXISTS cisa_kev (
        cve_id                          TEXT PRIMARY KEY,
        vendor_project                  TEXT,
        product                         TEXT,
        vulnerability_name              TEXT,
        date_added                      DATE,
        short_description               TEXT,
        required_action                 TEXT,
        due_date                        DATE,
        known_ransomware_campaign_use   TEXT,
        notes                           TEXT,
        cwes                            TEXT[],
        synced_at                       TIMESTAMPTZ NOT NULL DEFAULT now()
    );
    """,
    """
    CREATE TABLE IF NOT EXISTS daily_kev_metrics (
        snapshot_date          DATE NOT NULL,
        site_label             TEXT NOT NULL,
        site_tag               TEXT,
        kev_open_total          INTEGER NOT NULL DEFAULT 0,
        kev_open_crit           INTEGER NOT NULL DEFAULT 0,
        kev_open_high           INTEGER NOT NULL DEFAULT 0,
        kev_open_medium         INTEGER NOT NULL DEFAULT 0,
        kev_open_low            INTEGER NOT NULL DEFAULT 0,
        kev_ransomware_total     INTEGER NOT NULL DEFAULT 0,
        kev_past_due_total       INTEGER NOT NULL DEFAULT 0,
        non_kev_open_total       INTEGER NOT NULL DEFAULT 0,
        PRIMARY KEY (snapshot_date, site_label)
    );
    """,
    # MTTR trend, per calendar day a finding actually closed (last_fixed's
    # own date -- not a rolling window like daily_product_metrics.fixed_*),
    # broken down by severity so SLA tracking is visible per risk band.
    """
    CREATE TABLE IF NOT EXISTS daily_mttr_metrics (
        snapshot_date            DATE NOT NULL,
        site_label                TEXT NOT NULL,
        site_tag                  TEXT,
        severity                  TEXT NOT NULL,
        fixed_count                 INTEGER NOT NULL DEFAULT 0,
        avg_remediation_days        NUMERIC(10,2),
        median_remediation_days     NUMERIC(10,2),
        sla_compliant_count          INTEGER NOT NULL DEFAULT 0,
        sla_compliance_rate          NUMERIC(5,2),
        PRIMARY KEY (snapshot_date, site_label, severity)
    );
    """,
    # Per-source split of the per-event-day vuln tables, so endpoint
    # (Spotlight) and external (Hadrian) opened/fixed/MTTR can be reported
    # separately -- Grafana panels SUM across sources and are unaffected.
    # Existing rows are all Spotlight (Hadrian had never run when added).
    "ALTER TABLE daily_vuln_flow_metrics ADD COLUMN IF NOT EXISTS source TEXT NOT NULL DEFAULT 'falcon_spotlight';",
    # Coverage vs new: of `opened`, how many were found on the day their host was
    # first assessed (its very first finding) -- coverage growth, not new vulns.
    "ALTER TABLE daily_vuln_flow_metrics ADD COLUMN IF NOT EXISTS opened_new_host INTEGER NOT NULL DEFAULT 0;",
    # New vs backlog (30 days): fixed_backlog = fixes of findings 30+ days old when fixed. NULL on days the flow
    # rollup hasn't recomputed since it was added (rollup_daily_metrics.py --backfill-days fills them).
    "ALTER TABLE daily_vuln_flow_metrics ADD COLUMN IF NOT EXISTS fixed_backlog INTEGER;",
    # open findings 30+ days old at the snapshot (all, critical + high); NULL before this was added
    "ALTER TABLE daily_source_metrics ADD COLUMN IF NOT EXISTS backlog INTEGER;",
    "ALTER TABLE daily_source_metrics ADD COLUMN IF NOT EXISTS backlog_ch INTEGER;",
    """
    CREATE TABLE IF NOT EXISTS daily_vuln_coverage_metrics (
        snapshot_date   DATE NOT NULL,        -- day the hosts were first assessed
        site_label      TEXT NOT NULL,
        source          TEXT NOT NULL,
        new_hosts       INTEGER NOT NULL,
        PRIMARY KEY (snapshot_date, site_label, source)
    );
    """,
    """
    DO $$ BEGIN
        ALTER TABLE daily_vuln_flow_metrics DROP CONSTRAINT daily_vuln_flow_metrics_pkey;
    EXCEPTION WHEN undefined_object THEN NULL;
    END $$;
    """,
    """
    DO $$ BEGIN
        ALTER TABLE daily_vuln_flow_metrics ADD PRIMARY KEY (snapshot_date, site_label, severity, source);
    EXCEPTION WHEN invalid_table_definition THEN NULL;
    END $$;
    """,
    "ALTER TABLE daily_mttr_metrics ADD COLUMN IF NOT EXISTS source TEXT NOT NULL DEFAULT 'falcon_spotlight';",
    """
    DO $$ BEGIN
        ALTER TABLE daily_mttr_metrics DROP CONSTRAINT daily_mttr_metrics_pkey;
    EXCEPTION WHEN undefined_object THEN NULL;
    END $$;
    """,
    """
    DO $$ BEGIN
        ALTER TABLE daily_mttr_metrics ADD PRIMARY KEY (snapshot_date, site_label, severity, source);
    EXCEPTION WHEN invalid_table_definition THEN NULL;
    END $$;
    """,
    # EPSS (Exploit Prediction Scoring System, FIRST.org): daily-updated
    # probability (0-1) a CVE will be exploited in the wild in the next 30
    # days. Synced whole-catalog by epss_sync.py (public bulk CSV, no auth).
    """
    CREATE TABLE IF NOT EXISTS epss_scores (
        cve_id       TEXT PRIMARY KEY,
        epss         NUMERIC(8,5) NOT NULL,
        percentile   NUMERIC(8,5) NOT NULL,
        score_date   DATE,
        synced_at    TIMESTAMPTZ NOT NULL DEFAULT now()
    );
    """,
    "CREATE INDEX IF NOT EXISTS idx_epss_scores_epss ON epss_scores (epss DESC);",
    # Local cache for NVD CVSS lookups (nvd_enrich.py), keyed by CVE, so a
    # given CVE is never re-queried once resolved. found=FALSE rows are
    # only retried after a cooldown (NVD's own analyst backlog means a
    # CVE with no score today may get one in a few weeks).
    """
    CREATE TABLE IF NOT EXISTS nvd_cvss_cache (
        cve_id        TEXT PRIMARY KEY,
        cvss_vector   TEXT,
        cvss_score    NUMERIC(3,1),
        cvss_version  TEXT,
        found         BOOLEAN NOT NULL,
        checked_at    TIMESTAMPTZ NOT NULL DEFAULT now()
    );
    """,
    """
    CREATE TABLE IF NOT EXISTS daily_epss_metrics (
        snapshot_date              DATE NOT NULL,
        site_label                 TEXT NOT NULL,
        site_tag                   TEXT,
        avg_epss                   NUMERIC(6,4),
        max_epss                   NUMERIC(6,4),
        high_epss_open_total        INTEGER NOT NULL DEFAULT 0,
        high_epss_non_kev_total     INTEGER NOT NULL DEFAULT 0,
        PRIMARY KEY (snapshot_date, site_label)
    );
    """,
    # Views are dropped and recreated every run: fact_vuln_findings_current
    # expands vf.*, and Postgres refuses CREATE OR REPLACE when that column
    # list shifts (as it does when the v2 migration adds columns).
    "DROP VIEW IF EXISTS patch_impact_summary, asset_risk_summary, fact_vuln_findings_current, dim_site, dim_product, collector_freshness CASCADE;",
    # Power BI/Grafana fact view: currently-open findings, KEV-enriched.
    # A single LEFT JOIN LATERAL computes all KEV columns from one
    # subquery evaluation per row (same pattern as rollup_kev_metrics()
    # in rollup_daily_metrics.py, proven at this data volume there) --
    # the earlier version used five separate correlated subqueries, which
    # is what was actually timing out Grafana panels at 300k+ open rows
    # against a 6M+ row vuln_finding_cves table. Avoids row fanout the
    # same way the old version did (one KEV row picked per finding via
    # ORDER BY date_added DESC LIMIT 1 inside the LATERAL).
    """
    CREATE OR REPLACE VIEW fact_vuln_findings_current AS
    SELECT
        vf.*,
        EXTRACT(EPOCH FROM now() - vf.first_found) / 86400.0 AS age_days,
        COALESCE(sp.threshold_days, 60) AS sla_threshold_days,
        (EXTRACT(EPOCH FROM now() - vf.first_found) / 86400.0) > COALESCE(sp.threshold_days, 60) AS sla_breach,
        (k.cve_id IS NOT NULL) AS has_kev,
        k.cve_id AS kev_cve_id,
        k.date_added AS kev_date_added,
        k.due_date AS kev_due_date,
        k.known_ransomware_campaign_use AS kev_ransomware_use,
        e.epss AS epss_score,
        e.percentile AS epss_percentile,
        e.cve_id AS epss_cve_id
    FROM vuln_findings vf
    LEFT JOIN sla_policy sp ON sp.severity = vf.severity
    LEFT JOIN LATERAL (
        SELECT kk.cve_id, kk.date_added, kk.due_date, kk.known_ransomware_campaign_use
        FROM vuln_finding_cves fc
        JOIN cisa_kev kk ON kk.cve_id = fc.cve
        WHERE fc.finding_id = vf.id
        ORDER BY kk.date_added DESC
        LIMIT 1
    ) k ON TRUE
    LEFT JOIN LATERAL (
        SELECT es.epss, es.percentile, fc2.cve AS cve_id
        FROM vuln_finding_cves fc2
        JOIN epss_scores es ON es.cve_id = fc2.cve
        WHERE fc2.finding_id = vf.id
        ORDER BY es.epss DESC
        LIMIT 1
    ) e ON TRUE
    WHERE vf.state IN ('OPEN','REOPENED');
    """,
    """
    CREATE OR REPLACE VIEW dim_site AS
    SELECT site_label, site_tag FROM sites;
    """,
    """
    CREATE OR REPLACE VIEW dim_product AS
    SELECT DISTINCT product_key, product_vendor, product_family
    FROM vuln_findings
    WHERE product_key IS NOT NULL;
    """,
    # "Worst devices" hit list: one row per asset, ranked by a weighted
    # risk score. Built on fact_vuln_findings_current so it inherits the
    # same age/SLA/KEV columns for free instead of recomputing them.
    """
    CREATE OR REPLACE VIEW asset_risk_summary AS
    SELECT
        source,
        source_asset_id,
        max(hostname) AS hostname,
        max(site_label) AS site_label,
        max(site_tag) AS site_tag,
        max(asset_type) AS asset_type,
        count(*) FILTER (WHERE severity = 'critical') AS open_critical,
        count(*) FILTER (WHERE severity = 'high') AS open_high,
        count(*) FILTER (WHERE severity = 'medium') AS open_medium,
        count(*) FILTER (WHERE severity = 'low') AS open_low,
        count(*) AS open_total,
        count(*) FILTER (WHERE is_remote_no_auth) AS open_remote_no_auth,
        count(*) FILTER (WHERE has_kev) AS open_kev_count,
        count(*) FILTER (WHERE sla_breach) AS open_sla_breaches,
        max(age_days) AS oldest_open_finding_age_days,
        (count(*) FILTER (WHERE severity = 'critical') * 10)
          + (count(*) FILTER (WHERE severity = 'high') * 5)
          + (count(*) FILTER (WHERE severity = 'medium') * 2)
          + (count(*) FILTER (WHERE severity = 'low') * 1)
          + (count(*) FILTER (WHERE has_kev) * 15)
          + (count(*) FILTER (WHERE is_remote_no_auth) * 5) AS risk_score
    FROM fact_vuln_findings_current
    GROUP BY source, source_asset_id;
    """,
    # "Top patches to deploy": groups open findings by the remediation that
    # closes them -- Spotlight's remediation entity (e.g. "Update Google
    # Chrome to 131.x"), which covers every CVE that one update fixes, or a
    # Hadrian risk title. Findings with no remediation fall back to their
    # product, then to the individual rule. Answers "if I push this one fix,
    # how many findings across how many assets does it close?"
    """
    CREATE OR REPLACE VIEW patch_impact_summary AS
    SELECT
        vf.source,
        COALESCE(vf.fix_id, 'product:' || vf.product_key, vf.source_rule_id) AS fix_key,
        COALESCE(max(vf.fix_title), max(vf.solution), max(vf.product_key), max(vf.title)) AS title,
        max(vf.solution) AS solution,
        mode() WITHIN GROUP (ORDER BY vf.product_family) AS product_family,
        count(*) AS open_findings,
        count(DISTINCT vf.source_asset_id) AS affected_assets,
        count(DISTINCT vf.site_label) AS affected_sites,
        count(*) FILTER (WHERE vf.severity = 'critical') AS crit,
        count(*) FILTER (WHERE vf.severity = 'high') AS high,
        count(*) FILTER (WHERE vf.severity = 'medium') AS medium,
        count(*) FILTER (WHERE vf.severity = 'low') AS low,
        count(*) FILTER (WHERE vf.is_remote_no_auth) AS remote_no_auth_count,
        bool_or(k.cve_id IS NOT NULL) AS has_kev,
        max(e.epss) AS max_epss,
        (
            count(DISTINCT vf.source_asset_id)
            + (count(*) FILTER (WHERE vf.severity = 'critical') * 5)
            + (count(*) FILTER (WHERE vf.severity = 'high') * 2)
            + (count(*) FILTER (WHERE vf.is_remote_no_auth) * 3)
            + (CASE WHEN bool_or(k.cve_id IS NOT NULL)
                    THEN count(DISTINCT vf.source_asset_id) * 5 ELSE 0 END)
            + ROUND(COALESCE(max(e.epss), 0) * count(DISTINCT vf.source_asset_id) * 2)
        )::int AS priority_score
    FROM vuln_findings vf
    LEFT JOIN LATERAL (
        SELECT k.cve_id
        FROM vuln_finding_cves fc
        JOIN cisa_kev k ON k.cve_id = fc.cve
        WHERE fc.finding_id = vf.id
        LIMIT 1
    ) k ON TRUE
    LEFT JOIN LATERAL (
        SELECT es.epss
        FROM vuln_finding_cves fc2
        JOIN epss_scores es ON es.cve_id = fc2.cve
        WHERE fc2.finding_id = vf.id
        ORDER BY es.epss DESC
        LIMIT 1
    ) e ON TRUE
    WHERE vf.state IN ('OPEN','REOPENED')
    GROUP BY vf.source, COALESCE(vf.fix_id, 'product:' || vf.product_key, vf.source_rule_id);
    """,
    # Data freshness: latest run per collector, for the dashboard's
    # "is every feed actually current?" panel.
    """
    CREATE OR REPLACE VIEW collector_freshness AS
    SELECT DISTINCT ON (collector)
        collector,
        started_at AS last_run,
        finished_at,
        status,
        error,
        (SELECT max(started_at) FROM collector_runs c2
          WHERE c2.collector = c.collector AND c2.status IN ('ok','partial')) AS last_success
    FROM collector_runs c
    ORDER BY collector, started_at DESC;
    """,
    # --- published services (collectors/published_services.py) -------------
    # What the edge exposes, from firewall / load balancer management planes: one row per
    # (rule, internal address, internal port). host_key / aid = the server matched at collect time.
    """
    CREATE TABLE IF NOT EXISTS published_services (
        source           TEXT NOT NULL,          -- adapter: fortimanager, f5_bigip, ...
        source_name      TEXT NOT NULL,          -- config name of the source
        service_key      TEXT NOT NULL,
        container        TEXT,                   -- ADOM/package, partition, NAT policy
        rule_id          TEXT,
        rule_name        TEXT,
        object_name      TEXT,                   -- VIP / virtual server / NAT object
        ext_ip           TEXT,
        ext_port         TEXT,
        int_ip           TEXT NOT NULL,
        int_port         TEXT,
        protocol         TEXT,
        src_any          BOOLEAN NOT NULL,       -- any internet source, or only listed ones
        src_detail       TEXT,
        device_scope     TEXT[],
        note             TEXT,
        host_key         TEXT,
        aid              TEXT,
        site_label       TEXT NOT NULL,
        site_tag         TEXT,
        site_matched_by  TEXT,
        first_seen       TIMESTAMPTZ NOT NULL DEFAULT now(),
        collected_at     TIMESTAMPTZ NOT NULL,
        retired          BOOLEAN NOT NULL DEFAULT FALSE,
        PRIMARY KEY (source_name, service_key)
    );
    """,
    "CREATE INDEX IF NOT EXISTS idx_published_services_int_ip ON published_services (int_ip) WHERE NOT retired;",
    # who can reach it: unrestricted | geo | broad | strict (collectors/published/base.py SCOPES)
    "ALTER TABLE published_services ADD COLUMN IF NOT EXISTS src_scope TEXT;",
    # which side the rule admits from: internet | wan (collectors/published/base.py REACHES); NULL = collected
    # before 2026-12-12, read as internet (the old meaning) until the next run
    "ALTER TABLE published_services ADD COLUMN IF NOT EXISTS reach TEXT;",
    # the rule's service objects by name, unresolved ("ALL", "HTTPS"); '{}' = not read (collected before 2026-12-14)
    "ALTER TABLE published_services ADD COLUMN IF NOT EXISTS services TEXT[] NOT NULL DEFAULT '{}';",
    # what the internal host should answer on: "tcp/443", "udp/5000-5010", "all"; '{}' = unknown (base.Published)
    "ALTER TABLE published_services ADD COLUMN IF NOT EXISTS ports TEXT[] NOT NULL DEFAULT '{}';",
    # Front ends (load balancers, reverse proxies) from config collectors.published_services.front_ends: a
    # rule pointing at one is checked no further here; the servers behind it are the front end's business.
    """
    CREATE TABLE IF NOT EXISTS published_front_ends (
        name   TEXT NOT NULL,
        cidr   CIDR NOT NULL,
        PRIMARY KEY (name, cidr)
    );
    """,
    # Our own public address ranges, from config collectors.published_services.public_ranges (replaced whole each
    # run). Owner, 2026-12-26: any address in them is, or was, forwarded to something on premises, and the path is
    # found through the firewall and load balancer rules (public_address_paths).
    """
    CREATE TABLE IF NOT EXISTS public_ranges (
        name   TEXT NOT NULL,
        cidr   CIDR NOT NULL,
        PRIMARY KEY (name, cidr)
    );
    """,
    # What each front end forwards to (collectors/front_ends.py, e.g. NetScaler): one row per virtual server and
    # backend ip:port; a vserver with nothing bound has one row with backend_ip NULL. Every vip is a front end
    # for published_checks, alongside published_front_ends.
    """
    CREATE TABLE IF NOT EXISTS front_end_services (
        source         TEXT NOT NULL,            -- adapter: netscaler
        source_name    TEXT NOT NULL,
        row_key        TEXT NOT NULL,
        vserver        TEXT,
        vserver_type   TEXT,                     -- lb | cs | vpn (Gateway: ends the connection, no backend)
        vip            TEXT,
        vport          TEXT,                     -- NULL = any port
        protocol       TEXT,                     -- servicetype: HTTP, SSL, TCP, ...
        vserver_state  TEXT,                     -- UP | DOWN | OUT OF SERVICE
        backend_ip     TEXT,
        backend_port   TEXT,
        backend_state  TEXT,
        via            TEXT,                     -- service / service group (and lb vserver for cs)
        first_seen     TIMESTAMPTZ NOT NULL DEFAULT now(),
        collected_at   TIMESTAMPTZ NOT NULL,
        retired        BOOLEAN NOT NULL DEFAULT FALSE,
        PRIMARY KEY (source_name, row_key)
    );
    """,
    "CREATE INDEX IF NOT EXISTS idx_front_end_services_vip ON front_end_services (vip) WHERE NOT retired;",
    # Ports Falcon saw servers listen on or accept connections on (collectors/listening_ports.py, NG-SIEM
    # NetworkListen* / NetworkAccept* events), accumulated: a listener shows when its service starts, so
    # history builds over restarts (monthly patching).
    """
    CREATE TABLE IF NOT EXISTS server_listen_ports (
        aid          TEXT NOT NULL,
        protocol     TEXT NOT NULL,              -- tcp | udp
        port         INTEGER NOT NULL,
        kind         TEXT NOT NULL,              -- listen | accept
        events       BIGINT,                     -- in the last run's window
        first_seen   TIMESTAMPTZ NOT NULL DEFAULT now(),
        last_seen    TIMESTAMPTZ NOT NULL,
        PRIMARY KEY (aid, protocol, port, kind)
    );
    """,
    # NAT objects no enabled ACCEPT rule uses (collectors/published/base.py UnusedNat): cleanup, not exposure
    """
    CREATE TABLE IF NOT EXISTS published_unused (
        source           TEXT NOT NULL,
        source_name      TEXT NOT NULL,
        unused_key       TEXT NOT NULL,
        container        TEXT,
        object_name      TEXT NOT NULL,
        ext_ip           TEXT,
        ext_port         TEXT,
        int_addr         TEXT,                   -- mapped address(es) / real servers as configured
        reason           TEXT NOT NULL,          -- no rule | disabled rule only | deny rule only
        device_scope     TEXT[],
        site_label       TEXT NOT NULL,
        site_tag         TEXT,
        first_seen       TIMESTAMPTZ NOT NULL DEFAULT now(),
        collected_at     TIMESTAMPTZ NOT NULL,
        retired          BOOLEAN NOT NULL DEFAULT FALSE,
        PRIMARY KEY (source_name, unused_key)
    );
    """,
    # Exposure as everything reads it (cve_watch, falcon_tag_sync, Grafana). Owner, 2026-12-12: a rule from a WAN
    # interface isn't evidence of internet exposure; such a service is "WAN available" (exposure_reach = 'wan')
    # unless the external scan (external_assets, Hadrian) sees its external address, or an address in its
    # external range. Dropped and recreated: p.* is fixed when a view is made.
    "DROP VIEW IF EXISTS attack_surface_items;",   # built on published_exposure too (made again further down)
    "DROP VIEW IF EXISTS public_address_paths;",   # built on published_checks (made again below it)
    "DROP VIEW IF EXISTS published_checks;",    # built on published_exposure: dropped first, made again below
    "DROP VIEW IF EXISTS published_exposure;",
    r"""
    CREATE VIEW published_exposure AS
    SELECT p.*,
           coalesce(p.src_scope, CASE WHEN p.src_any THEN 'unrestricted' ELSE 'strict' END) AS scope,
           coalesce(p.reach, 'internet') AS fw_reach,
           ext.seen AS seen_externally,
           CASE WHEN coalesce(p.reach, 'internet') = 'internet' OR ext.seen THEN 'internet' ELSE 'wan' END
               AS exposure_reach
    FROM published_services p
    CROSS JOIN LATERAL (SELECT EXISTS (
        SELECT 1 FROM external_assets e CROSS JOIN LATERAL unnest(e.ips) x(ip)
        WHERE NOT e.retired AND coalesce(p.ext_ip, '') <> ''
          AND (x.ip = p.ext_ip
               OR CASE WHEN p.ext_ip ~ '^\d{1,3}(\.\d{1,3}){3}-\d{1,3}(\.\d{1,3}){3}$'
                            AND x.ip ~ '^\d{1,3}(\.\d{1,3}){3}$'   -- CASE: the casts run only after the checks
                       THEN x.ip::inet BETWEEN split_part(p.ext_ip, '-', 1)::inet
                                           AND split_part(p.ext_ip, '-', 2)::inet
                       ELSE FALSE END)
    ) AS seen) ext;
    """,
    # NAT rule health, at read time (stage 1, 2026-12-14): is what each published service points at still alive,
    # and is the rule itself sound. target_state:
    #   Front end        the address is in a configured front end (load balancer / reverse proxy): not followed
    #   Live             a managed Falcon host seen in 7 days, or a LogicMonitor device that's up (status normal
    #                    or data in 2 days; ASSUMED from hostStatus / lastDataTime)
    #   Live, unmanaged  only Falcon's unmanaged-device inventory has seen it, in 7 days
    #   Stale            known, but nothing above is current: powered off, or gone without being retired
    #   Retired          only retired records hold the address: the VIP outlived its server (or the address was
    #                    reused by something nothing knows)
    #   Unknown          nothing has ever held the address: appliance, Linux without a sensor, or a typo
    #   Not checked      a range too wide to expand
    # issues: Target retired / stale / unknown; Conflicting NAT (another object maps the same external address
    # and port, on the same devices, to a different internal address); All ports (no port forward, and the
    # rule's service is ALL: the whole host is published); Port not seen (stage 2: a live Falcon target never seen
    # listening on or accepting any of the rule's ports in 35 days, raised only once listen history is 30 days
    # old -- ASSUMED, a listener shows when its service starts); for a rule into a front end the collector reads
    # (front_end_services): Port not on front end (no virtual server on the address serves the rule's port),
    # Front end down (none that does is UP), No live backend (no server UP at the end of the chain: a backend that
    # is another virtual server's address, external ADC -> internal ADC, is followed on, its port matching, up to
    # 4 hops, as cve_watch; every hop must be UP; fe_backends / fe_backends_up / fe_ends = the end servers,
    # fe_hops = how many load balancers deep; 2026-12-26, was the first hop's backends only; a Gateway vserver
    # that's UP serves the rule itself, fe_gateway_up, and shows in fe_ends as "Gateway <name>"). verdict = the first
    # issue, else OK.
    # port_state: Listening (every port seen) | Partly seen | Not seen | No sensor (no live Falcon target) |
    #             All ports (not checked) | Unknown ports | Front end
    r"""
    CREATE VIEW published_checks AS
    SELECT x.*, coalesce(x.issues[1], 'OK') AS verdict
    FROM (
        SELECT p.*, t.target_state, pt.port_state, pt.ports_seen, pt.ports_checked,
               fb.vservers AS fe_vservers, fc.backends AS fe_backends, fc.backends_up AS fe_backends_up,
               nullif(concat_ws(', ', fb.gateways, fc.ends), '') AS fe_ends, fc.hops AS fe_hops,
               fb.gateway_up AS fe_gateway_up,
               coalesce(fe.name, fa.hostname, lm.display_name, fu.hostname, fr.hostname, lr.display_name) AS target_name,
               CASE WHEN t.target_state = 'Retired' THEN greatest(fr.last_seen, lr.last_data_at)
                    ELSE greatest(fa.last_seen, lm.last_data_at, fu.last_seen) END AS target_seen,
               array_remove(ARRAY[
                   CASE t.target_state WHEN 'Retired' THEN 'Target retired' WHEN 'Stale' THEN 'Target stale'
                                       WHEN 'Unknown' THEN 'Target unknown' END,
                   CASE WHEN c.conflict THEN 'Conflicting NAT' END,
                   CASE WHEN fb.vip_known AND fb.vservers = 0 THEN 'Port not on front end'
                        WHEN fb.vservers > 0 AND NOT fb.any_up THEN 'Front end down'
                        WHEN fb.vservers > 0 AND coalesce(fc.backends_up, 0) = 0 AND NOT fb.gateway_up
                            THEN 'No live backend' END,
                   CASE WHEN pt.port_state = 'Not seen' AND lh.days >= 30 THEN 'Port not seen' END,
                   CASE WHEN p.ext_port IS NULL AND p.int_port IS NULL
                             AND EXISTS (SELECT 1 FROM unnest(p.services) sv WHERE upper(sv) = 'ALL')
                        THEN 'All ports' END
               ], NULL) AS issues
        FROM published_exposure p
        LEFT JOIN LATERAL (SELECT x.name FROM (
                               SELECT f.name, masklen(f.cidr) AS m FROM published_front_ends f
                               WHERE p.int_ip ~ '^\d{1,3}(\.\d{1,3}){3}$' AND p.int_ip::inet <<= f.cidr
                               UNION ALL
                               SELECT s.source_name, 129 FROM front_end_services s
                               WHERE NOT s.retired AND s.vip = p.int_ip) x
                           ORDER BY x.m DESC LIMIT 1) fe ON TRUE
        LEFT JOIN LATERAL (
            SELECT EXISTS (SELECT 1 FROM front_end_services s0 WHERE NOT s0.retired AND s0.vip = p.int_ip)
                       AS vip_known,
                   count(DISTINCT (s.vserver_type, s.vserver)) AS vservers,
                   coalesce(bool_or(upper(coalesce(s.vserver_state, '')) = 'UP'), FALSE) AS any_up,
                   coalesce(bool_or(s.vserver_type = 'vpn' AND upper(coalesce(s.vserver_state, '')) = 'UP'), FALSE)
                       AS gateway_up,
                   string_agg(DISTINCT 'Gateway ' || s.vserver || coalesce(':' || s.vport, '')
                              || CASE WHEN upper(coalesce(s.vserver_state, '')) <> 'UP' THEN ' (down)' ELSE '' END,
                              ', ') FILTER (WHERE s.vserver_type = 'vpn') AS gateways,
                   count(DISTINCT (s.backend_ip, s.backend_port)) FILTER (WHERE s.backend_ip IS NOT NULL) AS backends,
                   count(DISTINCT (s.backend_ip, s.backend_port))
                       FILTER (WHERE upper(coalesce(s.backend_state, '')) = 'UP') AS backends_up
            FROM front_end_services s
            WHERE NOT s.retired AND s.vip = p.int_ip
              AND (s.vport IS NULL OR cardinality(p.ports) = 0 OR 'all' = ANY(p.ports)
                   OR EXISTS (SELECT 1 FROM unnest(p.ports) sp
                              WHERE sp ~ '^(tcp|udp|sctp)/\d+(-\d+)?$' AND s.vport ~ '^\d+$'
                                AND s.vport::int BETWEEN split_part(split_part(sp, '/', 2), '-', 1)::int
                                    AND coalesce(nullif(split_part(split_part(sp, '/', 2), '-', 2), ''),
                                                 split_part(split_part(sp, '/', 2), '-', 1))::int))
        ) fb ON TRUE
        -- the same virtual servers, followed through any load balancer behind them to the servers at the end
        LEFT JOIN LATERAL (
            WITH RECURSIVE h AS (
                SELECT s.backend_ip, s.backend_port, s.backend_state,
                       upper(coalesce(s.vserver_state, '')) = 'UP' AS ok, 1 AS depth
                FROM front_end_services s
                WHERE NOT s.retired AND s.vip = p.int_ip AND s.backend_ip IS NOT NULL
                  AND (s.vport IS NULL OR cardinality(p.ports) = 0 OR 'all' = ANY(p.ports)
                       OR EXISTS (SELECT 1 FROM unnest(p.ports) sp
                              WHERE sp ~ '^(tcp|udp|sctp)/\d+(-\d+)?$' AND s.vport ~ '^\d+$'
                                AND s.vport::int BETWEEN split_part(split_part(sp, '/', 2), '-', 1)::int
                                    AND coalesce(nullif(split_part(split_part(sp, '/', 2), '-', 2), ''),
                                                 split_part(split_part(sp, '/', 2), '-', 1))::int))
                UNION
                SELECT s.backend_ip, s.backend_port, s.backend_state,
                       h.ok AND upper(coalesce(h.backend_state, '')) = 'UP'
                            AND upper(coalesce(s.vserver_state, '')) = 'UP', h.depth + 1
                FROM h JOIN front_end_services s ON NOT s.retired AND s.vip = h.backend_ip AND s.backend_ip IS NOT NULL
                 AND (s.vport IS NULL OR h.backend_port IS NULL OR s.vport = h.backend_port)
                WHERE h.depth < 4)
            SELECT count(DISTINCT (h.backend_ip, h.backend_port)) AS backends,
                   count(DISTINCT (h.backend_ip, h.backend_port))
                       FILTER (WHERE h.ok AND upper(coalesce(h.backend_state, '')) = 'UP') AS backends_up,
                   max(h.depth) AS hops,
                   string_agg(DISTINCT coalesce(
                       (SELECT x.hostname FROM assets x WHERE x.source = 'falcon' AND NOT x.retired
                          AND h.backend_ip = ANY (x.ips) ORDER BY x.last_seen DESC NULLS LAST LIMIT 1),
                       (SELECT l.display_name FROM lm_devices l WHERE NOT l.retired AND h.backend_ip = ANY (l.ips)
                        LIMIT 1), h.backend_ip) || coalesce(':' || h.backend_port, '')
                       || CASE WHEN upper(coalesce(h.backend_state, '')) <> 'UP' THEN ' (down)'
                               WHEN NOT h.ok THEN ' (load balancer down)' ELSE '' END, ', ') AS ends
            FROM h
            WHERE NOT EXISTS (SELECT 1 FROM front_end_services s2 WHERE NOT s2.retired AND s2.vip = h.backend_ip
                                AND (s2.vport IS NULL OR h.backend_port IS NULL OR s2.vport = h.backend_port))
        ) fc ON TRUE
        LEFT JOIN LATERAL (SELECT a.hostname, a.last_seen, a.source_asset_id AS aid FROM assets a
                           WHERE a.source = 'falcon' AND NOT a.retired AND p.int_ip = ANY(a.ips)
                           ORDER BY a.last_seen DESC NULLS LAST LIMIT 1) fa ON TRUE
        LEFT JOIN LATERAL (SELECT l.display_name, l.last_data_at,
                                  (coalesce(l.host_status, '') ILIKE 'normal'
                                   OR l.last_data_at > now() - interval '2 days') AS live
                           FROM lm_devices l WHERE NOT l.retired AND p.int_ip = ANY(l.ips)
                           ORDER BY 3 DESC, l.last_data_at DESC NULLS LAST LIMIT 1) lm ON TRUE
        LEFT JOIN LATERAL (SELECT a.hostname, a.last_seen FROM assets a
                           WHERE a.source = 'falcon_unmanaged' AND NOT a.retired AND p.int_ip = ANY(a.ips)
                           ORDER BY a.last_seen DESC NULLS LAST LIMIT 1) fu ON TRUE
        LEFT JOIN LATERAL (SELECT a.hostname, a.last_seen FROM assets a
                           WHERE a.source = 'falcon' AND a.retired AND p.int_ip = ANY(a.ips)
                           ORDER BY a.last_seen DESC NULLS LAST LIMIT 1) fr ON TRUE
        LEFT JOIN LATERAL (SELECT l.display_name, l.last_data_at FROM lm_devices l
                           WHERE l.retired AND p.int_ip = ANY(l.ips)
                           ORDER BY l.last_data_at DESC NULLS LAST LIMIT 1) lr ON TRUE
        CROSS JOIN LATERAL (SELECT CASE
            WHEN fe.name IS NOT NULL THEN 'Front end'
            WHEN p.int_ip !~ '^\d{1,3}(\.\d{1,3}){3}$' THEN 'Not checked'
            WHEN fa.last_seen > now() - interval '7 days' OR lm.live THEN 'Live'
            WHEN fu.last_seen > now() - interval '7 days' THEN 'Live, unmanaged'
            WHEN fa.last_seen IS NOT NULL OR fa.hostname IS NOT NULL OR lm.display_name IS NOT NULL
                 OR fu.last_seen IS NOT NULL THEN 'Stale'
            WHEN fr.last_seen IS NOT NULL OR fr.hostname IS NOT NULL OR lr.display_name IS NOT NULL THEN 'Retired'
            ELSE 'Unknown' END AS target_state) t
        CROSS JOIN LATERAL (SELECT coalesce(extract(epoch FROM now() - min(first_seen)) / 86400, 0) AS days
                            FROM server_listen_ports) lh
        LEFT JOIN LATERAL (
            SELECT count(*) AS ports_checked,
                   count(*) FILTER (WHERE EXISTS (
                       SELECT 1 FROM server_listen_ports lp
                       WHERE lp.aid = fa.aid AND lp.protocol = split_part(sp, '/', 1)
                         AND lp.port BETWEEN r.lo AND r.hi AND lp.last_seen > now() - interval '35 days'))
                       AS ports_seen
            FROM unnest(p.ports) sp
            CROSS JOIN LATERAL (SELECT split_part(split_part(sp, '/', 2), '-', 1)::int AS lo,
                                       coalesce(nullif(split_part(split_part(sp, '/', 2), '-', 2), ''),
                                                split_part(split_part(sp, '/', 2), '-', 1))::int AS hi) r
            WHERE sp ~ '^(tcp|udp|sctp)/\d+(-\d+)?$'
        ) pc ON TRUE
        CROSS JOIN LATERAL (SELECT CASE
            WHEN fe.name IS NOT NULL THEN 'Front end'
            WHEN fa.aid IS NULL OR coalesce(fa.last_seen < now() - interval '7 days', TRUE) THEN 'No sensor'
            WHEN 'all' = ANY(p.ports) THEN 'All ports'
            WHEN coalesce(pc.ports_checked, 0) = 0 THEN 'Unknown ports'
            WHEN pc.ports_seen = pc.ports_checked THEN 'Listening'
            WHEN pc.ports_seen > 0 THEN 'Partly seen'
            ELSE 'Not seen' END AS port_state, pc.ports_seen, pc.ports_checked) pt
        CROSS JOIN LATERAL (SELECT EXISTS (
            SELECT 1 FROM published_services o
            WHERE NOT o.retired AND coalesce(p.ext_ip, '') <> '' AND o.ext_ip = p.ext_ip
              AND (o.ext_port IS NOT DISTINCT FROM p.ext_port OR o.ext_port IS NULL OR p.ext_port IS NULL)
              AND lower(coalesce(o.protocol, 'tcp')) = lower(coalesce(p.protocol, 'tcp'))
              AND o.object_name IS DISTINCT FROM p.object_name AND o.int_ip <> p.int_ip
              AND (o.device_scope && p.device_scope OR coalesce(cardinality(o.device_scope), 0) = 0
                   OR coalesce(cardinality(p.device_scope), 0) = 0)
        ) AS conflict) c
    ) x;
    """,
    # Every address in our public ranges (public_ranges) that Hadrian has (or had), a firewall rule publishes (or
    # did), or a load balancer serves directly, with the path to what answers on premises: the firewall rules on it
    # (published_checks, with the front end's backends where the collector reads it) and any NetScaler virtual
    # server on the address itself. path_state:
    #   Traced                  a current rule with a live target, a Gateway vserver UP (it ends the connection),
    #                           or a server UP at the end of the load balancer
    #                           chain (ends_at: external ADC -> internal ADC -> servers, followed up to 4 hops)
    #   Nothing live behind it  current rules / virtual servers, but every target or end server retired, stale,
    #                           unknown or down
    #   Rule removed            only rules since removed published it (removed_paths says where it went)
    #   Outbound only           nothing publishes it, but managed hosts send from it (Falcon's external IP, seen in
    #                           7 days): an egress / SNAT address the scan finds, not a way in (owner, 2026-12-26)
    #   No rule found           nothing we collect publishes it: find the path (another firewall, routed directly)
    # Ranges in a rule's external address (a-b) match the addresses inside them. Live Hadrian assets only count as
    # "seen"; archived ones are listed separately.
    r"""
    CREATE VIEW public_address_paths AS
    WITH c AS MATERIALIZED (SELECT * FROM published_checks WHERE coalesce(ext_ip, '') <> ''),
    hx AS MATERIALIZED (SELECT e.name, e.retired, e.ports, e.last_seen, x.ip FROM external_assets e
                        CROSS JOIN LATERAL unnest(e.ips) x(ip) WHERE e.source = 'hadrian'),
    fe AS MATERIALIZED (SELECT source_name, vserver, vserver_type, vip, vport, backend_ip, backend_port,
                               backend_state, upper(coalesce(vserver_state, '')) = 'UP' AS vs_up
                        FROM front_end_services WHERE NOT retired),
    addr AS (
        SELECT DISTINCT y.ip FROM (
            SELECT CASE WHEN v ~ '^\d{1,3}(\.\d{1,3}){3}$' THEN v::inet END AS ip FROM (
                SELECT ip AS v FROM hx
                UNION SELECT ext_ip FROM c
                UNION SELECT vip FROM front_end_services WHERE NOT retired) u) y
        WHERE y.ip IS NOT NULL)
    SELECT a.ip, g.name AS range_name,
           h.assets AS hadrian_assets, h.archived AS hadrian_archived, h.ports AS hadrian_ports,
           h.last_seen AS hadrian_last_seen,
           CASE WHEN h.assets IS NOT NULL THEN 'Yes' WHEN h.archived IS NOT NULL THEN 'Archived only' ELSE 'No' END
               AS hadrian_sees,
           nullif(concat_ws('; ', r.paths, CASE WHEN v.vservers > 0 THEN 'NetScaler ' || v.names || ' (' ||
                  v.backends_up || ' of ' || v.backends || ' first-hop backends up)' END), '') AS path,
           ch.servers AS ends_at, ch.servers_up, ch.servers_n, ch.hops,
           r.issues, r.removed_paths, r.removed_at, r.sites, eg.hosts AS egress_hosts, eg.names AS egress_names,
           CASE WHEN r.live_ok_plain > 0 OR ch.servers_up > 0 OR v.gateway_up THEN 'Traced'
                WHEN r.live_rules > 0 OR v.vservers > 0 OR ch.servers_n > 0 THEN 'Nothing live behind it'
                WHEN r.removed_rules > 0 THEN 'Rule removed'
                WHEN eg.hosts > 0 THEN 'Outbound only'
                ELSE 'No rule found' END AS path_state
    FROM addr a
    CROSS JOIN LATERAL (SELECT pr.name FROM public_ranges pr WHERE a.ip <<= pr.cidr
                        ORDER BY masklen(pr.cidr) DESC LIMIT 1) g
    LEFT JOIN LATERAL (
        SELECT string_agg(DISTINCT hx.name, ', ') FILTER (WHERE NOT hx.retired) AS assets,
               string_agg(DISTINCT hx.name, ', ') FILTER (WHERE hx.retired) AS archived,
               max(hx.last_seen) AS last_seen,
               (SELECT array_agg(DISTINCT pt ORDER BY pt) FROM hx h2 CROSS JOIN LATERAL unnest(h2.ports) pt
                WHERE NOT h2.retired AND h2.ip = host(a.ip)) AS ports
        FROM hx WHERE hx.ip = host(a.ip)) h ON TRUE
    LEFT JOIN LATERAL (
        SELECT count(*) FILTER (WHERE NOT c.retired) AS live_rules,
               -- a live target that isn't a load balancer we read (those are judged by the servers at the end of
               -- the chain, ch below; a front end only named in config counts as live here)
               count(*) FILTER (WHERE NOT c.retired AND NOT c.issues && ARRAY['Target retired', 'Target stale',
                   'Target unknown', 'Front end down', 'No live backend', 'Port not on front end']
                   AND (NOT EXISTS (SELECT 1 FROM fe WHERE fe.vip = c.int_ip) OR c.fe_gateway_up)) AS live_ok_plain,
               string_agg(DISTINCT concat(coalesce(c.object_name, c.rule_name), ':' || c.ext_port, ' → ',
                   coalesce(c.target_name, c.int_ip), ':' || c.int_port,
                   CASE WHEN c.fe_gateway_up THEN ' (Gateway, ends here)' END,
                   CASE WHEN c.fe_vservers > 0 AND (c.fe_backends > 0 OR NOT c.fe_gateway_up)
                        THEN ' (' || c.fe_backends_up || ' of ' || c.fe_backends || ' servers up)' END), '; ')
                   FILTER (WHERE NOT c.retired) AS paths,
               string_agg(DISTINCT c.verdict, ', ') FILTER (WHERE NOT c.retired AND c.verdict <> 'OK') AS issues,
               count(*) FILTER (WHERE c.retired) AS removed_rules,
               string_agg(DISTINCT concat(coalesce(c.object_name, c.rule_name), ' → ',
                   coalesce(c.target_name, c.int_ip)), '; ') FILTER (WHERE c.retired) AS removed_paths,
               max(c.collected_at) FILTER (WHERE c.retired) AS removed_at,
               string_agg(DISTINCT c.site_label, ', ') AS sites
        FROM c
        WHERE c.ext_ip = host(a.ip)
           OR CASE WHEN c.ext_ip ~ '^\d{1,3}(\.\d{1,3}){3}-\d{1,3}(\.\d{1,3}){3}$'
                   THEN a.ip BETWEEN split_part(c.ext_ip, '-', 1)::inet AND split_part(c.ext_ip, '-', 2)::inet
                   ELSE FALSE END) r ON TRUE
    LEFT JOIN LATERAL (
        SELECT count(DISTINCT (s.vserver_type, s.vserver)) AS vservers,
               coalesce(bool_or(s.vserver_type = 'vpn' AND upper(coalesce(s.vserver_state, '')) = 'UP'), FALSE)
                   AS gateway_up,
               string_agg(DISTINCT CASE WHEN s.vserver_type = 'vpn' THEN 'Gateway ' ELSE '' END || s.vserver
                          || coalesce(':' || s.vport, ''), ', ') AS names,
               count(DISTINCT (s.backend_ip, s.backend_port)) FILTER (WHERE s.backend_ip IS NOT NULL) AS backends,
               count(DISTINCT (s.backend_ip, s.backend_port))
                   FILTER (WHERE upper(coalesce(s.backend_state, '')) = 'UP') AS backends_up
        FROM front_end_services s WHERE NOT s.retired AND s.vip = host(a.ip)) v ON TRUE
    -- Through the load balancers to the servers at the end: start at the virtual servers on the address itself and
    -- on each current rule's internal address; a backend that is another virtual server's address (external ADC ->
    -- internal ADC) is followed on, its port matching, up to 4 hops. ends_at = the last hop's backends (name from
    -- Falcon or LogicMonitor where one holds the address; "(down)" = the load balancer's monitor says not UP;
    -- "(load balancer down)" = a virtual server or hop on the way isn't UP). servers_up needs every hop UP.
    LEFT JOIN LATERAL (
        WITH RECURSIVE h AS (
            SELECT s.backend_ip, s.backend_port, s.backend_state, s.vs_up AS ok, 1 AS depth
            FROM fe s
            WHERE s.backend_ip IS NOT NULL
              AND (s.vip = host(a.ip) OR s.vip IN (SELECT c.int_ip FROM c WHERE NOT c.retired AND (c.ext_ip = host(a.ip)
                    OR CASE WHEN c.ext_ip ~ '^\d{1,3}(\.\d{1,3}){3}-\d{1,3}(\.\d{1,3}){3}$'
                            THEN a.ip BETWEEN split_part(c.ext_ip, '-', 1)::inet AND split_part(c.ext_ip, '-', 2)::inet
                            ELSE FALSE END)))
            UNION
            SELECT s.backend_ip, s.backend_port, s.backend_state,
                   h.ok AND upper(coalesce(h.backend_state, '')) = 'UP' AND s.vs_up, h.depth + 1
            FROM h JOIN fe s ON s.vip = h.backend_ip AND s.backend_ip IS NOT NULL
             AND (s.vport IS NULL OR h.backend_port IS NULL OR s.vport = h.backend_port)
            WHERE h.depth < 4)
        SELECT string_agg(DISTINCT coalesce(nm.name, h.backend_ip) || coalesce(':' || h.backend_port, '')
                          || CASE WHEN upper(coalesce(h.backend_state, '')) <> 'UP' THEN ' (down)'
                                  WHEN NOT h.ok THEN ' (load balancer down)' ELSE '' END,
                          ', ') AS servers,
               count(DISTINCT (h.backend_ip, h.backend_port))
                   FILTER (WHERE h.ok AND upper(coalesce(h.backend_state, '')) = 'UP') AS servers_up,
               count(DISTINCT (h.backend_ip, h.backend_port)) AS servers_n, max(h.depth) AS hops
        FROM h
        LEFT JOIN LATERAL (SELECT coalesce(
            (SELECT x.hostname FROM assets x WHERE x.source = 'falcon' AND NOT x.retired AND h.backend_ip = ANY (x.ips)
             ORDER BY x.last_seen DESC NULLS LAST LIMIT 1),
            (SELECT l.display_name FROM lm_devices l WHERE NOT l.retired AND h.backend_ip = ANY (l.ips) LIMIT 1))
            AS name) nm ON TRUE
        -- the end of the chain only: a backend no virtual server listens on (on its port)
        WHERE NOT EXISTS (SELECT 1 FROM fe s2 WHERE s2.vip = h.backend_ip
                            AND (s2.vport IS NULL OR h.backend_port IS NULL OR s2.vport = h.backend_port))
    ) ch ON TRUE
    LEFT JOIN LATERAL (
        SELECT count(*) AS hosts,
               string_agg(x.hostname, ', ' ORDER BY x.hostname) FILTER (WHERE x.rn <= 5)
                   || CASE WHEN count(*) > 5 THEN ' +' || (count(*) - 5) ELSE '' END AS names
        FROM (SELECT hostname, row_number() OVER (ORDER BY hostname) AS rn FROM assets
              WHERE source = 'falcon' AND NOT retired AND external_ip = host(a.ip)
                AND last_seen > now() - interval '7 days') x
    ) eg ON TRUE;
    """,
    # --- Attack surface change log (2026-12-24) -----------------------------
    # What the nightly tables overwrite in place, recorded as it changes, so tightening work leaves a trace:
    #   published_services (collector, before its upsert): a service's source scope or reach changed
    #     change = 'Narrowed' | 'Widened'; before / after = scope (unrestricted .. strict) or reach (internet / wan)
    #   asset_exposure (collector, before it replaces the table): a host's tier or published flag changed
    #     change = 'Less exposed' | 'More exposed'; before / after = "Public, published" etc.
    # Added / removed services and assets aren't logged here: attack_surface_items has their first / last seen.
    # Rows are never updated; a change that flips back logs twice.
    """
    CREATE TABLE IF NOT EXISTS attack_surface_changes (
        id            BIGSERIAL PRIMARY KEY,
        changed_at    TIMESTAMPTZ NOT NULL,      -- the run that saw it
        object_type   TEXT NOT NULL,             -- Published service | Host
        object_key    TEXT NOT NULL,             -- source_name|service_key, or the Falcon aid
        item          TEXT NOT NULL,             -- what a person reads: "ext -> int:port", hostname
        detail        TEXT,                      -- rule / object, or why the tier changed
        attribute     TEXT NOT NULL,             -- scope | reach | exposure
        change        TEXT NOT NULL,             -- Narrowed | Widened | Less exposed | More exposed
        before        TEXT,
        after         TEXT,
        server        TEXT,
        site_label    TEXT NOT NULL
    );
    """,
    "CREATE INDEX IF NOT EXISTS idx_attack_surface_changes_at ON attack_surface_changes (changed_at);",
    # --- Attack surface items (Attack surface dashboard, 2026-12-23) ------
    # One row per thing that makes up the attack surface: published service, unused VIP, external asset, external
    # risk. opened = when it was first seen (first found, for a risk); closed = when it went away (a retired row's
    # last collection, a risk's fix date), NULL while live. measures = the counts it belongs to (dashboard keys),
    # by its CURRENT attributes: a service's scope today is applied to its whole history, since the collector
    # overwrites it. history_from = the first day its source was collected: before that "not seen" means "not
    # looked", so the dashboard shows no past count and counts nothing seen on that day as added.
    # Hadrian assets retire when they stop coming back OR are archived (zzArchive): closed covers both. Risks
    # accepted (SUPPRESSED) or expired are left out: they have no reliable date.
    r"""
    CREATE VIEW attack_surface_items AS
    WITH base AS (
        SELECT (SELECT min(first_seen)::date FROM published_services) AS pub,
               (SELECT min(first_seen)::date FROM published_unused) AS unused,
               (SELECT min(started_at)::date FROM collector_runs
                WHERE collector = 'hadrian' AND status IN ('ok', 'partial')) AS ext
    )
    SELECT 'Published service'::text AS kind,
           CASE WHEN p.exposure_reach = 'wan' THEN ARRAY['pub_wan']
                ELSE ARRAY['pub_internet', 'pub_' || p.scope] END AS measures,
           coalesce(nullif(p.ext_ip, ''), '?') || coalesce(':' || p.ext_port, '') || ' -> '
               || p.int_ip || coalesce(':' || p.int_port, '') AS item,
           concat_ws(' / ', 'rule ' || p.rule_id || coalesce(' ' || p.rule_name, ''), p.object_name,
                     nullif(array_to_string(p.services, ', '), '')) AS detail,
           CASE WHEN p.exposure_reach = 'wan' THEN 'WAN only' WHEN p.scope = 'unrestricted' THEN 'Unrestricted'
                WHEN p.scope = 'geo' THEN 'Geo-restricted' WHEN p.scope = 'broad' THEN 'Broad'
                ELSE 'Strict' END AS rating,
           srv.name AS server, tm.teams AS team, p.site_label,
           p.first_seen AS opened, CASE WHEN p.retired THEN p.collected_at END AS closed,
           NOT p.retired AS live, base.pub AS history_from
    FROM published_exposure p CROSS JOIN base
    LEFT JOIN LATERAL (SELECT coalesce(
        (SELECT a.hostname FROM assets a WHERE a.source = 'falcon' AND NOT a.retired AND p.int_ip = ANY(a.ips)
         ORDER BY a.last_seen DESC NULLS LAST LIMIT 1),
        (SELECT l.display_name FROM lm_devices l WHERE NOT l.retired AND p.int_ip = ANY(l.ips) LIMIT 1)) AS name) srv
        ON TRUE
    LEFT JOIN LATERAL (SELECT string_agg(DISTINCT trim(t), ', ') AS teams FROM lm_devices l
                       CROSS JOIN LATERAL unnest(string_to_array(l.team, ',')) t
                       WHERE NOT l.retired AND trim(t) <> '' AND l.host_key = lower(split_part(srv.name, '.', 1))) tm
        ON TRUE
    UNION ALL
    SELECT 'Unused VIP', ARRAY['pub_unused'], u.object_name,
           concat_ws(' / ', coalesce(nullif(u.ext_ip, ''), '?') || coalesce(':' || u.ext_port, '') || ' -> '
                     || coalesce(u.int_addr, '?'), u.container),
           initcap(u.reason), NULL, NULL, u.site_label,
           u.first_seen, CASE WHEN u.retired THEN u.collected_at END, NOT u.retired, base.unused
    FROM published_unused u CROSS JOIN base
    UNION ALL
    SELECT 'External asset', ARRAY['ext_assets'], e.name,
           concat_ws(' / ', nullif(array_to_string(e.ips, ', '), ''), nullif(array_to_string(e.ports, ', '), ''),
                     nullif(array_to_string(e.technologies, ', '), '')),
           e.asset_type, NULL, NULL, e.site_label,
           coalesce(e.first_seen, e.collected_at), CASE WHEN e.retired THEN e.collected_at END, NOT e.retired, base.ext
    FROM external_assets e CROSS JOIN base
    UNION ALL
    SELECT 'External risk',
           array_remove(ARRAY['ext_open',
                              CASE WHEN v.risk_type IN ('Verified', 'UnpatchedTechnology', 'InfectedDevice')
                                   THEN 'ext_confirmed' END,
                              CASE WHEN v.severity IN ('critical', 'high') THEN 'ext_crit_high' END], NULL),
           v.title, concat_ws(' / ', v.hostname, v.plugin_family),
           initcap(v.severity) || CASE WHEN v.risk_type IN ('Verified', 'UnpatchedTechnology', 'InfectedDevice')
                                       THEN ' (confirmed)' ELSE ' (unverified)' END,
           v.hostname, NULL, v.site_label,
           v.first_found, CASE WHEN v.state = 'FIXED' THEN v.last_fixed END, v.state IN ('OPEN', 'REOPENED'), base.ext
    FROM vuln_findings v CROSS JOIN base
    WHERE v.source = 'hadrian' AND v.state IN ('OPEN', 'REOPENED', 'FIXED');
    """,
    # --- Exposure per host (collectors/asset_exposure.py, nightly) --------
    # One row per managed Falcon host: how exposed it is, by the CVE watch's rules (cve_watch.classify_exposure:
    # firewall / load balancer config, the external scan matched through internal DNS, Falcon's internet-exposure
    # flag, DMZ rules). Replaced whole each run. The dashboards' Exposure filter reads it, and the rollup copies
    # it onto the dash_* tables and daily_exposure_* (owner, 2026-12-18: filter vuln management by exposure).
    """
    CREATE TABLE IF NOT EXISTS asset_exposure (
        aid             TEXT PRIMARY KEY,
        host_key        TEXT,
        hostname        TEXT,
        site_label      TEXT,
        product_type    TEXT,
        tier            TEXT NOT NULL,          -- Public | Possibly public | Internal
        published       BOOLEAN NOT NULL,       -- a firewall rule (not WAN-only) reaches it, directly or via a front end
        published_via   TEXT[],                 -- firewall | front end (load balancer vserver)
        published_scope TEXT,                   -- broadest source scope of those rules (unrestricted .. strict)
        reason          TEXT,
        external_names  TEXT[],
        computed_at     TIMESTAMPTZ NOT NULL
    );
    """,
    "CREATE INDEX IF NOT EXISTS idx_asset_exposure_exposed ON asset_exposure (aid) WHERE tier <> 'Internal' OR published;",
    # Open findings on exposed assets per day (only Public / Possibly public / published hosts, plus Hadrian's
    # external risks as Public): the vuln trend charts when the Exposure filter isn't All. Tier as of each night.
    """
    CREATE TABLE IF NOT EXISTS daily_exposure_metrics (
        snapshot_date   DATE NOT NULL,
        site_label      TEXT NOT NULL,
        tier            TEXT NOT NULL,
        published       BOOLEAN NOT NULL,
        severity        TEXT NOT NULL,
        open_n          BIGINT NOT NULL,
        remote_no_auth  BIGINT NOT NULL,
        kev             BIGINT NOT NULL,
        sla_breach      BIGINT NOT NULL,
        PRIMARY KEY (snapshot_date, site_label, tier, published, severity)
    );
    """,
    # opened / fixed per event day on exposed assets, as daily_vuln_flow_metrics (recomputed over the flow
    # lookback with the current night's tiers)
    """
    CREATE TABLE IF NOT EXISTS daily_exposure_flow (
        snapshot_date   DATE NOT NULL,
        site_label      TEXT NOT NULL,
        tier            TEXT NOT NULL,
        published       BOOLEAN NOT NULL,
        severity        TEXT NOT NULL,
        opened          BIGINT NOT NULL,
        fixed           BIGINT NOT NULL,
        opened_new_host BIGINT NOT NULL,
        PRIMARY KEY (snapshot_date, site_label, tier, published, severity)
    );
    """,
    # Open findings per night by age band and device type (vuln_age.py), with the exposure columns so the
    # Vulnerability Management age table's 7-day trend follows the same filters as its counts. Every open finding
    # (no last-seen cut-off), as dash_vuln_site_summary and the page's headline tiles count them.
    """
    CREATE TABLE IF NOT EXISTS daily_vuln_age_metrics (
        snapshot_date   DATE NOT NULL,
        site_label      TEXT NOT NULL,
        device_type     TEXT NOT NULL,
        severity        TEXT NOT NULL,
        age_band        TEXT NOT NULL,
        exp_tier        TEXT NOT NULL,
        exp_published   BOOLEAN NOT NULL,
        n               BIGINT NOT NULL,
        PRIMARY KEY (snapshot_date, site_label, device_type, severity, age_band, exp_tier, exp_published)
    );
    """,
    # --- CVE watch (cve_watch.py, every 30 min) ---------------------------
    # One row per server in a watch (e.g. the IIS servers for an IIS CVE): its patch
    # status for the watch's CVEs and how exposed it is. cve_watch.py only writes these
    # three tables (it never runs ensure_schema, so it can't block the nightly run);
    # deploy.sh creates them. Labels are stored as shown on the dashboard.
    """
    CREATE TABLE IF NOT EXISTS cve_watch_hosts (
        watch             TEXT NOT NULL,
        host_key          TEXT NOT NULL,        -- short lower-case hostname, as lm_devices / assets
        hostname          TEXT,
        aid               TEXT,                 -- Falcon sensor, if one matched
        lm_device_ids     BIGINT[],
        source            TEXT NOT NULL,        -- 'LogicMonitor' | 'Falcon only'
        site_label        TEXT NOT NULL,
        team              TEXT,
        patch_group       TEXT,
        patch_deadline    TIMESTAMPTZ,
        os                TEXT,
        status            TEXT NOT NULL,        -- Vulnerable | Patched | No finding | Not assessed | Sensor stale | No sensor
        status_detail     TEXT,
        open_cves         TEXT[],
        fixed_cves        TEXT[],
        fix_titles        TEXT[],
        exposure          TEXT NOT NULL,        -- Public | Possibly public | Internal
        exposure_reason   TEXT,
        external_names    TEXT[],               -- hostnames the external scan lists that were tied to this server
        sensor_last_seen  TIMESTAMPTZ,
        vulnerable_since  TIMESTAMPTZ,          -- earliest open finding for the watch's CVEs
        patched_at        TIMESTAMPTZ,          -- latest closed finding
        alerted_at        TIMESTAMPTZ,          -- Pushover sent for this episode; cleared when it no longer qualifies
        first_seen        TIMESTAMPTZ NOT NULL DEFAULT now(),
        checked_at        TIMESTAMPTZ NOT NULL,
        retired           BOOLEAN NOT NULL DEFAULT FALSE,
        PRIMARY KEY (watch, host_key)
    );
    """,
    "ALTER TABLE cve_watch_hosts ADD COLUMN IF NOT EXISTS reboot_required BOOLEAN;",   # Falcon, live per run
    # open CVE with no update for the server's OS (cve_watch fixed_by.<cve>.no_fix_builds)
    "ALTER TABLE cve_watch_hosts ADD COLUMN IF NOT EXISTS no_fix BOOLEAN NOT NULL DEFAULT FALSE;",
    # Per run: hosts by exposure x status x team (the progress chart). team is the server's team
    # string as stored ("A, B" when several; '(no team)'); NULL on rows from before the team split.
    """
    CREATE TABLE IF NOT EXISTS cve_watch_counts (
        watch       TEXT NOT NULL,
        checked_at  TIMESTAMPTZ NOT NULL,
        exposure    TEXT NOT NULL,
        status      TEXT NOT NULL,
        team        TEXT,
        hosts       INTEGER NOT NULL
    );
    """,
    "ALTER TABLE cve_watch_counts ADD COLUMN IF NOT EXISTS team TEXT;",
    # the donut slice (Unpatched / Restart pending / No fix / Patched / No finding / Can't tell); NULL before 2026-12-11 pm
    "ALTER TABLE cve_watch_counts ADD COLUMN IF NOT EXISTS slice TEXT;",
    "ALTER TABLE cve_watch_counts DROP CONSTRAINT IF EXISTS cve_watch_counts_pkey;",   # team joined the grain
    "CREATE INDEX IF NOT EXISTS idx_cve_watch_counts ON cve_watch_counts (watch, checked_at);",
    # Per CVE: how many Falcon findings exist estate-wide. Zero = Spotlight isn't
    # assessing that CVE yet, so "No finding" means nothing for it.
    """
    CREATE TABLE IF NOT EXISTS cve_watch_cves (
        watch        TEXT NOT NULL,
        cve_id       TEXT NOT NULL,
        open_hosts   INTEGER NOT NULL,
        fixed_hosts  INTEGER NOT NULL,
        checked_at   TIMESTAMPTZ NOT NULL,
        PRIMARY KEY (watch, cve_id)
    );
    """,
    # While Spotlight isn't assessing a CVE: LogicMonitor servers judged by the watch's fixed_by
    # rule (Windows build / installed KB). NULL when no rule applies.
    "ALTER TABLE cve_watch_cves ADD COLUMN IF NOT EXISTS by_build_missing INTEGER;",
    "ALTER TABLE cve_watch_cves ADD COLUMN IF NOT EXISTS by_build_fixed INTEGER;",
    "ALTER TABLE cve_watch_cves ADD COLUMN IF NOT EXISTS by_build_unknown INTEGER;",
    # Where a watch's server came into scope: 'Falcon', 'LogicMonitor' or 'Falcon + LogicMonitor' for a
    # role-scoped watch (server_roles), NULL for a watch scoped by LogicMonitor category alone
    "ALTER TABLE cve_watch_hosts ADD COLUMN IF NOT EXISTS scope_evidence TEXT;",
    # collectors/server_roles.py: role processes seen starting on each Falcon host (NG-SIEM), accumulated
    # across runs so a long-running service still counts after its start falls out of the search window
    """
    CREATE TABLE IF NOT EXISTS server_role_processes (
        aid         TEXT NOT NULL,
        process     TEXT NOT NULL,          -- lower-case image name
        first_seen  TIMESTAMPTZ NOT NULL DEFAULT now(),
        last_seen   TIMESTAMPTZ NOT NULL,   -- end of the search window it was last found in
        PRIMARY KEY (aid, process)
    );
    """,
    # One row per server and role (server_roles.py DEFAULT_ROLES + config). evidence: what showed it, e.g.
    # 'process:w3wp.exe', 'app:Microsoft Corporation Internet Information Services', 'lm:MicrosoftIIS'
    """
    CREATE TABLE IF NOT EXISTS server_roles (
        host_key    TEXT NOT NULL,          -- short lower-case hostname, as lm_devices / assets
        role        TEXT NOT NULL,
        aid         TEXT,                   -- Falcon sensor; NULL for a LogicMonitor-only server
        hostname    TEXT,
        evidence    TEXT[] NOT NULL,
        sources     TEXT[] NOT NULL,        -- 'falcon' and / or 'lm'
        first_seen  TIMESTAMPTZ NOT NULL DEFAULT now(),
        last_seen   TIMESTAMPTZ NOT NULL,
        retired     BOOLEAN NOT NULL DEFAULT FALSE,
        PRIMARY KEY (host_key, role)
    );
    """,
    "CREATE INDEX IF NOT EXISTS idx_server_roles_role ON server_roles (role) WHERE NOT retired;",
]


def sync_sla_policy(cur, cfg: Dict[str, Any]) -> None:
    """
    Upserts sla_policy from config.yaml's reporting.sla_days (falling back
    to cvss.DEFAULT_SLA_DAYS for any severity not specified). This is what
    fact_vuln_findings_current's sla_breach/sla_threshold_days and
    rollup_daily_metrics.py's SLA/MTTR queries actually read -- change the
    config value, re-run any script that calls ensure_schema(), and every
    query from that point on uses the new threshold.
    """
    configured = cfg.get("reporting", {}).get("sla_days") or {}
    thresholds = {**cvss.DEFAULT_SLA_DAYS, **configured}
    for severity, days in thresholds.items():
        cur.execute(
            """
            INSERT INTO sla_policy (severity, threshold_days, updated_at)
            VALUES (%s, %s, now())
            ON CONFLICT (severity) DO UPDATE SET
                threshold_days = EXCLUDED.threshold_days,
                updated_at = now();
            """,
            (severity, days),
        )


def sync_sites(cur, cfg: Dict[str, Any]) -> None:
    """sites table <- config.yaml sites (+ Ungrouped). Sites removed from
    config are deleted here; their historical rows keep their label."""
    rows = [(s["key"], s.get("label", s["key"]), s.get("contacts")) for s in cfg.get("sites", []) or []]
    rows.append(("UNGROUPED", cfg.get("ungrouped_label", "Ungrouped"), None))
    keys = [r[0] for r in rows]
    cur.execute("DELETE FROM sites WHERE NOT (site_tag = ANY(%s))", (keys,))
    for key, label, contacts in rows:
        # label is UNIQUE: clear a clashing old row (label moved between keys) first
        cur.execute("DELETE FROM sites WHERE site_label = %s AND site_tag <> %s", (label, key))
        cur.execute(
            """INSERT INTO sites (site_tag, site_label, contacts, synced_at) VALUES (%s,%s,%s,now())
               ON CONFLICT (site_tag) DO UPDATE SET site_label = EXCLUDED.site_label,
                   contacts = EXCLUDED.contacts, synced_at = now()""",
            (key, label, contacts),
        )


def ensure_schema(cfg: Dict[str, Any]) -> None:
    conn = pg_connect(cfg)
    cur = conn.cursor()
    # serialise concurrent ensure_schema calls (cron overlap) -- DDL races otherwise
    cur.execute("SELECT pg_advisory_xact_lock(727274)")
    remediation_roles = remediation_access.set_aside(cur)   # its views would block the DDL below
    for stmt in DDL_STATEMENTS:
        cur.execute(stmt)
    sync_sla_policy(cur, cfg)
    sync_sites(cur, cfg)
    # last, in the same transaction as set_aside(), so the restricted login never sees them missing
    status = remediation_access.ensure_views(cur, cfg, remediation_roles)
    if "FAILED" in status or "doesn't exist" in status:
        print(status)
    conn.commit()
    conn.close()
