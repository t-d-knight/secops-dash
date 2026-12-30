#!/usr/bin/env python3
"""
End-to-end test: every collector against the mock vendor APIs, into a
throwaway Postgres database, then the rollups, then every SQL query in the
Grafana dashboards. Exits non-zero on any failure.

  PGHOST=127.0.0.1 PGUSER=postgres python3 tests/run_e2e.py

Needs a Postgres it may DROP/CREATE the database `secops_e2e` on.
"""
import collections
import csv
import datetime as dt
import glob
import json
import os
import re
import subprocess
import sys
import tempfile

import psycopg2

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)
sys.path.insert(0, HERE)

import mock_vendors  # noqa: E402

PG = dict(host=os.environ.get("PGHOST", "127.0.0.1"), port=int(os.environ.get("PGPORT", 5432)),
          user=os.environ.get("PGUSER", "postgres"), password=os.environ.get("PGPASSWORD"))
DB = "secops_e2e"
PORT = 8999
M = f"http://127.0.0.1:{PORT}"

CONFIG = f"""
crowdstrike: {{base_url: "{M}/falcon"}}
reporting: {{days_last_seen: 30, require_exploit_for_remote_no_auth: true, stale_sensor_days: 7,
            sla_days: {{critical: 2, high: 14, medium: 30, low: 60}}}}
sites:
  - key: RVH
    label: Riverside Health
    match: {{falcon_groups: ["RVH Workstations"], ad_domains: ["rvh.local"], email_domains: ["riversidehealth.test"],
            cidrs: ["10.1.0.0/16", "203.0.113.0/28"]}}
  - key: LKH
    label: Lakeside Health
    match: {{falcon_tags: ["SensorGroupingTags/LKH"], ou_contains: ["ou=lakeside"],
            email_domains: ["lakesidehealth.test"], hostname_regex: ["^LKH-"]}}
ungrouped_label: Ungrouped
database: {{host: "{PG['host']}", port: {PG['port']}, name: {DB}, user: "{PG['user']}"}}
secrets_file: secrets.yaml
collectors:
  falcon_hosts: {{enabled: true, out_of_scope_ous: {{"Departed Service": "left the alliance"}}}}
  falcon_spotlight: {{enabled: true, page_size: 2, cursor_retry_wait: 0}}
  falcon_alerts: {{enabled: true}}
  falcon_identity: {{enabled: true, access_domain: {{domain: "shared.local", native_sites: ["Lakeside Health"]}}}}
  falcon_usb: {{enabled: true, lookback_days: 5}}
  hadrian:
    enabled: true
    base_url: "{M}/hadrian"
    organization_id: "org1"
    tag_aliases: {{OLDRVH: RVH}}
    archive_tags: ["zzArchive"]
    suggested_tags_out: "hadrian-suggested-tags.csv"
    detail_workers: 2
    assets: {{path: "/organizations/{{organization_id}}/assets", items_key: items,
             pagination: {{type: page, param: offset, size_param: pageSize, size: 1, start: 0}},
             fields: {{id: assetId, name: value, type: platformAssetType,
                      first_seen: detectedOnUtc, last_seen: lastSeenAtUtc}}}}
    risks: {{path: "/organizations/{{organization_id}}/risks", detail_path: "/organizations/{{organization_id}}/risks/{{id}}",
            items_key: items, pagination: {{type: page, param: offset, size_param: pageSize, size: 1, start: 0}},
            fields: {{id: id, title: title, severity: riskSeverity, activity: activityStatus, status: status,
                     visibility: riskVisibility, risk_type: riskType, category: primaryCategory.id,
                     first_seen: created, last_seen: lastSeen, resolved_at: resolvedOn}}}}
  logicmonitor:
    enabled: true
    base_url: "{M}/lm/santaba/rest"
    page_size: 2
    patch_timezone: "Asia/Tokyo"
    team_property: org.managedBy
    keep_properties: ["org.class", "org.managedBy", "snmp.community"]
  checkpoint_hec: {{enabled: true, gateway: "{M}/hec", block_marker: "BLOCK_MARKER"}}
  checkpoint_hec_flow: {{enabled: true, lookback_days: 1}}
  entra:
    enabled: true
    tenants: [{{name: main, tenant_id: t1, login_base: "{M}/login", graph_base: "{M}/graph",
               loganalytics_base: "{M}/la"}}]
  azure_log_analytics:
    enabled: true
    workspaces: [{{name: ws, tenant: main, workspace_id: w1}}]
    queries: [{{name: signins, key_type: upn, kql: "SigninLogs | take 1"}}]
  dmarc: {{enabled: true, opensearch_url: "{M}/os", username: u}}
  published_services:
    enabled: true
    sources: [{{name: fmg, type: fortimanager, base_url: "{M}/fmg", adoms: ["root"]}}]
    front_ends: [{{name: adc-test, cidrs: ["10.1.5.52", "not-an-ip"]}}]
    public_ranges: [{{name: range-a, cidrs: ["203.0.113.0/24"]}}, {{name: range-b, cidrs: ["198.51.100.0/25", "bad"]}}]
  server_roles: {{enabled: true}}
  listening_ports: {{enabled: true}}
  front_ends:
    enabled: true
    sources: [{{name: adc, type: netscaler, base_url: "{M}/adc"}}]
  asset_exposure: {{enabled: true}}
falcon_tag_sync: {{max_changes: 5}}
cve_watch:
  enabled: true
  page_size: 2
  dns_timeout_s: 10
  dns_ignore_cidrs: []          # the test ties an external name to a server through localhost
  exposure: {{dmz: {{falcon_tags: ["(?i)/DMZ$"]}}}}
  watches:
    nemesiis: {{title: NemesIIS, cves: ["CVE-2026-142748", "cve-2026-145705"], lm_categories_regex: "(?i)iis"}}
notify: {{enabled: true, host_label: e2e, healthcheck_url: "{M}/hc/abc",
          pushover: {{api_url: "{M}/pushover/1/messages.json"}}}}
"""
SECRETS = """
database: {password: null}
crowdstrike: {client_id: cid, client_secret: sec}
collectors:
  hadrian: {api_key: hk}
  logicmonitor: {access_id: lid, access_key: lk}
  checkpoint_hec: {client_id: hc, access_key: hk}
  entra: {tenants: [{name: main, client_id: ac, client_secret: as}]}
  dmarc: {password: p}
  published_services: {sources: [{name: fmg, api_key: fk}]}
  front_ends: {sources: [{name: adc, username: u, password: p}]}
notify: {pushover: {app_token: at, user_key: uk}}
falcon_tag_sync: {client_id: tcid, client_secret: tsec}
"""

failures = []


SITE_VALS = "'Riverside Health','Lakeside Health','Ungrouped'"


EXPOSURES = ("all", "public", "exposed", "published")


def local_tz():
    """The machine's IANA timezone (TZ, else the /etc/localtime link), else UTC."""
    tz = os.environ.get("TZ", "").lstrip(":")
    if not tz and os.path.islink("/etc/localtime"):
        target = os.path.realpath("/etc/localtime")
        tz = target.split("zoneinfo/", 1)[1] if "zoneinfo/" in target else ""
    return tz or "UTC"


# "Today" as the database sees it, set once the test database exists. The test database runs in the machine's
# timezone (as on the server, where Postgres and the collectors share a clock), so this matches Python's local date;
# taking it from the database keeps the checks right if the two ever differ.
DB_TODAY = dt.date.today()


def grafana_ts(ago=dt.timedelta()):
    """A time-range bound in Grafana's ${__from:date} / ${__to:date} form: UTC ISO with milliseconds and Z."""
    return (dt.datetime.now(dt.timezone.utc) - ago).strftime("%Y-%m-%dT%H:%M:%S.000Z")


def dash_sql(sql, exposure="all"):
    """Dashboard SQL with Grafana's variables and macros substituted, runnable in plain Postgres."""
    sql = (sql.replace("${exposure:sqlstring}", f"'{exposure}'").replace("$site", SITE_VALS).replace("${site:sqlstring}", SITE_VALS)
           .replace("$team", "'Systems','Cyber','Power BI','(no team)'")
           .replace("$devtype", "'Server','Workstation','External','Other'")
           .replace("$source", "'falcon_spotlight','hadrian'")
           .replace("$__timeFilter(", "TRUE OR (").replace("$__timeFrom()", "now()-interval '30 days'")
           .replace("$__timeTo()", "now()")
           # as Grafana sends them: UTC instants, so a bare ::date (the UTC date) shows up before 11:00 AEDT
           .replace("${__from:date}", grafana_ts(dt.timedelta(days=30)))
           .replace("${__to:date}", grafana_ts())
           # patch compliance drill-down variables (textbox, quoted by Grafana's :sqlstring)
           .replace("${pgroup:sqlstring}", "'Tier 1'").replace("${focus:sqlstring}", "'Overdue'")
           .replace("${pfix:sqlstring}", "''").replace("${dkey:sqlstring}", "'x'").replace("${dfix:sqlstring}", "''")
           .replace("${watch:sqlstring}", "'nemesiis'"))
    sql = re.sub(r"\$__timeGroupAlias\(([^,]+),[^)]+\)", r"date_trunc('day', \1) AS time", sql)
    sql = re.sub(r"\$__timeGroup\(([^,]+),[^)]+\)", r"date_trunc('day', \1)", sql)
    return sql


def check(cond, msg):
    print(("  PASS " if cond else "  FAIL ") + msg)
    if not cond:
        failures.append(msg)


def walk_panels(ps):
    for p in ps:
        yield p
        yield from walk_panels(p.get("panels", []))


def q(cur, sql, *a):
    cur.execute(sql, a)
    return cur.fetchall()


def main() -> int:
    global DB_TODAY
    admin = psycopg2.connect(dbname="postgres", **PG)
    admin.autocommit = True
    admin.cursor().execute(f"DROP DATABASE IF EXISTS {DB}")
    admin.cursor().execute(f"CREATE DATABASE {DB}")
    # a Postgres container defaults to UTC; before 11:00 AEDT its date is a day behind the collectors' (local) one
    admin.cursor().execute(f"ALTER DATABASE {DB} SET timezone TO %s", (local_tz(),))
    c0 = psycopg2.connect(dbname=DB, **PG)
    DB_TODAY = q(c0.cursor(), "SELECT current_date")[0][0]
    c0.close()

    tmp = tempfile.mkdtemp()
    marker = os.path.join(tmp, "hec-blocked")
    open(os.path.join(tmp, "config.yaml"), "w").write(CONFIG.replace("BLOCK_MARKER", marker))
    open(os.path.join(tmp, "secrets.yaml"), "w").write(SECRETS)
    cfgp = os.path.join(tmp, "config.yaml")
    srv = mock_vendors.start(PORT)

    def run(*args):
        r = subprocess.run([sys.executable, *args, "--config", cfgp], cwd=ROOT, capture_output=True, text=True)
        print(r.stdout[-4000:])
        if r.returncode != 0:
            print(r.stderr[-4000:])
        return r.returncode

    # schema first, then seed KEV/EPSS and a stale open row that must get EXPIRED
    import config as config_mod
    import db_schema
    cfg = config_mod.load_config(cfgp)
    db_schema.ensure_schema(cfg)
    conn = psycopg2.connect(dbname=DB, **PG)
    cur = conn.cursor()
    cur.execute("INSERT INTO cisa_kev (cve_id, date_added, due_date, known_ransomware_campaign_use) "
                "VALUES ('CVE-2021-44228', '2021-12-10', '2021-12-24', 'Known')")
    cur.execute("INSERT INTO epss_scores (cve_id, epss, percentile) VALUES ('CVE-2024-0001', 0.71, 0.99)")
    cur.execute("""INSERT INTO vuln_findings (source, source_asset_id, source_rule_id, state, severity, first_found,
                   last_found, site_label, last_seen_in_export)
                   VALUES ('falcon_spotlight','aid9','gone','OPEN','high', now()-interval '50 days',
                           now()-interval '1 day','Ungrouped', now()-interval '1 day')""")
    conn.commit()

    print("== collect.py (all collectors)")
    rc = run("collect.py")
    check(rc == 0, "collect.py exited 0")
    print("== collect.py second run (idempotency / incremental)")
    check(run("collect.py") == 0, "second collect.py run exited 0")
    # --full must not wipe a stored day NG-SIEM has aged out (live 2026-12-22: three weeks of file writes lost)
    with psycopg2.connect(dbname=DB, **PG) as conn_u:
        cur_u = conn_u.cursor()
        cur_u.execute("""INSERT INTO usb_file_writes_daily (day, aid, user_key, device_serial, folder, category, files, bytes,
                                                           site_label)
                       VALUES (CURRENT_DATE - 4, 'aid1', 'old', 'OLD1', '(top level)', 'documents', 7, 70,
                               'Riverside Health')""")
        cur_u.execute("""INSERT INTO usb_blocks_daily (day, aid, user_key, device_id, outcome, events, attempts, site_label)
                       VALUES (CURRENT_DATE - 4, 'aid1', 'old', 'OLD1', 'blocked', 1, 1, 'Riverside Health')""")
        conn_u.commit()
        check(run("collect.py", "--only", "falcon_usb", "--full") == 0, "falcon_usb --full exited 0")
        kept = q(cur_u, "SELECT (SELECT count(*) FROM usb_file_writes_daily WHERE user_key = 'old'), "
                      "(SELECT count(*) FROM usb_blocks_daily WHERE user_key = 'old')")[0]
        check(kept == (1, 1), f"--full: a day NG-SIEM no longer holds keeps its stored rows: {kept}")
        check(q(cur_u, "SELECT sum(files) FROM usb_file_writes_daily WHERE user_key <> 'old'")[0][0] == 6,
              "--full: days with events still replaced, not doubled")
        cur_u.execute("DELETE FROM usb_file_writes_daily WHERE user_key = 'old'")
        cur_u.execute("DELETE FROM usb_blocks_daily WHERE user_key = 'old'")
        conn_u.commit()
    conn_u.close()
    # incremental open pull: only changed vulns asked for, and nothing expired (the pull isn't complete)
    cfg_inc = os.path.join(tmp, "config-incremental.yaml")
    open(cfg_inc, "w").write(CONFIG.replace("falcon_spotlight: {enabled: true, page_size: 2,",
                                            "falcon_spotlight: {enabled: true, page_size: 2, open_pull: incremental, "
                                            "full_pull_weekdays: [],"))
    cur.execute("""INSERT INTO vuln_findings (source, source_asset_id, source_rule_id, state, severity, first_found,
                   last_found, site_label, last_seen_in_export)
                   VALUES ('falcon_spotlight','aid9','gone2','OPEN','high', now()-interval '50 days',
                           now()-interval '1 day','Ungrouped', now()-interval '1 day')""")
    conn.commit()
    n_calls = len(mock_vendors.CALLS)
    r = subprocess.run([sys.executable, "collect.py", "--config", cfg_inc, "--only", "falcon_spotlight"],
                       cwd=ROOT, capture_output=True, text=True)
    check(r.returncode == 0, "incremental Spotlight run exited 0")
    if r.returncode != 0:
        print(r.stdout[-2000:], r.stderr[-2000:])
    flts = [c[2].get("filter", [""])[0] for c in mock_vendors.CALLS[n_calls:]
            if c[1] == "/falcon/spotlight/combined/vulnerabilities/v1" and "after" not in c[2]]
    check(flts and all("updated_timestamp:>='" in f and "updated_timestamp:<'" in f for f in flts)
          and {f.split("+")[0] for f in flts} == {"status:['open','reopen']", "status:['closed','expired']"},
          f"incremental run asks only for updated open + closed vulns, in updated_timestamp windows: {flts}")
    mode = q(cur, "SELECT stats->>'open_pull' FROM collector_runs WHERE collector = 'falcon_spotlight' "
                  "ORDER BY started_at DESC LIMIT 1")[0][0]
    st2 = q(cur, "SELECT state FROM vuln_findings WHERE source_rule_id = 'gone2'")[0][0]
    check(mode == "incremental" and st2 == "OPEN", f"incremental pull expires nothing ({mode}, gone2 {st2})")
    cur.execute("DELETE FROM vuln_findings WHERE source_rule_id = 'gone2'")
    conn.commit()
    print("== rollup_daily_metrics.py")
    check(run("rollup_daily_metrics.py") == 0, "rollup exited 0")

    print("== notifications")
    # form-encoded, so the mock parses each field to a list
    pushes = lambda: [{k: v[0] for k, v in c[2].items()} for c in mock_vendors.CALLS
                      if c[1] == "/pushover/1/messages.json"]
    pings = lambda: [c[1] for c in mock_vendors.CALLS if c[1].startswith("/hc/")]
    started = (dt.datetime.now().astimezone() - dt.timedelta(minutes=5)).isoformat(timespec="seconds")
    subprocess.run([sys.executable, "notify.py", "--config", cfgp, "run-start"], cwd=ROOT)
    subprocess.run([sys.executable, "notify.py", "--config", cfgp, "run-end", "--rc", "0", "--started", started], cwd=ROOT)
    check(pings() == ["/hc/abc/start", "/hc/abc/0"] and not pushes(),
          f"healthy run: start + success pings, no Pushover message ({pings()}, {len(pushes())} pushes)")
    cur.execute("INSERT INTO collector_runs (collector, started_at, finished_at, status, error) "
                "VALUES ('falcon_alerts', now(), now(), 'error', 'HTTP 403 from vendor')")
    conn.commit()
    subprocess.run([sys.executable, "notify.py", "--config", cfgp, "run-end", "--rc", "1", "--started", started], cwd=ROOT)
    p = pushes()
    check(len(p) == 1 and "falcon_alerts: error -- HTTP 403" in p[0].get("message", "")
          and p[0].get("priority") == "1" and pings()[-1] == "/hc/abc/1",
          f"failed collector: one high-priority push naming it, failure ping ({p}, {pings()[-1:]})")
    cur.execute("DELETE FROM collector_runs WHERE error = 'HTTP 403 from vendor'")
    # source gone quiet: the collector still succeeds, but its newest data is a week old
    cur.execute("UPDATE dmarc_daily SET report_date = current_date - 7")
    conn.commit()
    subprocess.run([sys.executable, "notify.py", "--config", cfgp, "run-end", "--rc", "0", "--started", started], cwd=ROOT)
    p = pushes()
    check(len(p) == 2 and "dmarc: runs OK but newest data is" in p[1].get("message", "")
          and p[1].get("priority") == "0" and pings()[-1] == "/hc/abc/0",
          f"quiet feed: normal-priority push naming it, success ping ({p[1:]}, {pings()[-1:]})")
    srv.shutdown()
    srv.server_close()

    cur = conn.cursor()
    print("== collector_runs")
    rows = q(cur, "SELECT collector, status, error FROM collector_freshness ORDER BY 1")
    for r in rows:
        check(r[1] == "ok", f"collector {r[0]} status ok ({r[2] or ''})")
    check(len(rows) == 17, f"17 collectors ran (got {len(rows)})")

    print("== site resolution")
    sites = dict(q(cur, "SELECT source_asset_id, site_label || '/' || site_matched_by FROM assets"))
    check(sites.get("aid1") == "Riverside Health/falcon_groups", f"aid1 via host group: {sites.get('aid1')}")
    check(sites.get("aid2") == "Lakeside Health/falcon_tags", f"aid2 via tag: {sites.get('aid2')}")
    check(sites.get("aid3") == "Riverside Health/ad_domains", f"aid3 via AD domain: {sites.get('aid3')}")
    check(sites.get("aid4") == "Ungrouped/none", f"aid4 ungrouped: {sites.get('aid4')}")
    check(sites.get("u1") == "Riverside Health/cidrs", f"unmanaged u1 via CIDR: {sites.get('u1')}")
    check(sites.get("u5") == "Lakeside Health/discoverer", f"network-only u5 via its discoverer's site: {sites.get('u5')}")
    cls = dict(q(cur, "SELECT source_asset_id, discovery_class FROM assets WHERE source = 'falcon_unmanaged'"))
    check(cls == {"u1": "network_device", "u2": "workstation_no_sensor", "u3": "service_account",
                  "u4": "duplicate_of_managed", "u5": "vmware_nic", "u6": "out_of_scope",
                  "u7": "secondary_ip_of_managed", "u8": "duplicate_of_managed"}, f"Discover classes {cls}")
    twin = q(cur, "SELECT managed_twin FROM assets WHERE source_asset_id = 'u4'")[0][0]
    check(twin == "RVH-WS01", f"duplicate linked to its managed host: {twin}")

    print("== vulnerabilities")
    st = dict(q(cur, "SELECT source_rule_id, state FROM vuln_findings"))
    check(st.get("v1") == "OPEN" and st.get("v2") == "REOPENED", "open/reopen mapped")
    check(st.get("v3") == "SUPPRESSED", "suppressed vuln -> SUPPRESSED")
    check(st.get("v5") == "FIXED", "closed vuln -> FIXED")
    check(st.get("gone") == "EXPIRED", "vanished open vuln -> EXPIRED (not FIXED)")
    check((st.get("r1"), st.get("r2"), st.get("r3")) == ("OPEN", "FIXED", "REOPENED"),
          f"Hadrian activity/status -> OPEN/FIXED(NotFound)/REOPENED: {st.get('r1'), st.get('r2'), st.get('r3')}")
    check("r4" not in st, "risk only on a zzArchive asset skipped")
    r5 = q(cur, "SELECT state, last_fixed::date = (now() - interval '15 days')::date FROM vuln_findings "
                "WHERE source = 'hadrian' AND source_rule_id = 'r5'")[0]
    check(r5 == ("FIXED", True),
          f"Hadrian Ignored + a 'Validated:' comment -> FIXED, dated the earliest such comment: {r5}")
    check(st.get("r6") == "SUPPRESSED",
          f"Hadrian Ignored with only 'validation required' / 'Not validated:' notes -> SUPPRESSED: {st.get('r6')}")
    hst = q(cur, "SELECT stats FROM collector_runs WHERE collector = 'hadrian' ORDER BY started_at DESC LIMIT 1")[0][0]
    check(hst.get("risks_validated_by_comment") == 1 and "comments.error" not in hst,
          f"Hadrian stats count comment-validated risks: {hst.get('risks_validated_by_comment')}")
    from collectors.hadrian import _risk_state
    check(_risk_state("Ignored", "NotFound", "Visible") == "SUPPRESSED",
          "Hadrian Ignored without a validated comment stays SUPPRESSED, whatever the rescan says")
    check(_risk_state("Snoozed", "New", "Visible") == "OPEN",
          "unknown Hadrian activityStatus stays OPEN (never hidden on a guess)")
    rt = dict(q(cur, "SELECT source_rule_id, risk_type FROM vuln_findings WHERE source = 'hadrian'"))
    check(rt.get("r1") == "UnpatchedTechnology" and rt.get("r3") == "InfectedDevice", f"risk_type stored: {rt}")
    xa = dict(q(cur, "SELECT asset_id, site_label || '/' || site_matched_by FROM external_assets"))
    check(xa == {"a1": "Riverside Health/hadrian_tag", "a2": "Lakeside Health/hadrian_apex"},
          f"external asset sites (tag, apex; archived skipped): {xa}")
    v1 = q(cur, "SELECT is_remote_no_auth, exploit_available, product_key, fix_id, site_label FROM vuln_findings WHERE source_rule_id='v1'")[0]
    check(v1 == (True, True, "google:chrome", "R1", "Riverside Health"), f"v1 enrichment {v1}")
    v2r = q(cur, "SELECT is_remote_no_auth FROM vuln_findings WHERE source_rule_id='v2'")[0][0]
    check(v2r is False, "no vector -> not remote/no-auth (old cvss bug fixed)")
    lf = q(cur, "SELECT last_found > now() - interval '1 day' FROM vuln_findings WHERE source_rule_id='v1'")[0][0]
    check(lf, "last_found taken from host last_seen")
    runs = q(cur, "SELECT stats->>'rows', stats->>'changed' FROM collector_runs WHERE collector = 'falcon_spotlight' "
                  "AND stats->>'open_pull' = 'full' ORDER BY started_at")
    check(len(runs) == 2 and runs[1][1] == "0" and runs[1][0] != "0",
          f"second identical pull rewrites no findings (rows, changed per run: {runs})")
    desc = q(cur, "SELECT count(*) FROM cve_descriptions")[0][0]
    syn = q(cur, "SELECT count(*) FROM vuln_findings WHERE source = 'falcon_spotlight' AND synopsis IS NOT NULL")[0][0]
    check(desc >= 4 and syn == 0, f"CVE descriptions stored once per CVE ({desc}), not per finding ({syn})")
    kev = q(cur, "SELECT count(*) FROM fact_vuln_findings_current WHERE has_kev")[0][0]
    check(kev == 1, f"KEV joins Spotlight log4j; Hadrian risks carry no CVEs (got {kev})")
    patch = q(cur, "SELECT title, open_findings, affected_assets FROM patch_impact_summary WHERE fix_key='R1'")
    check(patch and patch[0][1] == 2, f"R1 patch groups both Chrome CVEs: {patch}")
    ext = q(cur, "SELECT site_label, asset_type FROM vuln_findings WHERE source='hadrian' AND source_rule_id='r1'")[0]
    check(ext == ("Riverside Health", "internet"), f"Hadrian risk site/type {ext}")

    print("== falcon_spotlight: chunked full pull, dropped cursors, fallback, catch-up")
    srv = mock_vendors.start(PORT)   # stopped after the collector runs above
    SP = "/falcon/spotlight/combined/vulnerabilities/v1"

    def spotlight(extra_cfg, *args, seed=None):
        """One Spotlight-only run with extra config; seeds a stale open row `seed` first."""
        conn.commit()   # don't hold a read lock that collect.py's schema check would wait on
        if seed:
            cur.execute("""INSERT INTO vuln_findings (source, source_asset_id, source_rule_id, state, severity,
                           first_found, last_found, site_label, last_seen_in_export)
                           VALUES ('falcon_spotlight','aid9',%s,'OPEN','high', now()-interval '50 days',
                                   now()-interval '1 day','Ungrouped', now()-interval '1 day')""", (seed,))
            conn.commit()
        path = os.path.join(tmp, "config-spotlight.yaml")
        open(path, "w").write(CONFIG.replace("falcon_spotlight: {enabled: true, page_size: 2,",
                                             f"falcon_spotlight: {{enabled: true, page_size: 2, {extra_cfg},"))
        n0 = len(mock_vendors.CALLS)
        r = subprocess.run([sys.executable, "collect.py", "--config", path, "--only", "falcon_spotlight", *args],
                           cwd=ROOT, capture_output=True, text=True)
        if r.returncode != 0:
            print(r.stdout[-3000:], r.stderr[-3000:])
        row = q(cur, "SELECT status, stats FROM collector_runs WHERE collector = 'falcon_spotlight' "
                     "ORDER BY started_at DESC LIMIT 1")[0]
        st = q(cur, "SELECT state FROM vuln_findings WHERE source_rule_id = %s", seed)[0][0] if seed else None
        if seed:
            cur.execute("DELETE FROM vuln_findings WHERE source_rule_id = %s", (seed,))
            conn.commit()
        calls = [c[2] for c in mock_vendors.CALLS[n0:] if c[1] == SP]
        return r.returncode, row[0], row[1] or {}, st, calls, r.stdout

    # 1. normal full pull: every open request is a created_timestamp window; vanished rows expire
    rc, status, stats, st, calls, _ = spotlight("full_pull_chunk_days: 30, full_pull_span_days: 60", seed="gone3")
    opens = [c.get("filter", [""])[0] for c in calls if "closed" not in c.get("filter", [""])[0]
             and "after" not in c and c.get("limit") != ["1"]]
    check(rc == 0 and status == "ok" and stats.get("open_pull") == "full" and stats.get("open") == 4
          and stats.get("full_pull_windows") == 3 and st == "EXPIRED",
          f"chunked full pull: 3 windows (catch-all + 2 x 30 days), all 4 open vulns, vanished row expired ({status}, {stats}, {st})")
    check(opens and all("created_timestamp:>='" in f and "created_timestamp:<'" in f for f in opens),
          f"every full-pull page asks for one created_timestamp window ({len(opens)} requests)")

    # 2. Falcon drops the cursor on wide windows: only that window is split, the pull still completes
    mock_vendors.SPOTLIGHT_DROP_WIDER_THAN_H = 12
    rc, status, stats, st, _, out = spotlight("full_pull_chunk_days: 30, full_pull_span_days: 60", seed="gone4")
    check(rc == 0 and status == "ok" and stats.get("open") == 4 and stats.get("full_pull_splits", 0) > 0
          and st == "EXPIRED" and "splitting it" in out,
          f"dropped cursor: window halved until it fits, pull completes and expires ({status}, {stats}, {st})")

    # 3. a window still failing at the minimum width: incremental fallback, nothing expired, 'partial'
    mock_vendors.SPOTLIGHT_DROP_WIDER_THAN_H = 0
    rc, status, stats, st, calls, _ = spotlight("full_pull_chunk_days: 30, full_pull_span_days: 60", seed="gone5")
    closed_pulled = any("closed" in c.get("filter", [""])[0] for c in calls)
    check(rc == 0 and status == "partial" and "full_pull.error" in stats and stats.get("open_pull") == "incremental"
          and st == "OPEN" and closed_pulled,
          f"full pull can't finish: partial, incremental + closed pulls still run, nothing expired "
          f"({rc}, {status}, {sorted(stats)}, {st}, closed pulled {closed_pulled})")
    mock_vendors.SPOTLIGHT_DROP_WIDER_THAN_H = None

    # 4. windows return fewer than Falcon's own total: don't expire
    mock_vendors.SPOTLIGHT_TOTAL_EXTRA = 100
    rc, status, stats, st, _, _ = spotlight("full_pull_chunk_days: 30, full_pull_span_days: 60", seed="gone6")
    check(rc == 0 and status == "partial" and "expire.error" in stats and st == "OPEN",
          f"short of Falcon's total: nothing expired, partial ({status}, {stats.get('expire.error')}, {st})")
    mock_vendors.SPOTLIGHT_TOTAL_EXTRA = 0

    # 5. catch-up never does a full pull, even on a full-pull weekday; the same config without it does
    every_day = "open_pull: incremental, full_pull_weekdays: [0, 1, 2, 3, 4, 5, 6]"
    rc, status, stats, st, calls, _ = spotlight(every_day, "--catch-up", seed="gone7")
    flts = [c.get("filter", [""])[0] for c in calls if "after" not in c]
    check(rc == 0 and stats.get("open_pull") == "incremental" and st == "OPEN"
          and all("updated_timestamp:>" in f for f in flts),
          f"--catch-up: incremental only, nothing expired ({stats.get('open_pull')}, {st}, {flts})")
    rc, status, stats, st, _, _ = spotlight(every_day, seed="gone8")
    check(stats.get("open_pull") == "full" and st == "EXPIRED",
          f"same config, nightly run: full pull on a full-pull weekday ({stats.get('open_pull')}, {st})")

    # 6. after failed nights (live, 16-17 Dec 2026): the incremental window spans days and single cursors
    #    dropped every time. The incremental and closed pulls go in updated_timestamp windows, split on a drop.
    good = q(cur, """UPDATE collector_runs SET status = 'error' WHERE collector = 'falcon_spotlight'
                     AND status IN ('ok', 'partial') RETURNING id, (SELECT 1)""")
    conn.commit()
    try:
        mock_vendors.SPOTLIGHT_DROP_UPDATED_WIDER_THAN_H = 12
        rc, status, stats, st, calls, out = spotlight("open_pull: incremental, incremental_chunk_hours: 240",
                                                      "--catch-up", seed="gone9")
        flts = [c.get("filter", [""])[0] for c in calls if "after" not in c]
        check(rc == 0 and status == "ok" and stats.get("open") == 4 and stats.get("open_splits", 0) > 0
              and stats.get("open_windows", 0) >= 3 and stats.get("closed_windows", 0) >= 3
              and "cursor dropped in updated_timestamp window" in out and st == "OPEN"
              and all("updated_timestamp:>='" in f and "updated_timestamp:<'" in f for f in flts),
              f"incremental after failed nights: updated_timestamp windows, a dropped one halved, the pull "
              f"completes ({rc}, {status}, {stats}, {st})")
        good += q(cur, """UPDATE collector_runs SET status = 'error' WHERE collector = 'falcon_spotlight'
                          AND status IN ('ok', 'partial') RETURNING id, (SELECT 1)""")   # still "failed nights"
        conn.commit()
        mock_vendors.SPOTLIGHT_DROP_UPDATED_WIDER_THAN_H = 0
        rc, status, stats, st, _, _ = spotlight("open_pull: incremental", "--catch-up")
        err = q(cur, "SELECT error FROM collector_runs WHERE collector = 'falcon_spotlight' "
                     "ORDER BY started_at DESC LIMIT 1")[0][0] or ""
        check(rc != 0 and status == "error" and "still failing after" in err,
              f"a window still dropping at the minimum width: the run fails, saying where ({status}, {err[:200]})")
    finally:
        mock_vendors.SPOTLIGHT_DROP_UPDATED_WIDER_THAN_H = None
        cur.execute("UPDATE collector_runs SET status = 'ok' WHERE id = ANY(%s)", ([g[0] for g in good],))
        conn.commit()
    srv.shutdown()
    srv.server_close()

    print("== logicmonitor")
    conn.commit()
    lm = {r[0]: r[1:] for r in q(cur, """SELECT device_id, host_key, site_label, site_matched_by, patch_tier,
                                                patch_subgroup, patch_window_start, patch_deadline, properties
                                         FROM lm_devices""")}
    check(sorted(lm) == [101, 102, 103, 104, 105], f"all LogicMonitor devices across pages: {sorted(lm)}")
    check(lm[101][:5] == ("lkh-srv01", "Lakeside Health", "falcon_asset", 1, None),
          f"sysname -> host_key, site taken from the matching Falcon host, Tier 1: {lm[101][:5]}")
    utc = dt.timezone.utc   # compare instants: how they print depends on the session timezone
    check(lm[101][5] == dt.datetime(2026, 11, 11, 10, tzinfo=utc) and lm[101][6] == dt.datetime(2026, 11, 12, 22, tzinfo=utc),
          f"SCCM local times read in patch_timezone: {lm[101][5]}, {lm[101][6]}")
    check(lm[102][1:5] == ("Riverside Health", "ad_domains", 2, "B") and lm[102][6] is None,
          f"no Falcon twin -> resolver; Tier 2 Group B; bad date -> NULL: {lm[102][1:7]}")
    check(lm[103][0] is None and lm[103][3] is None, f"IP-only device has no host key or tier: {lm[103][:4]}")
    check(lm[104][3] is None and lm[104][5] is not None, f"group with no tier keeps its schedule: {lm[104][3:6]}")
    leaked = [k for v in lm.values() for k in (v[7] or {}) if k not in ("org.class", "org.managedBy")]
    check(lm[101][7] == {"org.class": "Server Endpoints", "org.managedBy": "Power BI"} and not leaked,
          f"only keep_properties stored, credential-like ones dropped even if listed: {lm[101][7]}, {leaked}")
    view = q(cur, "SELECT device_id, falcon_aid, in_patch_group FROM lm_device_patch ORDER BY 1")
    check(view == [(101, "aid2", True), (102, None, True), (103, None, False), (104, None, True), (105, "aid2", False)],
          f"lm_device_patch joins Falcon by short hostname: {view}")
    cur.execute("INSERT INTO lm_devices (device_id, site_label, collected_at) VALUES (999, 'Ungrouped', now() - interval '2 days')")
    conn.commit()   # also ends this connection's read transaction: collect.py's schema step needs the locks
    srv.server_close()
    srv = mock_vendors.start(PORT)   # the mocks were stopped after the collector runs above
    check(run("collect.py", "--only", "logicmonitor") == 0, "logicmonitor re-run exited 0")
    ret = dict(q(cur, "SELECT device_id, retired FROM lm_devices WHERE device_id IN (101, 999)"))
    check(ret == {101: False, 999: True}, f"device gone from LogicMonitor is retired: {ret}")
    cur.execute("""INSERT INTO host_insights (aid, asset_roles) VALUES ('aid2', ARRAY['Database server'])
                   ON CONFLICT (aid) DO NOTHING RETURNING aid""")
    added_insight = cur.fetchone()
    conn.commit()
    r = subprocess.run([sys.executable, "tools/role_probe.py", "--config", cfgp], cwd=ROOT,
                       capture_output=True, text=True)
    out = r.stdout
    spot = out[out.find("== Spotlight product families"):].split("\n== ")[0].splitlines()
    check(len([ln for ln in spot if ln.startswith("  ") and not ln.startswith("   ")]) >= 1,
          f"role probe: Spotlight product families listed for servers (findings source falcon_spotlight): {spot}")
    check("  Microsoft Corporation Microsoft SQL Server 2019: 1 servers (0 not in LogicMonitor)" in out
          and "  Microsoft Corporation IIS URL Rewrite Module 2: 1 servers" in out and "Visual C++" not in out
          and "  w3wp.exe -> IIS (app pool worker): 1 servers (0 not in LogicMonitor)" in out
          and "  sqlservr.exe -> SQL Server: 1 servers" in out and "aid2" not in out,
          f"role probe, Falcon: installed apps matching role hints and role processes, servers only, counts only "
          f"({out[out.find('== Falcon'):][:900]}{r.stderr[-400:]})")
    check(r.returncode == 0 and "  MSSQL: 1 / 1" in out and "  Cisco: 1 / 0" in out
          and "  Server Endpoints: 1 / 1" in out and "Database server + MSSQL: 1" in out
          and "Servers/SQL: 1 (1) [hasCategory(\"MSSQL\")]" in out and "Servers/Empty" not in out
          and "sccm.updateGroup=3" in out and "\n  : " not in out and "wmi.pass" not in out and "snmp.community" not in out
          and "lkh-srv01" not in out.lower() and "10.9.0.4" not in out and "FAILED" not in out,
          f"role probe: names and counts only, no hostnames, IPs or credential names ({out}{r.stderr[-400:]})")
    def cand(extra=""):
        cfg_c = os.path.join(tmp, "config-cand.yaml")
        open(cfg_c, "w").write(open(cfgp).read() + "\nrole_probe:\n  candidates: {min_servers: 2, max_share: 1.0%s}\n" % extra)
        r = subprocess.run([sys.executable, "tools/role_probe.py", "--config", cfg_c, "--candidates", "--no-api"],
                           cwd=ROOT, capture_output=True, text=True)
        secs = {}
        for blk in r.stdout.split("\n== ")[1:]:
            head, _, body = blk.partition("\n")
            secs[head.split(" (")[0].split(",")[0]] = body
        return r, secs
    r, secs = cand()
    apps, procs, cats = (secs.get("Installed applications", ""), secs.get("Process starts on servers in the last 7 days", ""),
                         secs.get("LogicMonitor categories on Falcon servers that no role matches", ""))
    check(r.returncode == 0 and "  Example Corp Example Vault Server: 2 servers" in apps
          and "Rare Tool" not in apps and "Desk App" not in apps and "Visual C++" not in apps and "SQL Server" not in apps
          and "2 on fewer than 2" in apps
          and "  examplevault.exe: 2 servers" in procs and "w3wp" not in procs
          and "Server Endpoints" not in cats and "MSSQL" not in cats
          and "aid2" not in r.stdout and "lkh-srv01" not in r.stdout.lower(),
          f"role candidates: products grouped across versions, role-matched / noise / rare / workstation-only left "
          f"out; process starts minus role processes; categories no role matches; counts only: {r.stdout[-1500:]} "
          f"{r.stderr[-400:]}")
    r, secs = cand(", max_share: 0.6")
    check(r.returncode == 0 and "Example Vault" not in secs.get("Installed applications", "x")
          and "on more than 60% of servers" in r.stdout,
          f"role candidates: something on most servers (an agent, a runtime) is left out: {r.stdout[-800:]}")
    base_cfg = open(cfgp).read()
    open(cfgp, "w").write(base_cfg + '\nserver_roles:\n  gap_exclude_falcon_tags: ["(?i)/lkh$"]\n')
    try:
        r = subprocess.run([sys.executable, "tools/role_probe.py", "--config", cfgp, "--no-falcon"], cwd=ROOT,
                           capture_output=True, text=True)
    finally:
        open(cfgp, "w").write(base_cfg)
    out = r.stdout
    check(r.returncode == 0 and "server_roles.gap_exclude_falcon_groups / _tags): 1 servers" in out
          and "  MSSQL: 1 / 0" in out and "Database server + MSSQL" not in out and "lkh-srv01" not in out.lower(),
          f"role probe: servers matching server_roles.gap_exclude_falcon_tags left out, count printed "
          f"({out[:1500]}{r.stderr[-400:]})")
    if added_insight:
        cur.execute("DELETE FROM host_insights WHERE aid = 'aid2'")
        conn.commit()

    print("== server roles")
    roles = {(hk, rl): (aid, ev, src) for hk, rl, aid, ev, src in q(cur, """
        SELECT host_key, role, aid, evidence, sources FROM server_roles WHERE NOT retired""")}
    conn.commit()
    check(roles.get(("lkh-srv01", "IIS"), (0, [], []))[1][:1] == ["process:w3wp.exe"]
          and set(roles[("lkh-srv01", "SQL")][1]) >= {"process:sqlservr.exe",
                                                       "app:Microsoft Corporation Microsoft SQL Server 2019", "lm:MSSQL"}
          and roles[("lkh-srv01", "SQL")][2] == ["falcon", "lm"]
          and roles.get(("mystery", "DC"), (0, []))[1] == ["product:domain_controller"]
          and roles.get(("mystery", "IIS"), (0, [], []))[1:] == (["app:Microsoft Corporation Internet Information "
                                                                  "Services"], ["falcon"])
          and not any(hk == "rvh-ws01" for hk, _ in roles)
          and not any(ev == "app:Microsoft Corporation IIS URL Rewrite Module 2" for _, e, _s in roles.values()
                      for ev in e),
          f"server_roles: Falcon process / installed app / product type plus LogicMonitor category, servers only, "
          f"add-ons don't count as the role: {sorted(roles.items())}")
    st = q(cur, "SELECT status, stats->'roles'->'IIS' FROM collector_runs WHERE collector = 'server_roles' "
                "ORDER BY started_at DESC LIMIT 1")
    conn.commit()
    check(st == [("ok", {"servers": 2, "falcon": 2})], f"server_roles run ok with per-role counts: {st}")
    conn.commit()
    mock_vendors.DISCOVER_FAIL = True
    rc = run("collect.py", "--only", "server_roles")
    mock_vendors.DISCOVER_FAIL = False
    st = q(cur, """SELECT status, stats->>'retired' FROM collector_runs WHERE collector = 'server_roles'
                   ORDER BY started_at DESC LIMIT 1""")
    kept = q(cur, "SELECT count(*) FROM server_roles WHERE host_key = 'mystery' AND role = 'IIS' AND NOT retired")
    conn.commit()
    check(st == [("partial", "0")] and kept == [(1,)],
          f"Discover down: run partial, nothing retired (a role mustn't drop out of a watch for a bad night): {st} {kept}")

    print("== Check Point edge block")
    def hec_calls():
        return [c[1] for c in mock_vendors.CALLS if c[1].startswith("/hec/")]
    def last_errors():
        r = dict(q(cur, """SELECT DISTINCT ON (collector) collector, COALESCE(error, status) FROM collector_runs
                           WHERE collector LIKE 'checkpoint_hec%%' ORDER BY collector, started_at DESC"""))
        conn.commit()
        return r
    conn.commit()   # end this connection's read transaction: collect.py's schema step needs the locks
    mock_vendors.HEC_EDGE_BLOCK = True
    del mock_vendors.CALLS[:]
    rc = run("collect.py", "--only", "checkpoint_hec,checkpoint_hec_flow")
    conn.commit()
    lines = open(marker).read().splitlines() if os.path.exists(marker) else []
    errs = last_errors()
    check(rc == 1 and lines[:1] == [dt.date.today().isoformat()] and "mockCfId123==" in " ".join(lines),
          f"HTML 403: both collectors fail, marker has today's date and the CloudFront request ID ({rc}, {lines})")
    check(hec_calls() == ["/hec/auth/external", "/hec/app/hec-api/v1.0/event/query"],
          f"first block stops it: one event query, flow collector sends nothing ({hec_calls()})")
    check(all(e.startswith("EdgeBlocked: Check Point blocked this IP") for e in errs.values()),
          f"error says it was blocked, short enough for the alert's first line: {errs}")
    os.remove(marker)
    del mock_vendors.CALLS[:]
    run("collect.py", "--only", "checkpoint_hec_flow")
    queries = [c for c in hec_calls() if c.startswith("/hec/app/")]
    check(1 <= len(queries) <= 4 and os.path.exists(marker),
          f"flow collector: other workers stop at the first block (queries sent: {len(queries)} of 4 workers)")
    del mock_vendors.CALLS[:]
    mock_vendors.HEC_EDGE_BLOCK = False
    rc = run("collect.py", "--only", "checkpoint_hec,checkpoint_hec_flow")
    check(rc == 1 and not hec_calls(), f"same day, block lifted: still nothing sent (catch-up stays quiet) ({hec_calls()})")
    open(marker, "w").write(f"{dt.date.today() - dt.timedelta(days=1)}\nyesterday\n")   # Python-side date, as the collector writes it
    rc = run("collect.py", "--only", "checkpoint_hec,checkpoint_hec_flow")
    conn.commit()
    check(rc == 0 and hec_calls() and not os.path.exists(marker) and set(last_errors().values()) == {"ok"},
          f"next day: tries again, works, clears the marker (rc {rc}, {last_errors()})")

    print("== falcon tag sync")
    def tag_calls():
        return [c for c in mock_vendors.CALLS if c[0] == "PATCH"]
    r = subprocess.run([sys.executable, "tools/falcon_tag_sync.py", "--config", cfgp], cwd=ROOT,
                       capture_output=True, text=True)
    print(r.stdout[-2000:], r.stderr[-2000:])
    plan = {row["aid"]: (row["add"], row["remove"]) for row in
            csv.DictReader(open(os.path.join(tmp, "reports", "falcon-tag-plan.csv")))}
    check(r.returncode == 0 and not tag_calls(), "tag sync dry run exits 0 and sends nothing")
    check(plan == {"aid2": ("FalconGroupingTags/Patch-T1 FalconGroupingTags/Team-Cyber "
                            "FalconGroupingTags/Team-PowerBI FalconGroupingTags/Team-Systems", ""),
                   "aid4": ("", "FalconGroupingTags/Patch-T9")},
          f"servers only; duplicate LM entry: SCCM group wins, teams combined and split; stale managed tag removed; Owner-/sensor tags untouched: {plan}")
    r = subprocess.run([sys.executable, "tools/falcon_tag_sync.py", "--config", cfgp, "--apply", "--max-changes", "1"],
                       cwd=ROOT, capture_output=True, text=True)
    check(r.returncode == 3 and not tag_calls(), f"over --max-changes: refuses, sends nothing (rc {r.returncode})")
    r = subprocess.run([sys.executable, "tools/falcon_tag_sync.py", "--config", cfgp, "--apply", "--host", "mystery"],
                       cwd=ROOT, capture_output=True, text=True)
    pilot = [(c[2]["action"], c[2]["tags"][0], tuple(c[2]["device_ids"])) for c in tag_calls()]
    check(r.returncode == 0 and pilot == [("remove", "FalconGroupingTags/Patch-T9", ("aid4",))],
          f"--host pilot touches only that server: {pilot}")
    del mock_vendors.CALLS[:]
    r = subprocess.run([sys.executable, "tools/falcon_tag_sync.py", "--config", cfgp, "--apply"], cwd=ROOT,
                       capture_output=True, text=True)
    sent = sorted((c[2]["action"], c[2]["tags"][0], tuple(c[2]["device_ids"])) for c in tag_calls())
    check(r.returncode == 0 and sent == [("add", "FalconGroupingTags/Patch-T1", ("aid2",)),
                                         ("add", "FalconGroupingTags/Team-Cyber", ("aid2",)),
                                         ("add", "FalconGroupingTags/Team-PowerBI", ("aid2",)),
                                         ("add", "FalconGroupingTags/Team-Systems", ("aid2",)),
                                         ("remove", "FalconGroupingTags/Patch-T9", ("aid4",))],
          f"--apply sends one call per tag change: {sent} (rc {r.returncode}) {r.stdout[-300:]}")
    mock_vendors.DENY.add("/falcon/devices/entities/devices/tags/v1")
    r = subprocess.run([sys.executable, "tools/falcon_tag_sync.py", "--config", cfgp, "--apply"], cwd=ROOT,
                       capture_output=True, text=True)
    mock_vendors.DENY.clear()
    check(r.returncode == 2 and "Traceback" not in r.stderr
          and "HTTP 403" in r.stdout and "falcon_tag_sync (secrets.yaml)" in r.stdout and "Hosts: Read and Write" in r.stdout,
          f"tag sync, writer client missing Hosts: Write: says which client and scope, no traceback "
          f"(rc {r.returncode}): {r.stdout[-400:]} {r.stderr[-300:]}")
    cur.execute("UPDATE lm_devices SET collected_at = now() - interval '3 days'")
    conn.commit()
    r = subprocess.run([sys.executable, "tools/falcon_tag_sync.py", "--config", cfgp], cwd=ROOT,
                       capture_output=True, text=True)
    check(r.returncode == 2, f"stale LogicMonitor data: refuses to plan (rc {r.returncode})")

    print("== falcon group sync")
    cur.execute("UPDATE assets SET tags = array_append(tags, 'FalconGroupingTags/Role-SQL') WHERE source_asset_id = 'aid2'")
    conn.commit()
    cfg_g = os.path.join(tmp, "config-groups.yaml")
    open(cfg_g, "w").write(open(cfgp).read() + 'falcon_group_sync: {combos: [{name: "SQL internet", '
                                                'tags: [Role-SQL, Exposure-Unrestricted]}]}\n')
    def group_sync(*extra):
        del mock_vendors.CALLS[:]
        r = subprocess.run([sys.executable, "tools/falcon_group_sync.py", "--config", cfg_g, *extra], cwd=ROOT,
                           capture_output=True, text=True)
        writes = [(c[0], c[2]["resources"][0].get("name") or c[2]["resources"][0].get("id"))
                  for c in mock_vendors.CALLS if c[0] in ("POST", "PATCH") and "host-groups" in c[1]]
        return r, writes
    r, writes = group_sync()
    plan = [(row["action"], row["group"], row["assignment_rule"]) for row in
            csv.DictReader(open(os.path.join(tmp, "reports", "falcon-group-plan.csv")))]
    check(r.returncode == 0 and not writes and plan == [
        ("create", "Auto Exposure-Strict", "tags:'FalconGroupingTags/Exposure-Strict'"),
        ("create", "Auto Exposure-Unrestricted", "tags:'FalconGroupingTags/Exposure-Unrestricted'"),
        ("create", "Auto Exposure-WAN", "tags:'FalconGroupingTags/Exposure-WAN'"),
        ("create", "Auto Role-SQL", "tags:'FalconGroupingTags/Role-SQL'"),
        ("create", "Auto SQL internet",
         "tags:'FalconGroupingTags/Role-SQL'+tags:'FalconGroupingTags/Exposure-Unrestricted'"),
        ("update", "Auto Exposure-Broad", "tags:'FalconGroupingTags/Exposure-Broad'"),
        ("skip", "Auto Exposure-Geo", ""),
        ("unneeded", "Auto Role-Gone", "")],
          f"group plan: known Exposure- values + tags in use + combo; stale managed rule updated; a same-named group "
          f"it didn't make left alone; unneeded managed group reported, not deleted; dry run sends nothing: {plan} "
          f"{r.stdout[-300:]}{r.stderr[-300:]}")
    r, writes = group_sync("--apply", "--max-changes", "3")
    check(r.returncode == 3 and not writes, f"over --max-changes: refuses, sends nothing (rc {r.returncode})")
    r, writes = group_sync("--apply")
    check(r.returncode == 0 and writes == [("POST", "Auto Exposure-Strict"), ("POST", "Auto Exposure-Unrestricted"),
                                           ("POST", "Auto Exposure-WAN"), ("POST", "Auto Role-SQL"),
                                           ("POST", "Auto SQL internet"), ("PATCH", "g3")]
          and next(gr for gr in mock_vendors.HOST_GROUPS if gr["id"] == "g2")["description"] == "built by hand"
          and any(gr["id"] == "g4" for gr in mock_vendors.HOST_GROUPS),
          f"--apply creates and updates only; hand-made and unneeded groups untouched: {writes} {r.stdout[-300:]}")
    r, writes = group_sync("--apply")
    check(r.returncode == 0 and not writes, f"second run: nothing to change ({writes})")
    r, _ = group_sync("--rules")
    check(r.returncode == 0 and "Auto Exposure-Geo: tags:'FalconGroupingTags/Exposure-Geo'" in r.stdout
          and "Auto Role-SQL (managed): tags:'FalconGroupingTags/Role-SQL'" in r.stdout,
          f"--rules lists tag rules, managed ones marked: {r.stdout[-400:]}")
    cfg_gr = os.path.join(tmp, "config-groups-risk.yaml")
    open(cfg_gr, "w").write(open(cfgp).read() + (
        'falcon_group_sync: {tag_prefixes: [Exposure-, Risk-], '
        'names: {Risk-KEV: "KEV Flagged", Risk-Unsupported: "Unsupported Software", '
        'Risk-NoPatch90: "No patch in 90+ days"}, '
        'combos: [{name: public, group_name: "Public Exposure", any: true, '
        'tags: [Exposure-Unrestricted, Exposure-Geo, Exposure-Broad, Exposure-Strict]}]}\n'))
    r = subprocess.run([sys.executable, "tools/falcon_group_sync.py", "--config", cfg_gr, "--out",
                        os.path.join(tmp, "reports", "falcon-group-plan-risk.csv")], cwd=ROOT, capture_output=True, text=True)
    gp = {row["group"]: (row["action"], row["assignment_rule"]) for row in
          csv.DictReader(open(os.path.join(tmp, "reports", "falcon-group-plan-risk.csv")))}
    check(r.returncode == 0
          and gp.get("KEV Flagged") == ("create", "tags:'FalconGroupingTags/Risk-KEV'")
          and gp.get("Unsupported Software") == ("create", "tags:'FalconGroupingTags/Risk-Unsupported'")
          and gp.get("No patch in 90+ days") == ("create", "tags:'FalconGroupingTags/Risk-NoPatch90'")
          and gp.get("Public Exposure") == ("create", "tags:'FalconGroupingTags/Exposure-Unrestricted',"
                                                      "tags:'FalconGroupingTags/Exposure-Geo',"
                                                      "tags:'FalconGroupingTags/Exposure-Broad',"
                                                      "tags:'FalconGroupingTags/Exposure-Strict'")
          and "Auto Risk-KEV" not in gp,
          f"Risk- groups exist before any host is tagged, under their display names; Public Exposure = any of four "
          f"Exposure- tags: {gp} {r.stderr[-300:]}")
    cfg_np = os.path.join(tmp, "config-groups-np.yaml")
    open(cfg_np, "w").write(open(cfg_gr).read().replace("falcon_tag_sync: {max_changes: 5}",
                                                        "falcon_tag_sync: {max_changes: 5, risk_nopatch_days: 60}")
                            .replace("Risk-NoPatch90: ", "Risk-NoPatch60: "))
    r = subprocess.run([sys.executable, "tools/falcon_group_sync.py", "--config", cfg_np, "--out",
                        os.path.join(tmp, "reports", "falcon-group-plan-np.csv")], cwd=ROOT, capture_output=True, text=True)
    gp = {row["group"]: row["assignment_rule"] for row in
          csv.DictReader(open(os.path.join(tmp, "reports", "falcon-group-plan-np.csv")))}
    check(r.returncode == 0 and gp.get("No patch in 90+ days") == "tags:'FalconGroupingTags/Risk-NoPatch60'"
          and not any("NoPatch90" in v for v in gp.values()),
          f"NoPatch group follows falcon_tag_sync.risk_nopatch_days: {gp} {r.stderr[-300:]}")
    cfg_rg = os.path.join(tmp, "config-role-groups.yaml")
    open(cfg_rg, "w").write(open(cfgp).read().replace("falcon_tag_sync: {max_changes: 5}",
                                                      "falcon_tag_sync: {max_changes: 5, role_tags: [iis, Exchange]}")
                            + "falcon_group_sync: {tag_prefixes: [Role-]}\n")
    r = subprocess.run([sys.executable, "tools/falcon_group_sync.py", "--config", cfg_rg, "--out",
                        os.path.join(tmp, "reports", "falcon-group-plan-role.csv")], cwd=ROOT, capture_output=True, text=True)
    gp = {row["group"]: (row["action"], row["assignment_rule"]) for row in
          csv.DictReader(open(os.path.join(tmp, "reports", "falcon-group-plan-role.csv")))}
    check(r.returncode == 0 and gp.get("Auto Role-IIS", ("",))[0] == "create"
          and gp.get("Auto Role-Exchange") == ("create", "tags:'FalconGroupingTags/Role-Exchange'")
          and "Auto Role-iis" not in gp,
          f"role groups made up front for falcon_tag_sync.role_tags, spelt as the role: {gp} {r.stderr[-300:]}")
    mock_vendors.DENY.add("/falcon/devices/combined/host-groups/v1")
    r, writes = group_sync("--rules")
    check(r.returncode == 2 and "Traceback" not in r.stderr and not writes
          and "HTTP 403" in r.stdout and "falcon_tag_sync (secrets.yaml)" in r.stdout and "Host groups: Read" in r.stdout,
          f"group sync, client missing Host groups: Read: says which client and scope, no traceback "
          f"(rc {r.returncode}): {r.stdout[-400:]} {r.stderr[-300:]}")
    mock_vendors.DENY.clear()
    mock_vendors.DENY.add("/falcon/devices/entities/host-groups/v1")
    del mock_vendors.CALLS[:]
    r = subprocess.run([sys.executable, "tools/falcon_group_sync.py", "--config", cfg_gr, "--apply", "--out",
                        os.path.join(tmp, "reports", "falcon-group-plan-deny.csv")], cwd=ROOT, capture_output=True, text=True)
    mock_vendors.DENY.clear()
    posts = [c for c in mock_vendors.CALLS if c[0] == "POST" and c[1].endswith("/host-groups/v1")]
    check(r.returncode == 2 and "Traceback" not in r.stderr and len(posts) == 1
          and "Host groups: Write" in r.stdout and "stopped at the first refusal" in r.stdout,
          f"group sync --apply refused: stops after the first group with the scope to add (rc {r.returncode}, "
          f"{len(posts)} create calls): {r.stdout[-400:]} {r.stderr[-300:]}")
    cur.execute("UPDATE assets SET tags = array_remove(tags, 'FalconGroupingTags/Role-SQL') WHERE source_asset_id = 'aid2'")
    conn.commit()
    srv.shutdown()
    srv.server_close()

    print("== server patch compliance")
    teams = dict(q(cur, "SELECT device_id, team FROM lm_devices WHERE device_id IN (101, 105)"))
    check(teams == {101: "Power BI", 105: "Systems, Cyber"}, f"team_property stored, several teams normalised: {teams}")
    cur.execute("UPDATE lm_devices SET patch_window_start = now() - interval '5 days', "
                "patch_deadline = now() - interval '2 days' WHERE device_id = 101")
    cur.execute("INSERT INTO host_patch_status (aid, hostname, reboot_required, last_patch_confirmed) VALUES "
                "('aid2', 'LKH-SRV01', FALSE, now() - interval '10 days'), "
                "('aid4', 'MYSTERY', FALSE, now() - interval '50 days')")
    conn.commit()
    def pc():
        return {r[0]: r[1:] for r in q(cur, "SELECT aid, schedule_state, status, team, schedule FROM server_patch_compliance")}
    v = pc()
    check(sorted(v) == ["aid2", "aid4"], f"servers and DCs only, workstations left out: {sorted(v)}")
    check(v["aid2"] == ("Past deadline", "Overdue: past deadline", "Cyber, Power BI, Systems", "Tier 1"),
          f"deadline passed, last patch before the window -> overdue; duplicate LM entry's teams combined: {v['aid2']}")
    check(v["aid4"][:3] == ("Not in LogicMonitor", "Behind: 35+ days", "(no team)"),
          f"no schedule, 50 days since patched -> behind: {v['aid4']}")
    cur.execute("UPDATE host_patch_status SET last_patch_confirmed = now() - interval '1 day', reboot_required = TRUE "
                "WHERE aid = 'aid2'")
    conn.commit()
    check(pc()["aid2"][1] == "Patched, reboot pending", f"patched since the window, restart outstanding: {pc()['aid2']}")
    cur.execute("UPDATE lm_devices SET patch_deadline = now() + interval '2 days' WHERE device_id = 101")
    cur.execute("UPDATE host_patch_status SET last_patch_confirmed = now() - interval '8 days', reboot_required = FALSE "
                "WHERE aid = 'aid2'")
    conn.commit()
    check(pc()["aid2"][:2] == ("In window", "Not patched yet (in window)"), f"inside the window: not judged yet: {pc()['aid2']}")
    cur.execute("UPDATE lm_devices SET patch_window_start = now() - interval '60 days', "
                "patch_deadline = now() - interval '50 days' WHERE device_id = 101")
    conn.commit()
    check(pc()["aid2"][:2] == ("Stale deployment", "Patched within 35 days"),
          f"window opened 45+ days ago -> judged on the 35-day rule: {pc()['aid2']}")
    judged = dict(q(cur, "SELECT status, judged FROM server_patch_compliance_status"))
    known = {r[0] for r in q(cur, "SELECT DISTINCT status FROM server_patch_compliance")}
    check(known <= set(judged), f"every status has a sort order / on-track entry: {known - set(judged)}")

    print("== servers report per owner team")
    cur.execute("UPDATE assets SET tags = tags || ARRAY['FalconGroupingTags/Team-Cyber', 'FalconGroupingTags/Team-PowerBI'] "
                "WHERE source = 'falcon' AND source_asset_id = 'aid2'")
    conn.commit()
    srv_out = os.path.join(tmp, "reports", "servers-2026-11-16")
    check(run("server_report.py", "--out-dir", srv_out, "--no-pdf") == 0, "server_report.py exited 0")
    import openpyxl
    def listed(folder):
        wb = openpyxl.load_workbook(os.path.join(folder, "Servers.xlsx"), read_only=True)
        return sorted(r[0] for r in wb["All servers"].iter_rows(min_row=2, values_only=True) if r[0]), wb.sheetnames
    owners = os.path.join(srv_out, "owners")
    got = {t: listed(os.path.join(owners, t))[0] for t in sorted(os.listdir(owners))}
    check(got == {"Cyber": ["LKH-SRV01"], "PowerBI": ["LKH-SRV01"], "Unassigned": ["MYSTERY"]},
          f"one folder per Team- tag + Unassigned; a two-team server in both; untagged DC unassigned: {got}")
    region, region_tabs = listed(srv_out)
    team_tabs = listed(os.path.join(owners, "Cyber"))[1]
    team_html = open(os.path.join(owners, "Cyber", "Servers.html")).read()
    check(region == ["LKH-SRV01", "MYSTERY"] and "No sensor" in region_tabs and "No sensor" not in team_tabs,
          f"region report unchanged (both servers, No sensor tab); team copies have no No sensor tab: {region}, {team_tabs}")
    check("Team Cyber" in team_html and "3 of 3" in team_html and "4 of" not in team_html
          and "Team-Cyber" in team_html, "team PDF: titled for the team, three pages, footer names the tag")
    import publish
    for t in ("Cyber", "Unassigned"):
        open(os.path.join(owners, t, "Servers.pdf"), "w").close()
    dest = sorted(d for _, d in publish.candidates(os.path.join(tmp, "reports")))
    check(dest == ["Servers/Owners/Cyber/2026-11-16 Cyber Servers Report.pdf",
                   "Servers/Owners/Cyber/2026-11-16 Cyber Servers Report.xlsx",
                   "Servers/Owners/PowerBI/2026-11-16 PowerBI Servers Report.xlsx",
                   "Servers/Owners/Unassigned/2026-11-16 Unassigned Servers Report.pdf",
                   "Servers/Owners/Unassigned/2026-11-16 Unassigned Servers Report.xlsx",
                   "Servers/Weekly/2026-11-16 Servers Report.xlsx"],
          f"publish: Servers/Owners/<Team>/ beside the region report, no HTML: {dest}")
    r = subprocess.run([sys.executable, "publish.py", "--config", cfgp, "--dry-run", "--sets", "servers"],
                       cwd=ROOT, capture_output=True, text=True)
    check(r.returncode == 0 and "would publish Servers/Owners/PowerBI/" in r.stdout and "6 file(s)" in r.stdout,
          f"publish --sets servers includes the owner folders: {r.stdout[-300:]}")

    print("== other domains")
    check(q(cur, "SELECT count(*) FROM security_alerts")[0][0] == 3, "3 alerts")
    al2 = q(cur, "SELECT site_label, closed_at IS NOT NULL FROM security_alerts WHERE alert_id='al2'")[0]
    check(al2 == ("Lakeside Health", True), f"user-only alert -> site via UPN, closed_at set: {al2}")
    al2d = q(cur, "SELECT status, disposition FROM security_alerts WHERE alert_id='al2'")[0]
    check(al2d == ("closed", "false_positive"),
          f"disposition preserved under collapsed status: {al2d}")
    ids = dict(q(cur, "SELECT entity_id, site_label FROM identity_entities"))
    check(ids == {"e1": "Riverside Health", "e2": "Lakeside Health", "e3": "Ungrouped", "e4": "Riverside Health",
                  "e5": "Lakeside Health"}, f"identity sites {ids}")
    en = dict(q(cur, "SELECT entity_id, (enabled, last_activity IS NOT NULL) FROM identity_entities "
                     "WHERE entity_id IN ('e3', 'e5')"))
    check(en == {"e3": "(,f)", "e5": "(f,t)"}, f"cloud-only account takes enabled/activity from Entra: {en}")
    ros = {r[0]: r[1:] for r in q(cur, "SELECT entity_id, title, department, account_expires IS NOT NULL, "
                                       "password_never_expires FROM identity_entities WHERE entity_id IN ('e1','e2')")}
    check(ros == {"e1": (None, None, False, True), "e2": ("Registered Nurse", "Ward 3", True, False)},
          f"roster fields: title, department, expiry, password-never-expires flag: {ros}")
    acc = dict(q(cur, "SELECT entity_id, access_account FROM identity_entities WHERE access_account IS NOT NULL"))
    check(acc == {"e4": "vpn"}, f"shared-domain VPN-only account tagged: {acc}")
    kinds = dict(q(cur, "SELECT entity_id, account_kind FROM identity_entities"))
    check(kinds.get("e1") == "service" and kinds.get("e2") == "human", f"account kinds (svc_ name -> service): {kinds}")
    check(q(cur, "SELECT count(*) FROM identity_risk_factors")[0][0] == 3, "3 identity risk factors (not doubled on rerun)")
    hec = dict(q(cur, "SELECT event_id, site_label FROM email_events"))
    check(hec == {"h1": "Riverside Health", "h2": "Lakeside Health", "h3": "Ungrouped"}, f"HEC recipient sites {hec}")
    dirs = dict(q(cur, "SELECT event_id, direction FROM email_events"))
    check(dirs == {"h1": "inbound", "h2": "inbound", "h3": "outbound"}, f"HEC direction classified: {dirs}")
    check(q(cur, "SELECT count(*) FROM entra_risky_users")[0][0] == 2, "2 risky users (paged via nextLink)")
    check(q(cur, "SELECT count(*) FROM entra_mfa_registration")[0][0] == 2, "guests excluded from MFA stats")
    la = dict(q(cur, "SELECT site_label, value FROM azure_log_metrics WHERE dimension='failure'"))
    check(la.get("Riverside Health") == 15, f"Log Analytics values summed per site: {la}")
    dm = q(cur, "SELECT sum(messages), sum(dmarc_pass), count(DISTINCT site_label) FROM dmarc_daily")[0]
    check(tuple(map(int, dm)) == (1537, 1500, 2), f"DMARC aggregates across scroll pages: {dm}")

    print("== removable media")
    usb = {(r[0], r[1]): r[2:] for r in q(cur, """SELECT user_key, category, files, bytes, site_label, folder,
                                                          display_name, device_serial FROM usb_file_writes_daily""")}
    check(sum(v[0] for v in usb.values()) == 6, f"6 USB file writes kept, Office lock file dropped: {usb}")
    check(usb.get(("jnurse", "email"), (0,))[0] == 1 and usb.get(("jnurse", "data"), (0,))[0] == 1,
          ".pst -> email, .xlsx -> data (extension beats the sensor's Generic label)")
    icons = usb.get(("jnurse", "images"))
    check(icons and icons[0] == 2 and icons[3] == "App\\Portable", f"program copy rolled up to one folder row: {icons}")
    check(usb.get(("jnurse", "data"), (0,) * 6)[2:4] == ("Riverside Health", "Ward\\Exports")
          and usb[("jnurse", "data")][4] == "Jo Nurse", "site by aid, folder, name from the enabled lookup row")
    nouser = usb.get(("", "archives"))
    check(nouser and nouser[2] == "Lakeside Health" and nouser[5] == "", f"no user / unknown drive kept: {nouser}")
    runs = q(cur, "SELECT stats->>'write_rows' FROM collector_runs WHERE collector = 'falcon_usb' ORDER BY started_at LIMIT 2")
    check(len(runs) == 2 and runs[0] == runs[1], f"re-pull replaces days rather than doubling: {runs}")
    sc = dict(q(cur, "SELECT scan_id, site_label FROM usb_scans"))
    check(sc == {"sc_usb1": "Riverside Health", "sc_usb2": "Lakeside Health"}, f"USB-insertion scans by host site: {sc}")
    det = q(cur, """SELECT a.file_name, a.quarantined FROM security_alerts a
                    JOIN usb_scans u ON u.scan_id = a.scan_id""")
    check(det == [("setup.exe", True)], f"ODS detection linked to its USB scan: {det}")
    blk = {(r[0], r[1]): r[2:] for r in q(cur, """SELECT user_key, outcome, events, attempts, device_id, site_label,
                                                          display_name, device_make, vendor_id FROM usb_blocks_daily""")}
    check(len(blk) == 3, f"3 block rows (a Connected event isn't a block): {blk}")
    jb = blk.get(("jnurse", "blocked"))
    check(jb and jb[:4] == (3, 2, "BLK0001", "Riverside Health") and jb[4] == "Jo Nurse",
          f"two interface events in one minute + a second plug-in = 3 events, 2 attempts; serial, site, name: {jb}")
    nv = blk.get(("", "violation"))
    check(nv and nv[2] == "VID_1234&PID_ABCD" and nv[5] is None and nv[6] == "1234",
          f"no user / Windows-made serial: keyed by VID&PID, NA make dropped: {nv}")
    check(blk.get(("bsmith", "blocked"), (0,) * 4)[3] == "Lakeside Health", "second site by aid")
    runs = q(cur, "SELECT stats->>'block_rows' FROM collector_runs WHERE collector = 'falcon_usb' ORDER BY started_at LIMIT 2")
    check(len(runs) == 2 and runs[0] == runs[1] == ("3",), f"block re-pull replaces days rather than doubling: {runs}")

    print("== mail-flow funnel")
    fl = {(r[0], r[1]): int(r[2]) for r in q(cur, "SELECT site_label, metric, sum(value) FROM daily_email_flow_metrics "
                                                 "GROUP BY 1, 2")}
    check((fl.get(("Riverside Health", "incoming")), fl.get(("Lakeside Health", "incoming")),
           fl.get(("Ungrouped", "incoming"))) == (4, 1, 1), f"incoming per site by recipient domain, rest Ungrouped: {fl}")
    check(fl.get(("Lakeside Health", "internal_incoming")) == 1 and fl.get(("Lakeside Health", "incoming")) == 1,
          "internal mail counted separately from incoming")
    check((fl.get(("Riverside Health", "ms_junk")), fl.get(("Riverside Health", "ms_quarantine")),
           fl.get(("Riverside Health", "cp_quarantined")), fl.get(("Riverside Health", "restored"))) == (1, 1, 3, 1),
          "Microsoft junk/quarantine, Check Point quarantine and restores counted")

    print("== rollups")
    am = dict(q(cur, "SELECT site_label, stale_sensors FROM daily_asset_metrics WHERE snapshot_date=CURRENT_DATE"))
    check(am.get("Riverside Health") == 1, f"stale sensor counted (aid3): {am}")
    sil = {r[0]: r[1:] for r in q(cur, "SELECT site_label, silent_sensors, silent_in_use FROM daily_asset_metrics "
                                       "WHERE snapshot_date = CURRENT_DATE")}
    # aid3: workstation silent 20 days -- inside the 30-day limit, but still logging on (u8), so not reporting;
    # aid2 (server, 2 days) and aid4 (DC, 1 day) are inside their limits
    check(sil.get("Riverside Health") == (1, 1) and sil.get("Lakeside Health") == (0, 0)
          and sil.get("Ungrouped") == (0, 0),
          f"sensors not reporting: per-type limits, broken sensor on a machine in use counted: {sil}")
    src = q(cur, "SELECT count(DISTINCT source) FROM daily_source_metrics")[0][0]
    check(src == 2, "daily_source_metrics splits spotlight vs hadrian")
    idm = dict(q(cur, "SELECT metric, value FROM daily_identity_metrics WHERE site_label='Riverside Health'"))
    check(idm.get("factor:WEAK_PASSWORD") == 1 and idm.get("mfa_registered") == 1, f"identity metrics {idm}")
    check((idm.get("cat:stale_accounts"), idm.get("cat:weak_passwords"), idm.get("cat:access_accounts"),
           idm.get("catgroup:exposure")) == (1, 1, 1, 2),
          "identity categories count distinct enabled accounts (stale + weak on one account = 1 in the group)")
    check((idm.get("total:enabled_accounts"), idm.get("total:enabled_people")) == (2, 0),
          f"enabled-account totals: service + VPN account, neither a person's main account: {idm}")

    print("== reports")
    out = os.path.join(tmp, "out")
    since = (DB_TODAY - dt.timedelta(days=6)).isoformat()
    check(run("exec_report.py", "--since", since, "--until", DB_TODAY.isoformat(),
              "--out", os.path.join(out, "exec-region.html")) == 0, "exec_report.py region exited 0")
    check(run("exec_report.py", "--since", since, "--until", DB_TODAY.isoformat(),
              "--site", "Riverside Health", "--out", os.path.join(out, "exec-site.html")) == 0,
          "exec_report.py single site exited 0")
    html_ = open(os.path.join(out, "exec-region.html")).read() if os.path.exists(os.path.join(out, "exec-region.html")) else ""
    check(html_.count('class="page"') == 6, "exec report has 6 pages")
    check("Removable Media (USB)" in html_ and "Business data written" in html_ and "medical images" in html_,
          "exec report has the removable-media page")
    site_html = open(os.path.join(out, "exec-site.html")).read() if os.path.exists(os.path.join(out, "exec-site.html")) else ""
    check("jnurse" not in site_html and "j*****" in site_html and "Ward 3" in site_html,
          "USB people masked in the site report, department shown")
    check("Most business data written" not in html_ and "j*****" not in html_, "region report has no per-person USB table")
    import exec_report
    if exec_report.find_chromium():
        pdf = os.path.join(out, "exec-region.pdf")
        check(os.path.exists(pdf) and open(pdf, "rb").read(5) == b"%PDF-", "exec report also rendered to PDF")
    else:
        print("  SKIP PDF check -- no Chromium on this machine")
    check("What we're protecting" in html_ and "Operating systems" in html_, "exec report has the estate page")
    check("someone@riversidehealth.test" not in html_ and "Infostealer" not in html_,
          "low-severity infostealer risk left out of the external table, account never shown unmasked")
    check("Inbound + internal emails" in html_ and "Delivered to users" in html_, "exec report has the mail-flow funnel")
    check("Indicators of compromise or attack" in html_ and "Reused passwords" in html_ and "WATCHED" not in html_,
          "exec report shows the identity categories, not raw factors")
    check(run("action_pack.py", "--out-dir", out, "--since", since, "--until", DB_TODAY.isoformat()) == 0,
          "action_pack.py exited 0")
    packs = sorted(os.listdir(out)) if os.path.isdir(out) else []
    check(sum(f.endswith(".xlsx") for f in packs) == 4, f"action pack per site + region: {packs}")
    region_xlsx = next((os.path.join(out, f) for f in packs if f.startswith("region-")), None)
    if region_xlsx:
        from openpyxl import load_workbook
        wb = load_workbook(region_xlsx)
        check({"USB file writes", "USB drives", "USB malware"} <= set(wb.sheetnames), f"USB tabs: {wb.sheetnames}")
        ws = wb["USB file writes"]
        hdr = [c.value for c in ws[1]]
        top = dict(zip(hdr, [c.value for c in ws[2]]))
        check(top.get("Person") == "Jo Nurse" and "Email / mailbox data" in (top.get("Flags") or "")
              and "Large volume" in top["Flags"] and "Patient list.xlsx" in (top.get("Largest business files") or ""),
              f"named person first, flagged, with file names: {top}")
        drives = {r[2]: r for r in wb["USB drives"].iter_rows(min_row=2, values_only=True)}
        check("Shared drive" in (drives.get("SER1") or ("",) * 14)[13], f"SER1 used by two people flagged shared: {drives}")
        check(wb["USB malware"].max_row == 2, "USB malware tab lists the detection")
        nr = [dict(zip([c.value for c in wb["Sensors not reporting"][1]], [c.value for c in r]))
              for r in wb["Sensors not reporting"].iter_rows(min_row=2)]
        check(len(nr) == 1 and nr[0]["Hostname"] == "RANDOM01" and nr[0]["Likely"].startswith("Sensor broken")
              and nr[0]["Machine last seen (AD / network)"] is not None,
              f"sensors-not-reporting tab: the broken sensor on a machine in use, with when it was last seen: {nr}")
        acc = [dict(zip([c.value for c in wb["All accounts"][1]], [c.value for c in r]))
               for r in wb["All accounts"].iter_rows(min_row=2)]
        check(acc and acc[0]["Display name"] == "Svc Backup" and acc[0]["Stale"] == "Yes"
              and acc[0]["Password never expires"] == "Yes"
              and any(a["Title"] == "Registered Nurse" and a["Department"] == "Ward 3" for a in acc)
              and all(a["Enabled"] != "No" for a in acc),
              f"All accounts tab: enabled accounts only, stale first, with title/department: {acc[:2]}")

    print("== scorecard")
    conn.commit()   # end this script's read transaction: impact.py's ensure_schema needs table locks
    check(run("impact.py", "--only", "metrics") == 0, "impact.py metrics exited 0")
    sc_out = os.path.join(tmp, "scorecard")
    check(run("scorecard.py", "--out-dir", sc_out, "--month", DB_TODAY.strftime("%Y-%m"), "--no-pdf") == 0,
          "scorecard.py exited 0")
    cards = sorted(os.listdir(sc_out)) if os.path.isdir(sc_out) else []
    check(len(cards) == 4 and all("-scorecard-" in f and f.endswith(".html") for f in cards),
          f"scorecard per site + region: {cards}")
    reg = next((os.path.join(sc_out, f) for f in cards if f.startswith("region-")), None)
    reg_html = open(reg).read() if reg else ""
    check(reg_html.count('<section class="page') == 2 and 'class="page wide"' in reg_html
          and "By health service" in reg_html
          and "Servers patched in the last 35 days" in reg_html and "Riverside Health" in reg_html,
          "region scorecard: measures page + landscape by-service table")
    one = next((os.path.join(sc_out, f) for f in cards if f.startswith("Riverside")), None)
    one_html = open(one).read() if one else ""
    check(one_html.count('<section class="page') == 1 and "Lakeside Health" not in one_html,
          "a site's scorecard shows only that site")
    check("Too early" in one_html, "one day of snapshots: directions are 'too early', not invented")
    import publish
    os.makedirs(os.path.join(tmp, "monthly-2026-11"), exist_ok=True)
    for f in ("Riverside_Health-scorecard-2026-11.pdf", "Riverside_Health-scorecard-2026-11.html",
              "Riverside_Health-actions-2026-11.xlsx"):
        open(os.path.join(tmp, "monthly-2026-11", f), "w").close()
    dest = sorted(d for _, d in publish.candidates(tmp))
    check(dest == ["Riverside_Health/Monthly/2026-11 Riverside_Health Action Pack.xlsx",
                   "Riverside_Health/Monthly/2026-11 Riverside_Health Security Scorecard.pdf"],
          f"publish files the scorecard PDF (not the HTML) next to the action pack: {dest}")

    print("== impact action log outcomes")
    import impact_spec
    today = DB_TODAY   # OUTCOME_SQL compares review dates with the database's current_date
    cur.execute("DELETE FROM impact_actions")
    # (status, closed, ticket_ref, evidence, approved_by, review_date, owner_team) -> expected outcome
    cases = [
        (("Done", today, "SR-1", None, None, None, "Infra"), "remediated"),
        (("Done", today, None, "rescan clean", None, None, "Infra"), "remediated"),
        (("Done", today, "  ", None, None, None, "Infra"), "done_unverified"),       # blank ticket isn't evidence
        (("Done", None, "SR-2", None, None, None, "Infra"), "done_unverified"),      # no closed date
        (("Accepted risk", None, None, None, "CIO", today + dt.timedelta(days=30), "Infra"), "accepted"),
        (("Accepted risk", None, None, None, "CIO", today - dt.timedelta(days=1), "Infra"), "accepted_review"),
        (("Accepted risk", None, None, None, None, today + dt.timedelta(days=30), "Infra"), "accepted_review"),
        (("In progress", None, None, None, None, None, "Infra"), "open"),
        (("Open", None, None, None, None, None, None), "open"),
        ((None, None, None, None, None, None, None), "open"),
    ]
    for i, ((st, closed, tref, ev, appr, review, team), _) in enumerate(cases):
        cur.execute("""INSERT INTO impact_actions (row_no, found, what, severity, owner_team, status, closed,
                                                   ticket_ref, evidence, approved_by, review_date)
                       VALUES (%s, %s, %s, 'High', %s, %s, %s, %s, %s, %s, %s)""",
                    (i + 2, today, f"case {i}", team, st, closed, tref, ev, appr, review))
    got = dict(q(cur, f"SELECT row_no, {impact_spec.OUTCOME_SQL} FROM impact_actions"))
    bad = [(i, exp, got.get(i + 2)) for i, (_, exp) in enumerate(cases) if got.get(i + 2) != exp]
    check(not bad, f"action outcomes: Done needs a closed date + ticket/evidence, accepted risk needs an approver and "
                   f"an unexpired review date (case, expected, got): {bad}")
    conn.commit()

    print("== patch cohort bands and stuck-after-60-days")
    # a Patch Tuesday cohort old enough to have a 60-day figure (second Tuesday of the month 75 days back)
    first = (DB_TODAY - dt.timedelta(days=75)).replace(day=8)
    release = first + dt.timedelta(days=(1 - first.weekday()) % 7)
    lo = dt.datetime.combine(release + dt.timedelta(days=1), dt.time(), dt.timezone.utc)
    now_ts = dt.datetime.now(dt.timezone.utc)
    cur.execute("""INSERT INTO assets (source, source_asset_id, hostname, product_type, last_seen, site_label) VALUES
                   ('falcon', 'coh-a', 'COH-SRV1', 'server', %s, 'Riverside Health'),
                   ('falcon', 'coh-b', 'COH-WS1', 'workstation', %s, 'Riverside Health')""",
                (now_ts, now_ts - dt.timedelta(days=40)))
    # coh-a: 10 findings, 8 fixed in 20 days, 1 at day 65, 1 still open -> 2 open at 60, 1 now
    # coh-b: 5 open (+1 expired, left out) -> 5 / 5.  coh-c (not in assets): 4 fixed by day 10 -> not stuck
    rows = [("coh-a", "FIXED", 20)] * 8 + [("coh-a", "FIXED", 65), ("coh-a", "OPEN", None)] \
        + [("coh-b", "OPEN", None)] * 5 + [("coh-b", "EXPIRED", None)] + [("coh-c", "FIXED", 10)] * 4
    site = {"coh-a": "Riverside Health", "coh-b": "Riverside Health", "coh-c": "Lakeside Health"}
    for aid in site:      # assessed before the release, so the host counts in the cohort
        cur.execute("""INSERT INTO vuln_findings (source, source_asset_id, source_rule_id, state, severity, first_found,
                       last_found, product_vendor, site_label) VALUES ('falcon_spotlight', %s, 'base', 'OPEN', 'low',
                       %s, %s, 'other', %s)""", (aid, lo - dt.timedelta(days=30), now_ts, site[aid]))
    for i, (aid, state, fixed) in enumerate(rows):
        cur.execute("""INSERT INTO vuln_findings (source, source_asset_id, source_rule_id, state, severity, first_found,
                       last_found, last_fixed, product_vendor, site_label) VALUES ('falcon_spotlight', %s, %s, %s,
                       'high', %s, %s, %s, 'microsoft', %s)""",
                    (aid, f"coh-{i}", state, lo + dt.timedelta(days=2), now_ts,
                     None if fixed is None else lo + dt.timedelta(days=fixed), site[aid]))
    conn.commit()
    check(run("impact.py", "--only", "cohorts") == 0, "impact.py cohorts exited 0")
    got = {r[0]: tuple(r[1:]) for r in q(cur, """SELECT source_asset_id, findings, open_at_60, open_now
                                                  FROM patch_cohort_stuck WHERE source_asset_id LIKE 'coh-%%'""")}
    check(got == {"coh-a": (10, 2, 1), "coh-b": (5, 5, 5)},
          f"stuck hosts: open at day 60 and now per host, expired left out, fully fixed host absent: {got}")
    off = q(cur, """SELECT m.cohort, m.site_label, m.findings - m.expired - m.closed_60, coalesce(sum(s.open_at_60), 0)
                    FROM patch_cohort_metrics m LEFT JOIN patch_cohort_stuck s
                      ON s.cohort = m.cohort AND s.site_label = m.site_label
                    WHERE m.closed_60 IS NOT NULL GROUP BY 1, 2, 3 HAVING m.findings - m.expired - m.closed_60
                          <> coalesce(sum(s.open_at_60), 0)""")
    check(not off and q(cur, "SELECT count(*) FROM patch_cohort_stuck")[0][0] > 0,
          f"stuck rows reconcile to the cohort's 60-day figure for every cohort and site: {off}")
    check(not q(cur, """SELECT 1 FROM patch_cohort_stuck s JOIN patch_cohort_metrics m USING (cohort)
                         WHERE m.closed_60 IS NULL"""), "no stuck rows for a cohort younger than 60 days")
    import impact_spec
    bands = [impact_spec.cohort_band(k, v) for k, v in
             (("closed_60", 95), ("closed_60", 94.9), ("closed_60", 84.9), ("closed_14", 70), ("closed_7", 99),
              ("closed_30", None))]
    check(bands == ["green", "amber", "red", "green", None, None],
          f"cohort bands: green from the target, amber below it, red below amber, none for 7 days or no value: {bands}")
    imp_dash = json.load(open(os.path.join(ROOT, "grafana", "secops-impact.json")))
    ip = {p.get("title"): p for p in walk_panels(imp_dash.get("panels", []))}
    steps = {o["matcher"]["options"]: [st.get("value") for prop in o["properties"] if prop["id"] == "thresholds"
                                       for st in prop["value"]["steps"]]
             for o in ip["How fast each Patch Tuesday gets fixed"]["fieldConfig"]["overrides"]}
    want = {"14 days %": [None, *impact_spec.COHORT_TARGETS["closed_14"]],
            "30 days %": [None, *impact_spec.COHORT_TARGETS["closed_30"]],
            "60 days %": [None, *impact_spec.COHORT_TARGETS["closed_60"]]}
    check(steps == want, f"cohort table colours come from COHORT_TARGETS, 7 days and so far uncoloured: {steps}")
    cur.execute(dash_sql(ip["Stuck hosts"]["targets"][0]["rawSql"]))
    cols = [c[0] for c in cur.description]
    hosts = {r[cols.index("Host")]: (r[cols.index("Check-in")], r[cols.index("Type")], r[cols.index("Open at 60 days")])
             for r in cur.fetchall()}
    check(hosts.get("COH-SRV1") == ("Seen in last 7 days", "Server", 2)
          and hosts.get("COH-WS1") == ("Silent 30+ days", "Workstation", 5)
          and hosts.get("coh-c") is None,
          f"stuck hosts panel: check-in bucket, type and open-at-60 per host: "
          f"{ {k: v for k, v in hosts.items() if k.upper().startswith('COH')} }")
    cur.execute("""INSERT INTO lm_devices (device_id, display_name, host_key, site_label, team, collected_at)
                   VALUES (9901, 'COH-SRV1', 'coh-srv1', 'Riverside Health', 'Systems, Cyber', now())""")
    cur.execute(dash_sql(ip["Stuck servers by team"]["targets"][0]["rawSql"]))
    tcols = [c[0] for c in cur.description]
    teams = {r[0]: dict(zip(tcols, r)) for r in cur.fetchall()}
    check(all(teams.get(t, {}).get("Servers stuck") == 1 and teams[t]["Open at 60 days"] == 2
              and teams[t]["Seen in last 7 days"] == 1 for t in ("Systems", "Cyber")),
          f"stuck servers by team: a server in two LogicMonitor teams counts in both: {teams}")
    cur.execute(dash_sql(ip["Stuck hosts"]["targets"][0]["rawSql"]))
    team_col = {r[cols.index("Host")]: r[cols.index("Team")] for r in cur.fetchall()}
    check(team_col.get("COH-SRV1") == "Cyber, Systems" and team_col.get("COH-WS1") is None,
          f"stuck hosts: team shown for servers only: { {k: v for k, v in team_col.items() if k.startswith('COH')} }")
    cur.execute("DELETE FROM lm_devices WHERE device_id = 9901")
    conn.commit()
    imp_out = os.path.join(tmp, "impact")
    check(run("impact_report.py", "--out-dir", imp_out, "--no-pdf") == 0, "impact_report.py exited 0")
    imp_html = "".join(open(f).read() for f in glob.glob(os.path.join(imp_out, "*.html")))
    check("Resolved" not in imp_html and "Risk accepted" in imp_html and "Awaiting owner" in imp_html
          and "10 issues logged: 2 remediated, 3 accepted as risk, 3 still open and 2 marked Done with no evidence"
          in imp_html,
          "impact report keeps outcomes separate (no combined 'Resolved') and its headline reconciles to the log")
    check("Shading is the target for each window" in imp_html
          and any(f"background:{f}" in imp_html for f in ("#dcfce7", "#fef3c7", "#fee2e2")),
          "impact report shades cohort percentages against the same targets as the dashboard")
    cur.execute("DELETE FROM vuln_findings WHERE source_asset_id LIKE 'coh-%'")
    cur.execute("DELETE FROM assets WHERE source_asset_id LIKE 'coh-%'")
    conn.commit()

    print("== cve watch")
    conn.commit()
    srv = mock_vendors.start(PORT)
    # LogicMonitor IIS servers (nightly data): two existing devices gain the category, plus new ones
    cur.execute("UPDATE lm_devices SET categories = '{MSSQL,MicrosoftIIS}' WHERE device_id = 101")
    cur.execute("UPDATE lm_devices SET categories = '{MicrosoftIIS}' WHERE device_id = 102")
    cur.execute("""INSERT INTO lm_devices (device_id, display_name, host_key, ips, categories, site_label, team,
                                           patch_group, collected_at) VALUES
        (106, 'RVH-WEB01', 'rvh-web01', '{10.1.5.20}', '{MicrosoftIIS}', 'Riverside Health', 'Apps', 'Servers (Tier 2)', now()),
        (107, 'RVH-WEB02', 'rvh-web02', '{10.1.5.21}', '{MicrosoftIIS}', 'Riverside Health', NULL, NULL, now()),
        (108, 'RVH-INTRA01', 'rvh-intra01', '{10.1.5.30}', '{MicrosoftIIS}', 'Riverside Health', NULL, NULL, now()),
        (109, 'RVH-OLD01', 'rvh-old01', '{10.1.5.31}', '{MicrosoftIIS}', 'Riverside Health', NULL, NULL, now()),
        (110, 'RVH-INTRA02', 'rvh-intra02', '{127.0.0.1}', '{MicrosoftIIS}', 'Riverside Health', NULL, NULL, now()),
        (111, 'RVH-WS01', 'rvh-ws01', '{10.1.2.3}', '{MicrosoftIIS}', 'Riverside Health', NULL, NULL, now())""")
    # their Falcon sensors (Hadrian's mock already has 203.0.113.5 and 198.51.100.7 on 443)
    cur.execute("""INSERT INTO assets (source, source_asset_id, hostname, product_type, last_seen, ips, external_ip,
                                       tags, site_label, os_version) VALUES
        ('falcon', 'aid7', 'RVH-WEB01', 'server', now(), '{10.1.5.20}', '203.0.113.5', '{}', 'Riverside Health', 'Windows Server 2022'),
        ('falcon', 'aid8', 'RVH-WEB02', 'server', now(), '{10.1.5.21}', '198.51.100.7', '{}', 'Riverside Health', NULL),
        ('falcon', 'aid9', 'RVH-WEB03', 'server', now(), '{10.1.5.22}', '198.51.100.7', '{}', 'Riverside Health', NULL),
        ('falcon', 'aid10', 'RVH-INTRA01', 'server', now(), '{10.1.5.30}', NULL, '{}', 'Riverside Health', NULL),
        ('falcon', 'aid11', 'RVH-OLD01', 'server', now() - interval '10 days', '{10.1.5.31}', NULL,
         '{FalconGroupingTags/DMZ}', 'Riverside Health', NULL),
        ('falcon', 'aid12', 'RVH-INTRA02', 'server', now(), '{127.0.0.1}', NULL, '{}', 'Riverside Health', NULL)""")
    # an external name that internal DNS resolves to a server's own address
    cur.execute("""INSERT INTO external_assets (source, asset_id, name, ips, ports, site_label)
                   VALUES ('hadrian', 'loc', 'localhost', '{}', '{8443}', 'Riverside Health')""")
    conn.commit()
    pushes_now = lambda: [{k: v[0] for k, v in c[2].items()} for c in mock_vendors.CALLS
                          if c[1] == "/pushover/1/messages.json"]

    def watch(*extra):
        n0 = len(pushes_now())
        r = subprocess.run([sys.executable, "cve_watch.py", "--config", cfgp, *extra], cwd=ROOT,
                           capture_output=True, text=True)
        if r.returncode != 0:
            print(r.stdout[-3000:], r.stderr[-3000:])
        conn.commit()
        return r, pushes_now()[n0:]

    def hosts():
        rows = q(cur, """SELECT host_key, status, exposure, source, alerted_at IS NOT NULL, external_names,
                                exposure_reason, status_detail, retired
                         FROM cve_watch_hosts WHERE watch = 'nemesiis'""")
        conn.commit()
        return {r[0]: r[1:] for r in rows}

    r, p = watch("--probe")
    check(r.returncode == 0 and "MicrosoftIIS=" in r.stdout and "servers in scope from LogicMonitor: 8" in r.stdout
          and "CVE-2026-142748 open=" in r.stdout and not p,
          f"--probe: counts only, writes and sends nothing ({r.stdout[-600:]})")
    check(not q(cur, "SELECT 1 FROM cve_watch_hosts"), "--probe stored nothing")
    cur.execute("""INSERT INTO cve_watch_hosts (watch, host_key, source, site_label, status, exposure, checked_at)
                   VALUES ('old-split', 'x1', 'LogicMonitor', 'RVH', 'Vulnerable', 'Internal', now())""")
    conn.commit()
    r, p = watch()
    check(q(cur, "SELECT retired FROM cve_watch_hosts WHERE watch = 'old-split'") == [(True,)],
          "a watch no longer in the config has its rows retired (leaves the dropdown)")
    cur.execute("DELETE FROM cve_watch_hosts WHERE watch = 'old-split'")
    conn.commit()
    h = hosts()
    cur.execute("""INSERT INTO host_insights (aid, asset_roles) VALUES ('aid4', ARRAY['Web server'])
                   ON CONFLICT (aid) DO UPDATE SET asset_roles = EXCLUDED.asset_roles""")
    conn.commit()
    rp, _ = watch("--probe")
    gap = [ln for ln in rp.stdout.splitlines() if ln.startswith("[nemesiis]") and ("scope gap" in ln or "  " in ln)]
    check(rp.returncode == 0 and any("Spotlight flags the CVE ('Falcon only' rows): " in ln and "outside the scope" in ln
                                     for ln in gap)
          and any("Falcon asset roles matching" in ln and "Web server=1" in ln and "1 outside the scope: 1 not in "
                  "LogicMonitor" in ln for ln in gap)
          and any("any Falcon evidence:" in ln for ln in gap) and "mystery" not in rp.stdout.lower(),
          f"--probe scope gap: Falcon evidence outside the LogicMonitor scope, counts only: {gap}")
    base_cfg = open(cfgp).read()
    open(cfgp, "w").write(base_cfg + '\nserver_roles:\n  gap_exclude_falcon_tags: ["(?i)/patch-t9$"]\n')
    try:
        rp, _ = watch("--probe")
    finally:
        open(cfgp, "w").write(base_cfg)
    gap = [ln for ln in rp.stdout.splitlines() if ln.startswith("[nemesiis]") and ("scope gap" in ln or "  " in ln)]
    check(rp.returncode == 0 and any("scope gap leaves out 1 servers" in ln for ln in gap)
          and not any("Web server=1" in ln for ln in gap) and "mystery" not in rp.stdout.lower(),
          f"--probe scope gap: servers matching server_roles.gap_exclude_falcon_tags left out, count printed: {gap}")
    cur.execute("DELETE FROM host_insights WHERE aid = 'aid4'")
    conn.commit()
    want = {
        "lkh-srv01": ("Patched", "Possibly public", "LogicMonitor", False),
        "rvh-app02": ("No sensor", "Internal", "LogicMonitor", False),
        "rvh-web01": ("Vulnerable", "Public", "LogicMonitor", True),
        "rvh-web02": ("Vulnerable", "Internal", "LogicMonitor", False),
        "rvh-intra01": ("No finding", "Internal", "LogicMonitor", False),
        "rvh-old01": ("Sensor stale", "Possibly public", "LogicMonitor", False),
        "rvh-intra02": ("Vulnerable", "Possibly public", "LogicMonitor", False),
        "mystery": ("Vulnerable", "Internal", "Falcon only", False),
    }
    got = {k: v[:4] for k, v in h.items()}
    check(r.returncode == 0 and got == want, f"cve_watch: status / exposure / source per server: {got}")
    check("rvh-ws01" not in h, "servers only: a workstation's open finding and an LM entry matching a workstation "
                               "sensor are both left out")
    check(h["rvh-web01"][4] == ["portal.riversidehealth.test"]
          and "(1:1 NAT) and seen externally (ports 443), and a firewall rule publishes it here" in h["rvh-web01"][5],
          f"1:1 NAT address seen by Hadrian AND routed here by the firewall -> Public: {h['rvh-web01'][4:6]}")
    check(h["rvh-intra02"][4] == ["localhost"] and "resolves internally to its address 127.0.0.1, but no firewall "
          "rule routes its public address here" in h["rvh-intra02"][5],
          f"name resolving internally to it, nothing routed here -> capped at Possibly public: {h['rvh-intra02'][4:6]}")
    import cve_watch as cw0
    hd = ({"198.51.100.7": {"443"}}, {"app.example.org": ("app.example.org", {"443"})},
          {"198.51.100.7": {"app.example.org"}})
    asset = {"ips": ["10.0.0.5"]}
    dns = {"10.0.0.5": {"app.example.org"}}
    def pubrow(int_ip, scope="unrestricted"):
        return {"source": "fortimanager", "container": "a/p", "rule_id": "1", "rule_name": None, "object_name": "v",
                "ext_ip": "198.51.100.7", "ext_port": "443", "int_ip": int_ip, "int_port": "443", "src_any": True,
                "src_detail": None, "src_scope": scope}
    cases = [
        cw0.classify_exposure("x", asset, None, hd, {}, dns, False, {}, 1, {"10.0.0.5": [pubrow("10.0.0.5")]}),
        cw0.classify_exposure("x", asset, None, hd, {}, dns, False, {}, 1, {"10.0.0.9": [pubrow("10.0.0.9")]}),
        cw0.classify_exposure("x", asset, None, hd, {}, dns, False, {"inference_tier": "note"}, 1, {}),
        cw0.classify_exposure("app", {"ips": ["10.0.0.6"]}, None, hd, {}, {}, False, {}, 1, {}),
        cw0.classify_exposure("x", asset, None, hd, {}, dns, False, {}, 1,
                              {"10.0.0.5": [pubrow("10.0.0.5", "strict")]}),
    ]
    tiers = [c[0] for c in cases]
    check(tiers == ["Public", "Possibly public", "Internal", "Possibly public", "Possibly public"]
          and "routes its public address here" in cases[0][1] and "but no firewall rule" in cases[2][1]
          and "(same name), but no firewall rule routes it here" in cases[3][1],
          f"inference needs the firewall: DNS + VIP here -> Public; VIP to another server -> capped; inference_tier "
          f"note -> Internal with the note; same hostname only -> capped; strict rule -> Possibly public: {tiers}")
    wrow = dict(pubrow("10.0.0.5"), exposure_reach="wan", fw_reach="wan", seen_externally=False)
    wan_cases = [
        cw0.classify_exposure("x", asset, None, hd, {}, {}, False, {}, 1, {"10.0.0.5": [wrow]}),
        cw0.classify_exposure("x", asset, None, hd, {}, {}, False, {"wan_tier": "possible"}, 1, {"10.0.0.5": [wrow]}),
        cw0.classify_exposure("x", asset, None, hd, {}, dns, False, {}, 1, {"10.0.0.5": [wrow]}),
        cw0.classify_exposure("x", asset, None, hd, {}, {}, False, {}, 1,
                              {"10.0.0.5": [wrow, pubrow("10.0.0.5", "strict")]}),
    ]
    check([c[0] for c in wan_cases] == ["Internal", "Possibly public", "Possibly public", "Possibly public"]
          and wan_cases[0][1].startswith("WAN available: ") and "WAN available" in wan_cases[3][1]
          and "but no firewall rule routes its public address here" in wan_cases[2][1],
          f"WAN-only rule: Internal with 'WAN available' (wan_tier possible -> Possibly public); it doesn't make an "
          f"internal DNS match Public; beside an internet strict rule -> Possibly public: {wan_cases}")
    check("shared by 2 servers (outbound NAT; not evidence it's published)" in h["rvh-web02"][5],
          f"shared egress IP: a note, not a tier (default): {h['rvh-web02'][5]}")
    cfg_nat = os.path.join(tmp, "config-shared-nat.yaml")
    open(cfg_nat, "w").write(open(cfgp).read().replace("exposure: {dmz:", "exposure: {shared_nat_counts_as_possible: true, dmz:"))
    subprocess.run([sys.executable, "cve_watch.py", "--config", cfg_nat], cwd=ROOT, capture_output=True, text=True)
    conn.commit()
    check(hosts()["rvh-web02"][1] == "Possibly public", "shared_nat_counts_as_possible: true restores the old rule")
    watch()
    check("Falcon marks it internet-exposed" in h["lkh-srv01"][5] and "DMZ match: Falcon tag" in h["rvh-old01"][5],
          f"Falcon internet exposure and DMZ rule -> Possibly public: {h['lkh-srv01'][5]} / {h['rvh-old01'][5]}")
    check("no findings yet for CVE-2026-145705" in h["lkh-srv01"][6],
          f"a CVE Falcon isn't assessing yet is called out: {h['lkh-srv01'][6]}")
    cves = dict((c, (o, f)) for c, o, f in q(cur, "SELECT cve_id, open_hosts, fixed_hosts FROM cve_watch_cves"))
    check(cves == {"CVE-2026-142748": (5, 1), "CVE-2026-145705": (0, 0)}, f"per-CVE Falcon coverage: {cves}")
    sl = dict(q(cur, """SELECT slice, sum(hosts) FROM cve_watch_counts
                        WHERE checked_at = (SELECT max(checked_at) FROM cve_watch_counts) GROUP BY 1"""))
    check(sl == {"Unpatched": 3, "Patched": 1, "No finding": 1, "Can't tell": 2},
          f"each run records the donut slice: {sl}")
    counted = q(cur, "SELECT sum(hosts) FROM cve_watch_counts WHERE checked_at = (SELECT max(checked_at) FROM cve_watch_counts)")
    check(counted == [(7,)], f"progress counts cover LogicMonitor servers only, not Falcon-only ones: {counted}")
    by_team = dict(q(cur, """SELECT team, sum(hosts) FROM cve_watch_counts
                              WHERE checked_at = (SELECT max(checked_at) FROM cve_watch_counts) GROUP BY team"""))
    check(by_team == {"Apps": 1, "Cyber, Power BI, Systems": 1, "(no team)": 5},
          f"progress counts split by team, servers with none under '(no team)': {by_team}")
    check(len(p) == 1 and p[0]["priority"] == "1" and "1 public server vulnerable" in p[0]["title"]
          and "RVH-WEB01" in p[0]["message"] and "RVH-INTRA02" not in p[0]["message"]
          and "rvh-web02" not in p[0]["message"].lower(),
          f"one high-priority Pushover for the Public + Vulnerable servers only: {p}")
    r, p = watch()
    check(r.returncode == 0 and not p, f"next run: nothing new, no repeat alert ({len(p)} pushes)")
    mock_vendors.WATCH_VULNS[1]["status"] = "closed"
    mock_vendors.WATCH_VULNS[1]["closed_timestamp"] = mock_vendors.iso(0)
    r, p = watch()
    h = hosts()
    check(h["rvh-web01"][0] == "Patched" and not h["rvh-web01"][3] and not p,
          f"patched: status flips, alert state clears, nothing sent ({h['rvh-web01'][:4]})")
    mock_vendors.WATCH_VULNS[1]["status"] = "reopen"
    r, p = watch()
    check(len(p) == 1 and "1 public server vulnerable" in p[0]["title"] and "RVH-INTRA02" not in p[0]["message"],
          f"reopened: alerts again for that server alone: {p}")
    cur.execute("UPDATE lm_devices SET retired = TRUE WHERE device_id = 108")
    conn.commit()
    watch()
    check(hosts()["rvh-intra01"][7] is True, "a server no longer in scope is retired")
    mock_vendors.CVE_WATCH_FAIL = True
    r1, p1 = watch()
    r2, p2 = watch()
    check(r1.returncode == 1 and len(p1) == 1 and "CVE watch failing" in p1[0]["title"]
          and r2.returncode == 1 and not p2,
          f"failing: one alert when it starts failing, none while it stays failed ({r1.returncode}, {p1}, {p2})")
    mock_vendors.CVE_WATCH_FAIL = False
    r, p = watch()
    st = q(cur, "SELECT status FROM collector_runs WHERE collector = 'cve_watch' ORDER BY started_at DESC LIMIT 1")
    check(r.returncode == 0 and st == [("ok",)], f"recovers on the next run ({st})")

    # A staged watch: set up before an announced release's CVE IDs are out (scope + exposure, nothing assessed)
    cfg_st = os.path.join(tmp, "config-staged.yaml")
    open(cfg_st, "w").write(open(cfgp).read().replace(
        '    nemesiis: {title: NemesIIS,',
        '    php-staged: {title: PHP staged, staged: true, cves: [], lm_categories_regex: "(?i)iis"}\n'
        '    nemesiis: {title: NemesIIS,'))
    n0 = len(pushes_now())
    calls0 = len(mock_vendors.CALLS)
    r = subprocess.run([sys.executable, "cve_watch.py", "--config", cfg_st], cwd=ROOT, capture_output=True, text=True)
    conn.commit()
    staged = dict(q(cur, """SELECT status, count(*) FROM cve_watch_hosts
                            WHERE watch = 'php-staged' AND NOT retired GROUP BY 1"""))
    details = {d for (d,) in q(cur, """SELECT status_detail FROM cve_watch_hosts
                                       WHERE watch = 'php-staged' AND status = 'Not assessed'""")}
    st = q(cur, """SELECT status, stats->'php-staged'->>'staged', stats->'php-staged'->>'spotlight_records'
                   FROM collector_runs WHERE collector = 'cve_watch' ORDER BY started_at DESC LIMIT 1""")
    spot = [c for c in mock_vendors.CALLS[calls0:] if c[1].endswith("/vulnerabilities/v1") and "cve.id:[]" in str(c[2])]
    check(r.returncode == 0 and set(staged) <= {"Not assessed", "No sensor", "Sensor stale"}
          and staged.get("Not assessed", 0) >= 1 and details == {"staged watch: CVE IDs not published yet"}
          and st == [("ok", "true", "0")] and len(pushes_now()) == n0 and not spot
          and not q(cur, "SELECT 1 FROM cve_watch_cves WHERE watch = 'php-staged'"),
          f"staged watch with no CVEs: scope and exposure only, all Not assessed, no alert, no empty Spotlight "
          f"query ({r.returncode}, {staged}, {details}, {st}, {r.stderr[-300:]})")
    rp = subprocess.run([sys.executable, "cve_watch.py", "--config", cfg_st, "--probe"], cwd=ROOT,
                        capture_output=True, text=True)
    check(rp.returncode == 0 and "[php-staged] no CVEs listed (staged): Spotlight not queried" in rp.stdout,
          f"--probe on a staged watch: says so, no Spotlight query ({rp.stdout[-400:]})")
    open(cfg_st, "w").write(open(cfgp).read().replace(
        '    nemesiis: {title: NemesIIS,', '    php-unstaged: {title: PHP, cves: []}\n    nemesiis: {title: NemesIIS,'))
    r = subprocess.run([sys.executable, "cve_watch.py", "--config", cfg_st], cwd=ROOT, capture_output=True, text=True)
    conn.commit()
    st = q(cur, """SELECT status, stats->'failed_watches' FROM collector_runs WHERE collector = 'cve_watch'
                   ORDER BY started_at DESC LIMIT 1""")
    check(r.returncode == 0 and st == [("partial", ["php-unstaged"])] and "set `staged: true`" in r.stderr,
          f"no CVEs and not staged: that watch fails (naming the fix), the others run ({r.returncode}, {st})")
    r, p = watch()
    check(r.returncode == 0 and q(cur, "SELECT count(*) FROM cve_watch_hosts WHERE watch = 'php-staged' "
                                       "AND NOT retired") == [(0,)],
          "back on the normal config: the staged watch's rows are retired")

    # Watches in their own file (cve_watch.watches_file); each watch fails on its own; --check
    cfg_wf = os.path.join(tmp, "config-watches-file.yaml")
    wf = os.path.join(tmp, "watches.yaml")
    open(cfg_wf, "w").write(open(cfgp).read().replace("  watches:\n", "  watches_file: watches.yaml\n  watches:\n", 1))
    good = 'watches:\n  php-file: {title: PHP from file, staged: true, cves: [], lm_categories_regex: "(?i)iis"}\n'

    def wf_run(text, *extra):
        open(wf, "w").write(text)
        n0 = len(pushes_now())
        r = subprocess.run([sys.executable, "cve_watch.py", "--config", cfg_wf, *extra], cwd=ROOT,
                           capture_output=True, text=True)
        conn.commit()
        return r, pushes_now()[n0:]

    def live(watch_name):
        return q(cur, "SELECT count(*) FROM cve_watch_hosts WHERE watch = %s AND NOT retired", watch_name)[0][0]

    r, p = wf_run(good)
    check(r.returncode == 0 and live("php-file") >= 1 and live("nemesiis") >= 1 and not p,
          f"watches_file: its watches run beside config.yaml's ({r.returncode}, {live('php-file')}, {r.stderr[-300:]})")
    rc, _ = wf_run(good, "--check")
    check(rc.returncode == 0 and "[php-file] PHP from file: staged" in rc.stdout and "0 error(s)" in rc.stdout,
          f"--check on a good file: exit 0, each watch listed ({rc.stdout[-400:]})")
    rc, _ = wf_run('watches:\n  bad: {title: Bad, cves: ["CVE-2026-1", "nope"], lm_categories_regex: "(", '
                   'role: NoSuchRole, colour: blue, fixed_by: {CVE-2026-9999: {min_bild: {}}}}\n', "--check")
    out = rc.stdout
    check(rc.returncode == 1 and "unknown key(s) colour" in out and "not CVE IDs: CVE-2026-1, NOPE" in out
          and "lm_categories_regex doesn't compile" in out and "role 'NoSuchRole' isn't defined" in out
          and "fixed_by CVE-2026-9999: unknown key(s) min_bild" in out and "isn't one of the watch's cves" in out,
          f"--check on a bad watch: exit 1, names each problem ({out[-900:]})")
    rc, _ = wf_run('watches:\n  nemesiis: {title: dup, cves: ["CVE-2026-142748"], lm_categories_regex: "x"}\n',
                   "--check")
    check(rc.returncode == 1 and "in both config.yaml and" in rc.stdout,
          f"--check: a watch in both config.yaml and the file is an error ({rc.stdout[-300:]})")
    r, p = wf_run("watches:\n  php-file: {title: [unclosed\n")
    st = q(cur, "SELECT status FROM collector_runs WHERE collector = 'cve_watch' ORDER BY started_at DESC LIMIT 1")
    check(r.returncode == 1 and st == [("error",)] and live("php-file") >= 1 and live("nemesiis") >= 1
          and len(p) == 1 and "CVE watch failing" in p[0]["title"] and "not valid YAML" in p[0]["message"],
          f"watches file not valid YAML: run fails, nothing retired, one alert ({r.returncode}, {st}, {p})")
    r, p = wf_run(good)
    check(r.returncode == 0 and not p, f"fixed file: runs again ({r.returncode}, {p})")
    bad_role = good + '  broken: {title: Broken watch, cves: ["CVE-2026-142748"], role: NoSuchRole}\n'
    r, p = wf_run(bad_role)
    st = q(cur, """SELECT status, stats->'failed_watches', stats->'nemesiis'->>'hosts' FROM collector_runs
                   WHERE collector = 'cve_watch' ORDER BY started_at DESC LIMIT 1""")
    check(r.returncode == 0 and st[0][0] == "partial" and st[0][1] == ["broken"] and st[0][2]
          and live("php-file") >= 1 and len(p) == 1 and "1 watch failing" in p[0]["title"]
          and "Broken watch" in p[0]["message"] and "NoSuchRole" in p[0]["message"],
          f"one watch failing: the others run, run 'partial', one alert naming it ({r.returncode}, {st}, {p})")
    r, p = wf_run(bad_role)
    check(r.returncode == 0 and not p, f"still failing: no repeat alert ({len(p)} pushes)")
    r, p = wf_run(good)
    check(r.returncode == 0 and not p and q(cur, """SELECT status FROM collector_runs WHERE collector = 'cve_watch'
                                                    ORDER BY started_at DESC LIMIT 1""") == [("ok",)],
          "failing watch removed: back to ok")
    r, p = watch()
    check(r.returncode == 0 and live("php-file") == 0, "back on config.yaml alone: the file's watch is retired")

    # A lost indent (live 2026-12-17: watches_file at the top level, so the file was never read) and no
    # watches at all used to exit 0 quietly: no run recorded, dashboard frozen, no alert.
    def last_run():
        conn.commit()
        return q(cur, "SELECT status, error, stats FROM collector_runs WHERE collector = 'cve_watch' "
                      "ORDER BY started_at DESC LIMIT 1")[0]

    def cfg_run(path, *extra):
        n0 = len(pushes_now())
        r = subprocess.run([sys.executable, "cve_watch.py", "--config", path, *extra], cwd=ROOT,
                           capture_output=True, text=True)
        conn.commit()
        return r, pushes_now()[n0:]

    base = open(cfgp).read()
    open(wf, "w").write(good)
    cfg_lost = os.path.join(tmp, "config-lost-indent.yaml")
    open(cfg_lost, "w").write(base.replace("  watches:\n", "  old_watches:\n", 1) + "\nwatches_file: watches.yaml\n")
    r, p = cfg_run(cfg_lost)
    st, err, _ = last_run()
    check(r.returncode == 1 and st == "error" and "found no watches" in (err or "") and "top level" in (err or "")
          and live("nemesiis") >= 1 and len(p) == 1 and "CVE watch failing" in p[0]["title"]
          and "indent it under cve_watch" in p[0]["message"],
          f"enabled, no watches, watches_file at the top level: run fails naming it, rows kept, one alert "
          f"({r.returncode}, {st}, {err}, {p})")
    r, p = cfg_run(cfg_lost)
    check(r.returncode == 1 and not p, f"still no watches: no repeat alert ({len(p)} pushes)")
    rc, _ = cfg_run(cfg_lost, "--check")
    check(rc.returncode == 1 and "ERROR `watches_file` is at the top level of config.yaml" in rc.stdout
          and "found no watches" in rc.stdout, f"--check: lost indent is an error, exit 1 ({rc.stdout[-500:]})")

    cfg_half = os.path.join(tmp, "config-half.yaml")
    open(cfg_half, "w").write(base + "\nwatches_file: watches.yaml\n")
    r, p = cfg_run(cfg_half)
    st, err, stt = last_run()
    check(r.returncode == 0 and st == "partial" and stt.get("misplaced_settings") and live("nemesiis") >= 1
          and len(p) == 1 and "wrong place" in p[0]["title"],
          f"misplaced watches_file beside inline watches: those run, 'partial', one alert ({r.returncode}, {st}, {p})")
    r, p = cfg_run(cfg_half)
    check(r.returncode == 0 and not p, f"still misplaced: no repeat alert ({len(p)} pushes)")

    cfg_off = os.path.join(tmp, "config-all-disabled.yaml")
    open(cfg_off, "w").write(base.replace("  watches:\n", "  watches_file: watches.yaml\n  old_watches:\n", 1))
    open(wf, "w").write('watches:\n  php-file: {title: PHP, staged: true, cves: [], lm_categories_regex: "(?i)iis", enabled: false}\n')
    r, p = cfg_run(cfg_off)
    st, err, stt = last_run()
    check(r.returncode == 0 and st == "ok" and stt.get("enabled_watches") == 0 and live("nemesiis") == 0 and not p,
          f"every watch disabled: ok run recorded, rows retired, no alert ({r.returncode}, {st}, {stt}, {p})")
    rc, _ = cfg_run(cfg_off, "--check")
    check(rc.returncode == 0, f"--check: every watch disabled isn't an error ({rc.stdout[-300:]})")
    r, p = watch()
    check(r.returncode == 0 and live("nemesiis") >= 1, "back on config.yaml: rows return")

    # Hadrian probe (read-only): technologies per asset, CVE -> assets; counts and catalogue names only
    rh = subprocess.run([sys.executable, "tools/hadrian_probe.py", "--config", cfgp, "--sample", "10"], cwd=ROOT,
                        capture_output=True, text=True)
    out = rh.stdout
    check(rh.returncode == 0 and "responses: 200=2, 404=1" in out and "assets with technology names: 2 of 2; matching" in out
          and "PHP: 1 <--" in out and "Node.js: 1" in out and "PHP versions: 8.1.2=1" in out
          and "technologies[]: " not in out.split("technology-like fields")[0]
          and "items on this page: 1" in out and "item asset types: Domain=1" in out
          and re.search(r"entries mentioning .*php.*: 1 \(CVE-2024-4577\)", out)
          and "riversidehealth" not in out and "lakesidehealth" not in out and "203.0.113" not in out
          and "org1" not in out,
          f"hadrian_probe: technology names and counts, no asset names / IPs / org id ({rh.returncode}, "
          f"{out[-1500:]}{rh.stderr[-500:]})")

    # A third CVE Spotlight doesn't assess yet, judged by Windows build / installed KB (fixed_by)
    cfg_fb = os.path.join(tmp, "config-fixed-by.yaml")
    open(cfg_fb, "w").write(open(cfgp).read().replace(
        'cves: ["CVE-2026-142748", "cve-2026-145705"], lm_categories_regex: "(?i)iis"',
        'cves: ["CVE-2026-142748", "cve-2026-145705", "CVE-2026-105519"], lm_categories_regex: "(?i)iis", '
        'fixed_by: {"cve-2026-105519": {min_build: {"17763": 6000, "20348": 2900}, kbs: ["KB5143580"], '
        'no_fix_builds: {"7601": "Server 2008 R2", "9600": null}}}'))
    cur.execute("UPDATE assets SET kernel_version = '10.0.17763.9999', last_seen = now() - interval '10 days' "
                "WHERE source_asset_id = 'aid2'")   # live says .5000, seen 2 days ago
    cur.execute("UPDATE assets SET kernel_version = '10.0.17763.7000' WHERE source_asset_id = 'aid7'")  # at/above
    # KB active but the kernel file still on the older build (live 2026-12-11: an IIS-only update doesn't
    # replace the kernel): the KB decides, not the build
    cur.execute("UPDATE assets SET kernel_version = '10.0.20348.2000' WHERE source_asset_id = 'aid12'")
    cur.execute("UPDATE assets SET kernel_version = '10.0.20348.2000' WHERE source_asset_id = 'aid11'")
    cur.execute("UPDATE assets SET kernel_version = NULL WHERE source_asset_id = 'aid8'")
    cur.execute("UPDATE assets SET kernel_version = '6.1.7601.24000' WHERE source_asset_id = 'aid4'")   # 2008 R2
    for aid, pats in (("aid2", '[]'),   # nightly: nothing; live (mock): a list without our KB, restart pending
                      ("aid7", '[]'),   # no list at all: only the build can speak
                      ("aid8", '[{"id": "KB5143580", "status": "pending"}]'),
                      ("aid11", '[{"id": "KB5143580", "status": "failed"}, {"id": "KB5000002", "status": "active"}]'),
                      ("aid12", '[{"id": "5143580", "status": "active"}]')):
        cur.execute("""INSERT INTO host_patch_status (aid, installed_patches) VALUES (%s, %s)
                       ON CONFLICT (aid) DO UPDATE SET installed_patches = EXCLUDED.installed_patches""", (aid, pats))
    conn.commit()
    r = subprocess.run([sys.executable, "cve_watch.py", "--config", cfg_fb], cwd=ROOT, capture_output=True, text=True)
    conn.commit()
    h = hosts()
    det = lambda k: h[k][6]   # noqa: E731
    check(r.returncode == 0 and h["lkh-srv01"][0] == "Vulnerable"
          and "listed KB not in Falcon's installed-patch list (build 10.0.17763.5000)" in det("lkh-srv01"),
          f"Falcon's list (live) without the KB -> missing; live build used, not the nightly one at/above the fix: "
          f"{det('lkh-srv01')}")
    rb = q(cur, "SELECT host_key, reboot_required FROM cve_watch_hosts WHERE host_key IN ('lkh-srv01', 'rvh-web01')")
    conn.commit()
    check(dict(rb) == {"lkh-srv01": True, "rvh-web01": None},
          f"restart pending from the live installed-patches call; none known -> NULL: {rb}")
    check("CVE-2026-105519 fixed: build 10.0.17763.7000 at or above .6000" in det("rvh-web01")
          and h["rvh-web01"][0] == "Vulnerable",
          f"no patch list, build at or above the fix -> fixed for that CVE (still open for NemesIIS): {det('rvh-web01')}")
    check("CVE-2026-105519 fixed: KB5143580 installed (active in Falcon)" in det("rvh-intra02"),
          f"KB active, kernel build still older -> fixed (the KB decides): {det('rvh-intra02')}")
    check(h["rvh-old01"][0] == "Vulnerable" and "listed KB not in Falcon's installed-patch list" in det("rvh-old01"),
          f"KB only 'failed' in the list -> not installed -> Vulnerable, even with a stale sensor: {det('rvh-old01')}")
    import cve_watch as cw
    rule = {"kbs": ["KB5143580"], "min_build": {"20348": 2900}}
    ev = [cw.fixed_by_evidence(rule, "10.0.20348.2000", None)[0],
          cw.fixed_by_evidence(rule, "10.0.20348.2000", {"5000001": "active"})[0],
          cw.fixed_by_evidence(dict(rule, absent_kb_is_missing=False), "10.0.20348.2000", {"5000001": "active"})[0],
          cw.fixed_by_evidence(rule, "10.0.20348.2900", None)[0]]
    check(ev == ["unknown", "missing", "unknown", "fixed"],
          f"build below + no list -> can't tell; list without KB -> missing (switchable); build at fix -> fixed: {ev}")
    check("CVE-2026-105519 not fixed: KB5143580 pending in Falcon: installed, restart pending" in det("rvh-web02"),
          f"KB 'pending' in Falcon, no build rule -> restart pending, not fixed: {det('rvh-web02')}")
    nf = dict(q(cur, "SELECT host_key, no_fix FROM cve_watch_hosts WHERE NOT retired"))
    conn.commit()
    check(h["mystery"][0] == "Vulnerable" and "CVE-2026-105519 not fixed: no fix released for Server 2008 R2 (build 7601)"
          in det("mystery") and nf.pop("mystery") is True and not any(nf.values()),
          f"out-of-support build: Vulnerable, flagged no fix, nobody else flagged: {det('mystery')} {nf}")
    fbc = q(cur, "SELECT by_build_missing, by_build_fixed, by_build_unknown FROM cve_watch_cves "
                 "WHERE cve_id = 'CVE-2026-105519'")
    check(fbc == [(3, 2, 0)], f"per-CVE build/KB counts over LogicMonitor servers: {fbc}")
    mock_vendors.WATCH_VULNS.append(mock_vendors._wvuln("w7", "aid9", "RVH-WEB03", "closed", cve="CVE-2026-105519",
                                                        closed=0))
    mock_vendors.WATCH_VULNS.append(mock_vendors._wvuln("w8", "aid4", "MYSTERY", "open", ptype="Domain Controller",
                                                        cve="CVE-2026-105519"))
    subprocess.run([sys.executable, "cve_watch.py", "--config", cfg_fb], cwd=ROOT, capture_output=True, text=True)
    conn.commit()
    h = hosts()
    fbc = q(cur, "SELECT by_build_missing, by_build_fixed, by_build_unknown FROM cve_watch_cves "
                 "WHERE cve_id = 'CVE-2026-105519'")
    conn.commit()
    check(h["lkh-srv01"][0] == "Vulnerable"
          and "CVE-2026-105519 not fixed: listed KB not in Falcon's installed-patch list (build 10.0.17763.5000) "
              "(no Falcon finding on this server yet)" in det("lkh-srv01")
          and "CVE-2026-105519 fixed: KB5143580 installed (active in Falcon) (no Falcon finding on this server yet)"
              in det("rvh-intra02")
          and "Falcon closed CVE-2026-105519" in det("rvh-web03") and "no Falcon finding on this" not in det("rvh-web03")
          and fbc and fbc[0][0] is not None,
          f"Spotlight's first records for the CVE don't switch every server over: servers it has no record for stay "
          f"on the build/KB rule; its own record wins where it has one ({h['lkh-srv01'][:1]}, "
          f"{det('lkh-srv01')} | {det('rvh-intra02')} | {det('rvh-web03')} | {fbc})")
    nf = q(cur, "SELECT no_fix FROM cve_watch_hosts WHERE host_key = 'mystery'")
    conn.commit()
    check(nf == [(True,)] and "no fix released for Server 2008 R2" in det("mystery"),
          f"assessed by Spotlight and open on an out-of-support build: still flagged no fix ({nf}, {det('mystery')})")
    mock_vendors.WATCH_VULNS.pop()
    mock_vendors.WATCH_VULNS.pop()
    mock_vendors.PATCHES_FAIL = True
    r = subprocess.run([sys.executable, "cve_watch.py", "--config", cfg_fb], cwd=ROOT, capture_output=True, text=True)
    conn.commit()
    h = hosts()
    st = q(cur, "SELECT status, stats ? 'live_patches_error' FROM collector_runs WHERE collector = 'cve_watch' "
                "ORDER BY started_at DESC LIMIT 1")
    conn.commit()
    check(r.returncode == 0 and st == [("partial", True)] and "no installed-patch list from Falcon" in det("lkh-srv01"),
          f"live installed-patches call refused: nightly list used, run partial ({st}, {det('lkh-srv01')})")
    mock_vendors.PATCHES_FAIL = False

    # role scope: the watch takes every server with the IIS role (Falcon first, LogicMonitor filling gaps).
    # Roles again first: this section gave the LogicMonitor devices their IIS category after the nightly run.
    # a server Discover says has "Internet Information Services" (live: IIS Express), never seen running it, no
    # LogicMonitor category, no Spotlight record: Role unconfirmed, not judged
    cur.execute("""INSERT INTO assets (source, source_asset_id, hostname, product_type, last_seen, ips, tags,
                                       site_label, os_version, kernel_version)
                   VALUES ('falcon', 'aid95', 'RVH-DEV01', 'server', now(), '{10.1.9.95}', '{}', 'Riverside Health',
                           'Windows Server 2012 R2', '6.3.9600.21000')""")
    mock_vendors.DISCOVER_APPS.append({"id": "app95", "vendor": "Microsoft Corporation",
                                       "name": "Internet Information Services", "host": {"aid": "aid95"}})
    conn.commit()
    check(run("collect.py", "--only", "server_roles") == 0, "server_roles re-run exited 0")
    app02 = q(cur, "SELECT aid, sources FROM server_roles WHERE host_key = 'rvh-app02' AND role = 'IIS' AND NOT retired")
    conn.commit()
    check(app02 == [(None, ["lm"])], f"server_roles: a LogicMonitor-only server keeps its role from the category: {app02}")
    base_cfg = open(cfgp).read()
    assert base_cfg.count('lm_categories_regex: "(?i)iis"}') == 1
    open(cfgp, "w").write(base_cfg.replace('lm_categories_regex: "(?i)iis"}',
                                           'lm_categories_regex: "(?i)iis", role: IIS}'))
    try:
        r, _ = watch()
        sc = dict(((hk, (src, ev)) for hk, src, ev in q(cur, """SELECT host_key, source, scope_evidence
                   FROM cve_watch_hosts WHERE watch = 'nemesiis' AND NOT retired""")))
        cn = q(cur, "SELECT sum(hosts) FROM cve_watch_counts WHERE watch = 'nemesiis' "
                    "AND checked_at = (SELECT max(checked_at) FROM cve_watch_counts WHERE watch = 'nemesiis')")
        dev = q(cur, "SELECT status, status_detail, open_cves FROM cve_watch_hosts WHERE watch = 'nemesiis' "
                     "AND host_key = 'rvh-dev01' AND NOT retired")
        mys = q(cur, "SELECT status FROM cve_watch_hosts WHERE watch = 'nemesiis' AND host_key = 'mystery'")
        rp, _ = watch("--probe")
        conn.commit()
    finally:
        open(cfgp, "w").write(base_cfg)
        mock_vendors.DISCOVER_APPS.pop()
        cur.execute("DELETE FROM assets WHERE source_asset_id = 'aid95'")
        conn.commit()
    check(dev and dev[0][0] == "Role unconfirmed" and dev[0][2] == []
          and "only from an installed-application record (Discover)" in dev[0][1]
          and sc.get("rvh-dev01") == ("Role", "Falcon (installed app only)")
          and mys and mys[0][0] == "Vulnerable",
          f"role from an installed app alone and Spotlight silent: Role unconfirmed, not judged; one Spotlight has "
          f"a record for is judged as usual: {dev} {sc.get('rvh-dev01')} {mys}")
    check(r.returncode == 0 and sc.get("mystery") == ("Role", "Falcon (installed app only)")
          and sc.get("lkh-srv01") == ("Role", "Falcon + LogicMonitor")
          and sc.get("rvh-web01") == ("Role", "LogicMonitor") and "Falcon only" not in {v[0] for v in sc.values()}
          and cn and cn[0][0] == len(sc),
          f"role-scoped watch: Falcon's IIS servers join LogicMonitor's, each says where it came from, and the "
          f"headline counts them all ({sc}, {cn}, {r.stderr[-500:]})")
    check("[nemesiis] role 'IIS' (server_roles): " in rp.stdout and "Falcon=2" in rp.stdout
          and "from an installed-app record only (Role unconfirmed unless Spotlight has a record): 2" in rp.stdout,
          f"--probe shows the role scope by source: {[l for l in rp.stdout.splitlines() if 'role' in l]}")
    r, _ = watch()
    check(r.returncode == 0 and q(cur, "SELECT source FROM cve_watch_hosts WHERE watch = 'nemesiis' "
                                       "AND host_key = 'mystery'") == [("Falcon only",)],
          "without the role, the watch goes back to LogicMonitor's category")
    conn.commit()

    print("== short hostname shared by two domains")
    # two servers called CLASH01 in two domains; LogicMonitor's clash01 (IIS, team Apps) shares an address with
    # the second only. Before: one merged row, both servers taking the device's role and team.
    cur.execute("""INSERT INTO assets (source, source_asset_id, hostname, domain, product_type, last_seen, ips, tags,
                                       site_label)
                   VALUES ('falcon', 'aid96', 'CLASH01.a.example.org', 'a.example.org', 'server', now(),
                           '{10.1.9.96}', '{}', 'Riverside Health'),
                          ('falcon', 'aid97', 'CLASH01', 'B.example.org', 'server', now() - interval '1 hour',
                           '{10.1.9.97}', '{}', 'Riverside Health')""")
    cur.execute("""INSERT INTO lm_devices (device_id, display_name, host_key, ips, categories, site_label, team,
                                           collected_at)
                   VALUES (196, 'clash01', 'clash01', '{10.1.9.97}', '{MicrosoftIIS}', 'Riverside Health', 'Apps',
                           now())""")
    conn.commit()
    check(run("collect.py", "--only", "server_roles") == 0, "server_roles run with a clashing name exited 0")
    roles = q(cur, "SELECT host_key, aid, sources FROM server_roles WHERE left(host_key, 7) = 'clash01' AND NOT retired")
    conn.commit()
    r, _ = watch()
    rows = q(cur, "SELECT host_key, aid, lm_device_ids FROM cve_watch_hosts WHERE watch = 'nemesiis' "
                  "AND left(host_key, 7) = 'clash01' AND NOT retired")
    clash_stat = q(cur, "SELECT stats->>'clashing_short_names' FROM collector_runs WHERE collector = 'cve_watch' "
                        "ORDER BY started_at DESC LIMIT 1")
    conn.commit()
    tp = subprocess.run([sys.executable, "tools/falcon_tag_sync.py", "--config", cfgp], cwd=ROOT,
                        capture_output=True, text=True)
    plan = {row["aid"]: row["add"] for row in csv.DictReader(open(os.path.join(tmp, "reports", "falcon-tag-plan.csv")))
            if row["aid"] in ("aid96", "aid97")}
    check(roles == [("clash01.b.example.org", "aid97", ["lm"])],
          f"server_roles: keyed by FQDN; LogicMonitor's category goes to the server sharing its address: {roles}")
    check(r.returncode == 0 and rows == [("clash01.b.example.org", "aid97", [196])] and clash_stat == [("1",)],
          f"CVE watch: one row per machine, the LogicMonitor device on the right one, clash counted: {rows} "
          f"{clash_stat}")
    check(tp.returncode == 0 and "Team-Apps" in plan.get("aid97", "") and "Team-Apps" not in plan.get("aid96", ""),
          f"tag sync: the team goes only to the server sharing the device's address: {plan}")
    cur.execute("DELETE FROM assets WHERE source_asset_id IN ('aid96', 'aid97')")
    cur.execute("DELETE FROM lm_devices WHERE device_id = 196")
    conn.commit()

    print("== published services (FortiManager)")
    pub = {r[0]: r[1:] for r in q(cur, """SELECT int_ip, rule_id, int_port, src_any, src_detail, container,
                                                device_scope, ext_ip, src_scope FROM published_services
                                         WHERE NOT retired""")}
    reach = dict(q(cur, """SELECT int_ip, fw_reach || '/' || exposure_reach FROM published_exposure
                           WHERE NOT retired AND int_ip IN ('10.1.5.20', '10.1.5.40', '10.1.5.41', '10.1.5.70')"""))
    conn.commit()
    check(reach == {"10.1.5.40": "wan/wan", "10.1.5.70": "wan/wan", "10.1.5.41": "internet/internet",
                    "10.1.5.20": "wan/internet"},
          f"reach: wan1 / any = WAN; an internet-named interface = internet; a WAN rule whose external address the "
          f"external scan sees counts as internet: {reach}")
    check(sorted(pub) == ["10.1.5.20", "10.1.5.40", "10.1.5.41", "10.1.5.46", "10.1.5.50", "10.1.5.51", "10.1.5.52",
                          "10.1.5.70", "10.1.5.80", "10.1.5.90", "10.1.5.91"],
          f"only enabled ACCEPT policies from internet interfaces to a VIP; ranges expanded, disabled real server "
          f"left out: {sorted(pub)}")
    check(pub["10.1.5.40"][:4] == ("10", "443", True, None) and pub["10.1.5.40"][7] == "unrestricted",
          f"port forward kept; srcaddr all -> unrestricted: {pub['10.1.5.40']}")
    sc = {ip: (pub[ip][7], pub[ip][3]) for ip in pub}
    check(sc["10.1.5.41"] == ("strict", "partner-net (8 addresses)")
          and sc["10.1.5.50"] == ("geo", "geo AU; plus 1 narrower")
          and sc["10.1.5.70"] == ("broad", "internet services: Amazon-AWS")
          and sc["10.1.5.80"] == ("broad", "big-range (65536 addresses)")
          and sc["10.1.5.90"] == ("unrestricted", "everyone except blocklist")
          and sc["10.1.5.91"] == ("broad", "sdn-thing (address type dynamic, not classified)"),
          f"source scope: /29 strict, country group geo (broadest member wins), internet service broad, large range "
          f"broad, negated blocklist unrestricted, unclassified type broad: {sc}")
    check(pub["10.1.5.70"][:2] == ("15", "8443") and pub["10.1.5.80"][4:6] == ("root/Branch/branch-pkg", ["FGT-BR/root"]),
          f"load-balance real server; dynamic mapping in a foldered package with its device: "
          f"{pub['10.1.5.70'][:2]} {pub['10.1.5.80'][4:6]}")

    # two IIS servers the firewall publishes: one to anyone, one to a partner range
    cur.execute("""INSERT INTO lm_devices (device_id, display_name, host_key, ips, categories, site_label, collected_at)
                   VALUES (112, 'RVH-WEB04', 'rvh-web04', '{10.1.5.40}', '{MicrosoftIIS}', 'Riverside Health', now()),
                          (113, 'RVH-WEB05', 'rvh-web05', '{10.1.5.41}', '{MicrosoftIIS}', 'Riverside Health', now())""")
    cur.execute("""INSERT INTO assets (source, source_asset_id, hostname, product_type, last_seen, ips, tags, site_label)
                   VALUES ('falcon', 'aid13', 'RVH-WEB04', 'server', now(), '{10.1.5.40}', '{}', 'Riverside Health'),
                          ('falcon', 'aid14', 'RVH-WEB05', 'server', now(), '{10.1.5.41}', '{}', 'Riverside Health')""")
    cur.execute("UPDATE assets SET tags = array_append(tags, 'FalconGroupingTags/Exposure-Published') "
                "WHERE source_asset_id = 'aid2'")   # carries the tag, no longer published
    conn.commit()
    r, _ = watch()
    h = hosts()
    check(h["rvh-web04"][1] == "Internal" and "WAN available: fortimanager publishes 198.51.100.40:443 -> "
          "10.1.5.40:443 (root/default rule 10 'Web in', vip-web04) from a WAN interface only, to any source; the "
          "external scan doesn't see its external address" in h["rvh-web04"][5],
          f"published from a WAN interface only, not seen externally -> WAN available, not Public: "
          f"{h['rvh-web04'][1:2]} {h['rvh-web04'][5]}")
    check(h["rvh-web01"][1] == "Public" and "(a WAN rule, and the external scan sees its external address)"
          in h["rvh-web01"][5], f"WAN rule the external scan sees -> Public: {h['rvh-web01'][1:2]} {h['rvh-web01'][5]}")
    check(h["rvh-web05"][1] == "Possibly public" and "listed sources only (partner-net (8 addresses))" in h["rvh-web05"][5],
          f"published to listed sources only -> Possibly public: {h['rvh-web05'][1:2]} {h['rvh-web05'][5]}")

    def tag_plan(extra):
        cfg_t = os.path.join(tmp, "config-exposure.yaml")
        open(cfg_t, "w").write(open(cfgp).read().replace("falcon_tag_sync: {max_changes: 5}",
                                                          "falcon_tag_sync: {max_changes: 5%s}" % extra))
        r = subprocess.run([sys.executable, "tools/falcon_tag_sync.py", "--config", cfg_t], cwd=ROOT,
                           capture_output=True, text=True)
        rows = {row["aid"]: (row["add"], row["remove"]) for row in
                csv.DictReader(open(os.path.join(tmp, "reports", "falcon-tag-plan.csv")))}
        return r, rows
    r, plan = tag_plan(", exposure_tags: true")
    exp = {aid: tuple(" ".join(t for t in v.split() if "Exposure-" in t) for v in pv) for aid, pv in plan.items()}
    exp = {aid: v for aid, v in exp.items() if any(v)}
    check(r.returncode == 0 and exp == {"aid13": ("FalconGroupingTags/Exposure-WAN", ""),
                                       "aid7": ("FalconGroupingTags/Exposure-Unrestricted", ""),
                                       "aid14": ("FalconGroupingTags/Exposure-Strict", ""),
                                       "aid2": ("", "FalconGroupingTags/Exposure-Published")},
          f"Exposure- tags by broadest scope, WAN-only -> Exposure-WAN; one no longer earned is removed: {exp} "
          f"{r.stdout[-300:]}")
    r, plan = tag_plan("")
    check(r.returncode == 0 and not any("Exposure-" in a + b for a, b in plan.values()),
          "exposure_tags off: Exposure- tags neither added nor removed")
    cur.execute("""UPDATE collector_runs SET status = 'partial' WHERE id = (SELECT id FROM collector_runs
                   WHERE collector = 'published_services' ORDER BY started_at DESC LIMIT 1)""")
    conn.commit()
    r, _ = tag_plan(", exposure_tags: true")
    check(r.returncode == 2 and "need a complete run" in r.stdout,
          f"last published pull partial: tag sync refuses Exposure- tags (rc {r.returncode})")

    # Risk- tags (owner, 2026-12-22): servers only; OS past end of support, open KEV finding, no patch in 90 days
    cur.execute("SELECT os_version FROM assets WHERE source_asset_id = 'aid2'")
    os_was = cur.fetchone()[0]
    cur.execute("UPDATE assets SET os_version = 'Windows Server 2012 R2' WHERE source_asset_id = 'aid2'")
    cur.execute("INSERT INTO cisa_kev (cve_id, date_added) VALUES ('CVE-2026-990001', CURRENT_DATE) ON CONFLICT DO NOTHING")
    for aid, rule in (("aid2", "kev-srv"), ("aid1", "kev-ws")):     # aid1 is a workstation: never tagged
        cur.execute("""INSERT INTO vuln_findings (source, source_asset_id, source_rule_id, state, severity, first_found,
                       last_found, site_label, last_seen_in_export)
                       VALUES ('falcon_spotlight', %s, %s, 'OPEN', 'high', now() - interval '5 days',
                               now() - interval '1 day', 'Ungrouped', now() - interval '1 day') RETURNING id""",
                    (aid, rule))
        cur.execute("INSERT INTO vuln_finding_cves (finding_id, cve) VALUES (%s, 'CVE-2026-990001')", (cur.fetchone()[0],))
    cur.execute("UPDATE host_patch_status SET last_patch_confirmed = now() - interval '120 days' WHERE aid = 'aid4'")
    for feed in ("falcon_hosts", "falcon_spotlight", "falcon_patches"):
        cur.execute("INSERT INTO collector_runs (collector, started_at, finished_at, status) "
                    "VALUES (%s, now(), now(), 'ok')", (feed,))
    conn.commit()
    r, plan = tag_plan(", risk_tags: true")
    risk = {aid: " ".join(x for x in v[0].split() if "Risk-" in x) for aid, v in plan.items()}
    risk = {aid: v for aid, v in risk.items() if v}
    check(r.returncode == 0 and risk == {"aid2": "FalconGroupingTags/Risk-KEV FalconGroupingTags/Risk-Unsupported",
                                         "aid4": "FalconGroupingTags/Risk-KEV FalconGroupingTags/Risk-NoPatch90"}
          and "Risk-KEV 2" in r.stdout,
          f"Risk- tags: unsupported OS + open KEV finding (aid4: the seeded Log4Shell), 90+ days unpatched; "
          f"workstation with KEV untouched: {risk} "
          f"{r.stdout[-400:]}")
    cur.execute("UPDATE assets SET tags = array_append(tags, 'FalconGroupingTags/Risk-NoPatch90') "
                "WHERE source_asset_id = 'aid2'")
    conn.commit()
    r, plan = tag_plan(", risk_tags: true")
    check("FalconGroupingTags/Risk-NoPatch90" in plan.get("aid2", ("", ""))[1],
          f"a Risk- tag no longer earned is removed: {plan.get('aid2')}")
    r, plan = tag_plan("")
    check(r.returncode == 0 and not any("Risk-" in a + b for a, b in plan.values()),
          "risk_tags off: Risk- tags neither added nor removed")
    cur.execute("INSERT INTO collector_runs (collector, started_at, finished_at, status) "
                "VALUES ('falcon_patches', now(), now(), 'error')")
    conn.commit()
    r, _ = tag_plan(", risk_tags: true")
    check(r.returncode == 2 and "falcon_patches" in r.stdout,
          f"a Risk- feed failed last run: tag sync refuses rather than strip tags (rc {r.returncode}) {r.stdout[-200:]}")
    cur.execute("UPDATE assets SET os_version = %s, tags = array_remove(tags, 'FalconGroupingTags/Risk-NoPatch90') "
                "WHERE source_asset_id = 'aid2'", (os_was,))
    cur.execute("UPDATE host_patch_status SET last_patch_confirmed = now() - interval '50 days' WHERE aid = 'aid4'")
    cur.execute("DELETE FROM vuln_findings WHERE source_rule_id IN ('kev-srv', 'kev-ws')")
    cur.execute("DELETE FROM collector_runs WHERE collector IN ('falcon_hosts', 'falcon_spotlight', 'falcon_patches') "
                "AND started_at = finished_at")
    conn.commit()

    # Role- tags (owner, 2026-12-22): allow-listed roles only, from server_roles; servers with a sensor
    cur.execute("""INSERT INTO server_roles (host_key, role, aid, hostname, evidence, sources, last_seen) VALUES
                   ('rt-a', 'IIS', 'aid2', 'RT-A', '{process:w3wp.exe}', '{falcon}', now()),
                   ('rt-a', 'Print', 'aid2', 'RT-A', '{lm:PrintServer}', '{lm}', now()),
                   ('rt-b', 'SQL', 'aid4', 'RT-B', '{lm:MSSQL}', '{lm}', now()),
                   ('rt-e', 'Exchange', 'aid13', 'RT-E', '{lm:MSExchange}', '{lm}', now()),
                   ('rt-c', 'IIS', NULL, 'RT-C', '{lm:MicrosoftIIS}', '{lm}', now()),
                   ('rt-d', 'IIS', 'aid1', 'RT-D', '{process:w3wp.exe}', '{falcon}', now())""")
    cur.execute("UPDATE assets SET tags = tags || '{FalconGroupingTags/Role-Legacy}'::text[] WHERE source_asset_id = 'aid2'")
    cur.execute("UPDATE assets SET tags = tags || '{FalconGroupingTags/Role-Exchange}'::text[] WHERE source_asset_id = 'aid4'")
    cur.execute("INSERT INTO collector_runs (collector, started_at, finished_at, status) "
                "VALUES ('server_roles', now(), now(), 'partial')")
    conn.commit()
    earned = {aid: {f"FalconGroupingTags/Role-{r}" for (r,) in q(cur, """SELECT DISTINCT role FROM server_roles
              WHERE aid = %s AND NOT retired AND role IN ('IIS', 'SQL', 'Exchange')""", aid)}
              for aid in ("aid1", "aid2", "aid4")}
    conn.commit()
    def role_plan(r_extra):
        r, plan = tag_plan(r_extra)
        return r, {aid: tuple(sorted(x for x in v.split() if "Role-" in x) for v in pv) for aid, pv in plan.items()
                   if any("Role-" in x for x in pv)}
    r, rp = role_plan(", role_tags: [iis, Role-SQL, Exchange]")
    check(r.returncode == 0
          and set(rp.get("aid2", ((), ()))[0]) <= earned["aid2"] and set(rp.get("aid4", ((), ()))[0]) <= earned["aid4"]
          and "FalconGroupingTags/Role-IIS" in rp.get("aid2", ((), ()))[0]
          and "FalconGroupingTags/Role-SQL" in rp.get("aid4", ((), ()))[0]
          and rp.get("aid4", ((), ()))[1] == ["FalconGroupingTags/Role-Exchange"]
          and not any("Role-Print" in x or "Role-Legacy" in x for v in rp.values() for pv in v for x in pv)
          and "aid1" not in rp
          and "FalconGroupingTags/Role-Exchange" in rp.get("aid13", ((), ()))[0]
          and "Exchange 1 (1 on LogicMonitor evidence alone)" in r.stdout,
          f"Role- tags: allow-listed roles added (names normalised), one no longer earned removed; an unlisted role "
          f"(Print), a hand-made Role- tag and a workstation untouched: {rp} "
          f"{[x for x in r.stdout.splitlines() if x.startswith('Role- tags on')]}")
    conn.commit()
    r, rp = role_plan("")
    check(r.returncode == 0 and not rp, f"role_tags empty: Role- tags neither added nor removed: {rp}")
    r, _ = role_plan(", role_tags: [IIS, Webserver]")
    check(r.returncode == 2 and "Webserver" in r.stdout, f"a role_tags name that isn't a role: refuses (rc {r.returncode})")
    cur.execute("INSERT INTO collector_runs (collector, started_at, finished_at, status) "
                "VALUES ('server_roles', now(), now(), 'error')")
    conn.commit()
    r, _ = role_plan(", role_tags: [IIS]")
    check(r.returncode == 2 and "server_roles run is error" in r.stdout,
          f"last server_roles run failed: refuses Role- tags rather than strip them (rc {r.returncode})")
    cur.execute("DELETE FROM server_roles WHERE host_key LIKE 'rt-_'")
    cur.execute("UPDATE assets SET tags = array_remove(array_remove(tags, 'FalconGroupingTags/Role-Legacy'), "
                "'FalconGroupingTags/Role-Exchange') WHERE source_asset_id IN ('aid2', 'aid4')")
    cur.execute("DELETE FROM collector_runs WHERE collector = 'server_roles' AND started_at = finished_at")
    conn.commit()

    def published_run(cfg_path=cfgp):
        r = subprocess.run([sys.executable, "collect.py", "--config", cfg_path, "--only", "published_services"],
                           cwd=ROOT, capture_output=True, text=True)
        conn.commit()
        st = q(cur, "SELECT status, coalesce(stats::text, '') || coalesce(error, '') FROM collector_runs "
                    "WHERE collector = 'published_services' ORDER BY started_at DESC LIMIT 1")[0]
        n = q(cur, "SELECT count(*) FROM published_services WHERE NOT retired")[0][0]
        conn.commit()
        return r.returncode, st, n
    mock_vendors.FMG_MODE = "fail"
    rc, st, n = published_run()
    check(rc == 1 and st[0] == "error" and n == 11, f"FortiManager unreachable: run fails, rows kept ({rc}, {st[0]}, {n})")
    mock_vendors.FMG_MODE = "empty"
    rc, st, n = published_run()
    check(rc == 1 and st[0] == "error" and "returned nothing" in st[1] and n == 11,
          f"empty pull after a full one (the only source): rows kept, run fails ({st[0]}, {n})")
    mock_vendors.FMG_MODE = "ok"
    cfg_f5 = os.path.join(tmp, "config-f5.yaml")
    open(cfg_f5, "w").write(open(cfgp).read().replace(
        'sources: [{{name: fmg'.replace("{{", "{"), 'sources: [{name: edge, type: f5_bigip}, {name: fmg'))
    rc, st, n = published_run(cfg_f5)
    check(st[0] == "partial" and "not built yet" in st[1] and n == 11,
          f"a placeholder source reports 'not built yet', the others still run ({st[0]}, {n})")
    gone = mock_vendors.FMG_POLICIES["default"].pop(0)
    rc, st, n = published_run()
    check(st[0] == "ok" and n == 10, f"a policy removed on the firewall: its service retired ({st[0]}, {n})")
    mock_vendors.FMG_POLICIES["default"].insert(0, gone)
    published_run()
    r = subprocess.run([sys.executable, "tools/published_probe.py", "--config", cfgp], cwd=ROOT,
                       capture_output=True, text=True)
    check(r.returncode == 0 and "published services: 11 (unrestricted 3, geo 3, broad 3, strict 2)" in r.stdout
          and "by broadest scope (what the Exposure- tags would say): unrestricted 2, geo 0, broad 0, strict 1" in r.stdout
          and "source address types met:" in r.stdout
          and "by reach (interface the rule admits from): internet 2, wan 9" in r.stdout
          and "WAN records: 9; external address seen by the external scan (-> internet-facing): 1; not seen "
              "(-> WAN available): 8, of which with a globally routable external address: 0" in r.stdout
          and "matched to a known server: 3, with a Falcon sensor: 3" in r.stdout and "10.1.5" not in r.stdout
          and "NAT objects no enabled ACCEPT rule uses: 3 (no rule 1, disabled rule only 1, deny rule only 1)"
              in r.stdout
          and "services read on 11 of 11 records; whole host published (no port forward, service ALL): 1" in r.stdout
          and "ports resolved (what the internal host should answer on): 10 of 11 records; all ports: 1; unknown: 0"
              in r.stdout,
          f"probe: counts only, no addresses ({r.stdout[-600:]})")

    print("== NAT rule health (published_checks, published_unused)")
    # FortiManager sends extip as a list on current firmware (vip-web01 / vip-web04 in the mock): stored as the
    # address, so the external scan and the public ranges can match it
    extips = dict(q(cur, "SELECT object_name, ext_ip FROM published_services WHERE NOT retired "
                         "AND object_name IN ('vip-web01', 'vip-web04')"))
    seen01 = q(cur, "SELECT bool_or(seen_externally) FROM published_exposure WHERE NOT retired AND object_name = 'vip-web01'")
    badext = q(cur, "SELECT count(*) FROM published_services WHERE ext_ip LIKE '[%%' OR ext_ip LIKE '{%%'")[0][0]
    conn.commit()
    check(extips == {"vip-web01": "203.0.113.5", "vip-web04": "198.51.100.40"} and seen01 == [(True,)] and not badext,
          f"external address sent as a list is stored as the address, and the external scan matches it "
          f"({extips}, seen {seen01}, list-shaped {badext})")
    unused = dict(q(cur, "SELECT object_name, reason || ' @ ' || site_label FROM published_unused WHERE NOT retired"))
    conn.commit()
    check(unused == {"vip-unused": "no rule @ Riverside Health", "vip-off": "disabled rule only @ Riverside Health",
                     "vip-denied": "deny rule only @ Riverside Health"},
          f"unused VIPs: no policy / disabled only / deny only; one an internal policy uses isn't unused: {unused}")
    # a retired server still behind the negate VIP, a stale one behind the SDN VIP, an unmanaged device behind
    # one address of the range VIP
    cur.execute("""INSERT INTO assets (source, source_asset_id, hostname, product_type, last_seen, ips, tags,
                                       site_label, retired)
                   VALUES ('falcon', 'aid90', 'RVH-GONE01', 'server', now() - interval '60 days', '{10.1.5.90}',
                           '{}', 'Riverside Health', TRUE),
                          ('falcon', 'aid91', 'RVH-SLEEPY01', 'server', now() - interval '20 days', '{10.1.5.91}',
                           '{}', 'Riverside Health', FALSE),
                          ('falcon_unmanaged', 'u50', NULL, NULL, now(), '{10.1.5.50}', '{}', 'Riverside Health',
                           FALSE)""")
    conn.commit()
    chk = {r[0]: r[1:] for r in q(cur, """SELECT int_ip, target_state, verdict, array_to_string(issues, ',')
                                           FROM published_checks WHERE NOT retired""")}
    conn.commit()
    want = {"10.1.5.40": ("Live", "OK", ""), "10.1.5.41": ("Live", "Conflicting NAT", "Conflicting NAT"),
            "10.1.5.46": ("Unknown", "Target unknown", "Target unknown,Conflicting NAT"),
            "10.1.5.90": ("Retired", "Target retired", "Target retired,All ports"),
            "10.1.5.91": ("Stale", "Target stale", "Target stale"),
            "10.1.5.50": ("Front end", "OK", ""),
            "10.1.5.51": ("Front end", "Port not on front end", "Port not on front end"),
            "10.1.5.52": ("Front end", "OK", "")}
    got = {ip: chk.get(ip) for ip in want}
    check(got == want, f"target live / stale / retired / unknown / front end; same external address to two servers "
                       f"conflicts; no port forward with service ALL publishes the whole host: {got}")
    ports = dict(q(cur, "SELECT int_ip, array_to_string(ports, ' ') FROM published_services WHERE NOT retired "
                        "AND int_ip IN ('10.1.5.40', '10.1.5.41', '10.1.5.70', '10.1.5.90', '10.1.5.91')"))
    conn.commit()
    check(ports == {"10.1.5.40": "tcp/443", "10.1.5.41": "tcp/80 tcp/443", "10.1.5.70": "tcp/8443", "10.1.5.90": "all",
                    "10.1.5.91": "tcp/8000-8010 udp/5000"},
          f"ports: a port forward's mapped port; else the policy's services through groups (ICMP adds none), "
          f"ALL = all, dst:src ranges read as the destination: {ports}")

    print("== listening ports (NG-SIEM listen / accept events -> published_checks port state)")
    rc = run("collect.py", "--only", "listening_ports")
    lp = q(cur, "SELECT aid, protocol, port, kind, events FROM server_listen_ports ORDER BY 1, 3, 4")
    st = q(cur, "SELECT status, stats FROM collector_runs WHERE collector = 'listening_ports' "
                "ORDER BY started_at DESC LIMIT 1")[0]
    conn.commit()
    check(rc == 0 and lp == [("aid13", "tcp", 443, "listen", 1), ("aid14", "tcp", 135, "listen", 1),
                             ("aid14", "tcp", 443, "accept", 42)]
          and st[0] == "ok" and st[1]["targets"] == 4 and st[1]["skipped"] == {"not a target": 1, "unreadable": 1},
          f"listen / accept rows for published servers only (4 searched, the stale one included; IPv4 + IPv6 "
          f"accepts summed; a workstation and an unreadable row skipped): {lp} {st}")
    pst = dict(q(cur, "SELECT int_ip, port_state || ' ' || coalesce(ports_seen, 0) || '/' || coalesce(ports_checked, 0) "
                      "|| ' ' || array_to_string(issues, ',') FROM published_checks WHERE NOT retired "
                      "AND int_ip IN ('10.1.5.20', '10.1.5.40', '10.1.5.41', '10.1.5.52', '10.1.5.46')"))
    conn.commit()
    check(pst == {"10.1.5.40": "Listening 1/1 ", "10.1.5.41": "Partly seen 1/2 Conflicting NAT",
                  "10.1.5.20": "Not seen 0/1 ", "10.1.5.52": "Front end 0/1 ",
                  "10.1.5.46": "No sensor 0/1 Target unknown,Conflicting NAT"},
          f"port state: listening / accepted on every port, some, none (not an issue while history is young), "
          f"front end, no sensor: {pst}")
    cur.execute("UPDATE server_listen_ports SET first_seen = now() - interval '31 days'")
    conn.commit()
    v = q(cur, "SELECT verdict, issues FROM published_checks WHERE NOT retired AND int_ip = '10.1.5.20'")
    conn.commit()
    check(v == [("Port not seen", ["Port not seen"])], f"30 days of listen history: Port not seen becomes an issue: {v}")
    print("== front ends (NetScaler NITRO -> front_end_services -> published_checks)")
    fe = q(cur, """SELECT vserver_type || ' ' || vserver, vip || coalesce(':' || vport, ''), vserver_state,
                          coalesce(backend_ip || ':' || backend_port, '-'), coalesce(backend_state, '-')
                   FROM front_end_services WHERE NOT retired ORDER BY 1, 4""")
    fst = q(cur, "SELECT status, stats->'adc' FROM collector_runs WHERE collector = 'front_ends' "
                 "ORDER BY started_at DESC LIMIT 1")[0]
    chk = dict(q(cur, """SELECT int_ip, verdict || ' ' || coalesce(fe_backends_up, 0) || '/' || coalesce(fe_backends, 0)
                         FROM published_checks WHERE NOT retired AND int_ip IN ('10.1.5.50', '10.1.5.51', '10.1.5.70',
                                                                                 '10.1.5.80')"""))
    conn.commit()
    check(fe == [("cs cs-front", "10.1.5.80:443", "DOWN", "10.1.7.20:8443", "UP"),
                 ("cs cs-front", "10.1.5.80:443", "DOWN", "10.1.7.21:8443", "UP"),
                 ("lb api-lb", "10.1.5.70:8443", "UP", "10.1.7.30:8443", "DOWN"),
                 ("lb app-lb", "10.1.5.51:8080", "UP", "-", "-"),
                 ("lb spare-lb", "10.1.8.1:443", "UP", "-", "-"),
                 ("lb web-lb", "10.1.5.50:443", "UP", "10.1.5.40:443", "UP"),
                 ("lb web-lb", "10.1.5.50:443", "UP", "10.1.7.11:443", "DOWN"),
                 ("vpn gw", "10.1.8.2:443", "UP", "-", "-")]
          and fst[0] == "ok" and fst[1]["vservers"] == 6 and fst[1]["backends_not_up"] == 2,
          f"NetScaler: lb vservers through service groups and bound services, cs through its policy's target lb "
          f"(on the binding, or on the policy's cs action), an addressless lb only via cs, nothing bound kept as "
          f"one row, a Gateway vserver with an address as one row (none without): {fe} {fst}")
    check(chk == {"10.1.5.50": "OK 1/2", "10.1.5.51": "Port not on front end 0/0",
                  "10.1.5.70": "No live backend 0/1", "10.1.5.80": "Front end down 0/2"},
          f"rules into the load balancer: served and a backend up; port the vserver doesn't serve; no backend up; "
          f"vserver down (its servers don't count as up): {chk}")
    # A rule into a Gateway vserver: served while it's UP (it ends the connection, nothing behind it), named in
    # the path, and its public address traced; Gateway down -> Front end down. Rule and state put back after.
    gw_rule = q(cur, "SELECT source_name, service_key, int_ip, ext_ip FROM published_services "
                     "WHERE NOT retired AND int_ip = '10.1.5.90'")
    cur.execute("UPDATE published_services SET int_ip = '10.1.8.2' WHERE NOT retired AND int_ip = '10.1.5.90'")
    cur.execute("DELETE FROM public_ranges")
    cur.execute("INSERT INTO public_ranges VALUES ('e2e-gw', %s)", (gw_rule[0][3] + "/32",))

    def gw_state():
        v = q(cur, "SELECT verdict, target_state, fe_ends FROM published_checks WHERE NOT retired AND int_ip = '10.1.8.2'")
        pth = q(cur, "SELECT path_state, path FROM public_address_paths WHERE host(ip) = %s", gw_rule[0][3])
        return v, pth
    gw_up = gw_state()
    cur.execute("UPDATE front_end_services SET vserver_state = 'DOWN' WHERE vserver = 'gw'")
    gw_down = gw_state()
    conn.rollback()
    check(gw_up[0] and gw_up[0][0][0] not in ("Port not on front end", "Front end down", "No live backend")
          and gw_up[0][0][1] == "Front end" and "Gateway gw:443" in (gw_up[0][0][2] or "")
          and gw_up[1] and gw_up[1][0][0] == "Traced" and "Gateway, ends here" in (gw_up[1][0][1] or "")
          and gw_down[0][0][0] == "Front end down" and "Gateway gw:443 (down)" in (gw_down[0][0][2] or "")
          and gw_down[1][0][0] == "Nothing live behind it",
          f"rule into a Gateway vserver: served while UP, traced; down when it's down: {gw_up} / {gw_down}")
    sec_path = os.path.join(tmp, "secrets.yaml")
    sec = open(sec_path).read()
    open(sec_path, "w").write(sec.replace("{name: adc, username: u, password: p}", "{name: adc, username: u, password: x}"))
    try:
        rc = run("collect.py", "--only", "front_ends")
    finally:
        open(sec_path, "w").write(sec)
    n = q(cur, "SELECT count(*) FROM front_end_services WHERE NOT retired")[0][0]
    fst = q(cur, "SELECT status FROM collector_runs WHERE collector = 'front_ends' ORDER BY started_at DESC LIMIT 1")
    conn.commit()
    check(rc == 1 and fst == [("error",)] and n == 8, f"NetScaler login refused: run fails, rows kept ({rc}, {fst}, {n})")

    print("== asset exposure (per host, nightly: the dashboards' Exposure filter)")
    # a server behind the NetScaler's web-lb (10.1.5.50:443 -> 10.1.7.11:443), which the firewall publishes
    cur.execute("""INSERT INTO assets (source, source_asset_id, hostname, product_type, last_seen, ips, tags,
                                       site_label, retired)
                   VALUES ('falcon', 'aid92', 'RVH-APP11', 'server', now(), '{10.1.7.11}', '{}', 'Riverside Health',
                           FALSE)""")
    conn.commit()
    rc = run("collect.py", "--only", "asset_exposure")
    ax = {r[0]: r[1:] for r in q(cur, """SELECT hostname, tier, published, published_via, published_scope, reason
                                         FROM asset_exposure""")}
    st = q(cur, "SELECT status, stats FROM collector_runs WHERE collector = 'asset_exposure' "
                "ORDER BY started_at DESC LIMIT 1")[0]
    nassets = q(cur, "SELECT count(*) FROM assets WHERE source = 'falcon' AND NOT retired")[0][0]
    # the CVE watch's tier for the same servers (its last run, before this server existed)
    cwt = dict(q(cur, """SELECT h.aid, h.exposure FROM cve_watch_hosts h
                         WHERE h.watch = 'nemesiis' AND NOT h.retired AND h.aid IS NOT NULL"""))
    conn.commit()
    print(f"  asset_exposure stats: {json.dumps(st[1], default=str)}")
    app = ax.get("RVH-APP11")
    check(rc == 0 and st[0] in ("ok", "partial") and len(ax) == nassets,
          f"asset_exposure: one row per managed host ({len(ax)} of {nassets}), run {st[0]}")
    check(bool(app) and app[:4] == ("Internal", False, [], None)
          and "WAN available: fortimanager publishes 198.51.100.50-198.51.100.52 -> adc lb vserver web-lb "
              "(10.1.5.50:443) -> 10.1.7.11:443" in app[4],
          f"behind a load balancer vserver the firewall publishes from a WAN interface only: WAN available, not "
          f"published: {app}")
    old_reach = q(cur, "SELECT reach FROM published_services WHERE int_ip = '10.1.5.50' AND NOT retired")[0][0]
    cur.execute("UPDATE published_services SET reach = 'internet' WHERE int_ip = '10.1.5.50'")
    # chained ADCs: web-lb's backend 10.1.7.11:443 is also a second ADC's vserver, in front of RVH-APP12
    cur.execute("""INSERT INTO front_end_services (source, source_name, row_key, vserver, vserver_type, vip, vport,
                                                   vserver_state, backend_ip, backend_port, backend_state, via,
                                                   collected_at)
                   VALUES ('netscaler', 'adc2', 'e2e-chain', 'inner-web', 'lb', '10.1.7.11', '443', 'UP',
                           '10.1.9.11', '443', 'UP', 'group inner-sg', now()),
                          ('netscaler', 'adc2', 'e2e-chain-port', 'inner-other', 'lb', '10.1.7.11', '8443', 'UP',
                           '10.1.9.12', '8443', 'UP', 'group other-sg', now()),
                          -- the external scan's name "localhost" resolves internally to this vserver's address
                          ('netscaler', 'adc2', 'e2e-dns-vip', 'named-lb', 'lb', '127.0.0.1', '443', 'UP',
                           '10.1.9.12', '443', 'UP', 'group named-sg', now())""")
    cur.execute("""INSERT INTO assets (source, source_asset_id, hostname, product_type, last_seen, ips, tags,
                                       site_label, retired)
                   VALUES ('falcon', 'aid93', 'RVH-APP12', 'server', now(), '{10.1.9.11}', '{}', 'Riverside Health',
                           FALSE),
                          ('falcon', 'aid94', 'RVH-APP13', 'server', now(), '{10.1.9.12}', '{}', 'Riverside Health',
                           FALSE)""")
    conn.commit()
    # NAT rule health follows the same chain: web-lb's rule ends at RVH-APP12 (not the inner vserver's address, not
    # the server on a port the first hop doesn't send), 2 hops; while web-lb marks the inner vserver down it's
    # "(load balancer down)" and only RVH-WEB04 counts; marked UP, both count; with RVH-WEB04 and the inner vserver
    # down, nothing at the end is up: No live backend. States put back after.
    def nat_chain():
        return q(cur, "SELECT verdict, fe_backends_up, fe_backends, fe_hops, fe_ends FROM published_checks "
                      "WHERE NOT retired AND int_ip = '10.1.5.50' ORDER BY 1 LIMIT 1")[0]
    nc0 = nat_chain()
    cur.execute("UPDATE front_end_services SET backend_state = 'UP' WHERE vip = '10.1.5.50' AND backend_ip = '10.1.7.11'")
    nc1 = nat_chain()
    cur.execute("UPDATE front_end_services SET backend_state = 'DOWN' WHERE vip = '10.1.5.50' AND backend_ip = '10.1.5.40'")
    cur.execute("UPDATE front_end_services SET vserver_state = 'DOWN' WHERE row_key = 'e2e-chain'")
    nc2 = nat_chain()
    cur.execute("UPDATE front_end_services SET backend_state = 'DOWN' WHERE vip = '10.1.5.50' AND backend_ip = '10.1.7.11'")
    cur.execute("UPDATE front_end_services SET backend_state = 'UP' WHERE vip = '10.1.5.50' AND backend_ip = '10.1.5.40'")
    cur.execute("UPDATE front_end_services SET vserver_state = 'UP' WHERE row_key = 'e2e-chain'")
    conn.commit()
    check(nc0[0] == "OK" and nc0[1:4] == (1, 2, 2) and "RVH-APP12:443 (load balancer down)" in nc0[4]
          and "RVH-WEB04:443" in nc0[4] and "10.1.7.11" not in nc0[4] and "APP13" not in nc0[4]
          and nc1[1:3] == (2, 2) and "RVH-APP12:443," in nc1[4] + ","
          and nc2[0] == "No live backend" and nc2[1] == 0,
          f"NAT rule health through chained load balancers: ends at the inner ADC's server, judged by it: "
          f"{nc0} / {nc1} / {nc2}")
    rc = run("collect.py", "--only", "asset_exposure")
    app = q(cur, """SELECT tier, published, published_via, published_scope, reason FROM asset_exposure
                    WHERE hostname = 'RVH-APP11'""")[0]
    chain = {r[0]: r[1:] for r in q(cur, """SELECT hostname, tier, published, published_via, reason FROM asset_exposure
                                            WHERE hostname IN ('RVH-APP12', 'RVH-APP13')""")}
    dns13 = q(cur, "SELECT external_names, reason FROM asset_exposure WHERE hostname = 'RVH-APP13'")
    dns_stat = q(cur, "SELECT stats->>'external_names_via_load_balancer' FROM collector_runs "
                      "WHERE collector = 'asset_exposure' ORDER BY started_at DESC LIMIT 1")[0][0]
    cur.execute("UPDATE published_services SET reach = %s WHERE int_ip = '10.1.5.50'", (old_reach,))
    cur.execute("DELETE FROM front_end_services WHERE source_name = 'adc2'")
    cur.execute("DELETE FROM assets WHERE source_asset_id IN ('aid93', 'aid94')")
    conn.commit()
    c12, c13 = chain.get("RVH-APP12"), chain.get("RVH-APP13")
    check(bool(c12) and c12[:3] == ("Public", True, ["front end"])
          and "-> adc lb vserver web-lb (10.1.5.50:443) -> adc2 lb vserver inner-web (10.1.7.11:443) -> "
              "10.1.9.11:443" in c12[3]
          and bool(c13) and c13[1] is False,
          f"chained load balancers: the server behind the second ADC's vserver is published (and not the one "
          f"behind its vserver on a port the first hop doesn't send): {c12} / {c13}")
    check(dns13 and dns13[0][0] == ["localhost"]
          and "resolves internally to adc2 lb vserver named-lb (127.0.0.1:443), in front of its address 10.1.9.12"
              in dns13[0][1] and dns_stat == "1",
          f"an external name resolving internally to a load balancer's address is tied to the server behind it: "
          f"{dns13} (stat {dns_stat})")
    check(rc == 0 and app[:4] == ("Public", True, ["front end"], "geo")
          and "-> adc lb vserver web-lb (10.1.5.50:443) -> 10.1.7.11:443" in app[4],
          f"from an internet interface: the server behind the vserver is Public, published via the front end: {app}")
    rc = run("collect.py", "--only", "asset_exposure")
    conn.commit()
    axa = dict(q(cur, "SELECT aid, tier FROM asset_exposure"))
    conn.commit()
    diff = {a: (t, axa.get(a)) for a, t in cwt.items() if axa.get(a) != t}
    check(cwt and not diff, f"same tier as the CVE watch for its servers ({len(cwt)}): differences {diff}")

    check(run("rollup_daily_metrics.py") == 0, "rollup with exposure tables exited 0")
    hd = q(cur, """SELECT coalesce(sum(n), 0) FROM dash_vuln_site_summary WHERE source = 'hadrian'
                   AND exp_tier <> 'Public'""")[0][0]
    pub_open = q(cur, """SELECT coalesce(sum(open_n), 0) FROM daily_exposure_metrics
                         WHERE snapshot_date = (SELECT max(snapshot_date) FROM daily_exposure_metrics)
                           AND tier = 'Public'""")[0][0]
    hadrian_open = q(cur, """SELECT count(*) FROM vuln_findings WHERE source = 'hadrian' AND state IN ('OPEN','REOPENED')
                             AND last_found >= now() - interval '30 days'""")[0][0]
    exposed_open = q(cur, """SELECT count(*) FROM vuln_findings v JOIN asset_exposure x ON x.aid = v.source_asset_id
                             WHERE v.source <> 'hadrian' AND v.state IN ('OPEN','REOPENED') AND x.tier = 'Public'
                               AND v.last_found >= now() - interval '30 days'""")[0][0]
    risk_cols = [c[0] for c in (cur.execute("SELECT * FROM dash_asset_risk LIMIT 0") or cur.description)]
    conn.commit()
    check(hd == 0 and pub_open == hadrian_open + exposed_open and "exp_tier" in risk_cols,
          f"rollup: Hadrian risks are Public; daily_exposure_metrics Public = Hadrian ({hadrian_open}) + public "
          f"hosts' findings ({exposed_open}): {pub_open}; dash_asset_risk has exp_tier")
    vd = json.load(open(os.path.join(ROOT, "grafana", "vuln-dashboard.json")))
    vp = {p["title"]: p for r in vd["panels"] for p in [r, *r.get("panels", [])] if p.get("targets")}
    tiles = {}
    for ex in EXPOSURES:
        cur.execute(dash_sql(vp["Open vulnerabilities"]["targets"][0]["rawSql"], ex))
        tiles[ex] = cur.fetchone()[0]
        cur.execute(dash_sql(vp["Published hosts"]["targets"][0]["rawSql"], ex))
        tiles["pub_" + ex] = cur.fetchone()[0]
    npub = q(cur, "SELECT count(*) FROM asset_exposure WHERE published AND site_label IN (%s)" % SITE_VALS)[0][0]
    conn.commit()
    check(tiles["all"] >= tiles["exposed"] >= tiles["public"] > 0 and tiles["pub_published"] == npub > 0
          and tiles["pub_public"] <= npub,
          f"Exposure filter narrows the tiles: open findings all/exposed/public {tiles['all']}/{tiles['exposed']}/"
          f"{tiles['public']}; published hosts {tiles['pub_published']} of {npub}")
    cur.execute("DELETE FROM assets WHERE source_asset_id IN ('aid90', 'aid91', 'u50', 'aid92')")
    conn.commit()

    print("== attack surface: change log, impact counts match the dashboard, backfill")
    # a service stored as open to anyone that the firewall now has as strict -> logged Narrowed on the next run
    svc = q(cur, "SELECT source_name, service_key FROM published_services WHERE NOT retired AND src_scope = 'strict' "
                 "ORDER BY 1, 2 LIMIT 1")[0]
    cur.execute("UPDATE published_services SET src_scope = 'unrestricted' WHERE source_name = %s AND service_key = %s",
                svc)
    conn.commit()
    rc = run("collect.py", "--only", "published_services")
    chg = q(cur, "SELECT change, attribute, before, after FROM attack_surface_changes WHERE object_key = %s",
            f"{svc[0]}|{svc[1]}")
    conn.commit()
    check(rc == 0 and chg == [("Narrowed", "scope", "unrestricted", "strict")],
          f"published service scope unrestricted -> strict logged as Narrowed: {chg}")
    # a host stored as Public + published that tonight's rules rate lower -> logged Less exposed
    hx = q(cur, "SELECT aid, tier, published FROM asset_exposure WHERE tier = 'Internal' AND NOT published "
                "ORDER BY aid LIMIT 1")[0]
    cur.execute("UPDATE asset_exposure SET tier = 'Public', published = TRUE WHERE aid = %s", (hx[0],))
    conn.commit()
    rc = run("collect.py", "--only", "asset_exposure")
    st = q(cur, "SELECT status, stats->>'changes_logged' FROM collector_runs WHERE collector = 'asset_exposure' "
                "ORDER BY started_at DESC LIMIT 1")[0]
    chg = q(cur, "SELECT change, before, after FROM attack_surface_changes WHERE object_key = %s", hx[0])
    conn.commit()
    if st[0] == "partial":
        check(rc == 0 and st[1] == "skipped (partial run)" and chg == [],
              f"partial asset_exposure run logs no tier changes: {st} {chg}")
    else:
        check(rc == 0 and chg == [("Less exposed", "Public, published", "Internal")],
              f"host Public + published -> Internal logged as Less exposed: {st} {chg}")
    d = json.load(open(os.path.join(ROOT, "grafana", "secops-attack-surface.json")))
    tiles = {p["title"]: p["targets"][0]["rawSql"] for p in walk_panels(d["panels"]) if p.get("targets")}
    cur.execute(dash_sql(tiles["Rules narrowed"]))
    check(cur.fetchone()[0] >= 1, "Attack surface 'Rules narrowed' tile counts the logged change")
    conn.commit()
    # the nightly impact counts are the dashboard's own: same view, same definitions
    check(run("impact.py", "--only", "metrics") == 0, "impact.py metrics (with attack surface counts) exited 0")
    imp = dict(q(cur, "SELECT metric, sum(value) FROM daily_impact_metrics WHERE snapshot_date = "
                      "(SELECT max(snapshot_date) FROM daily_impact_metrics) AND metric LIKE 'pub_%%' GROUP BY 1"))
    cur.execute(dash_sql(tiles["How it's moving"]))
    moving = {r[0]: r[1] for r in cur.fetchall()}
    conn.commit()
    check(imp.get("pub_internet") == moving["Internet-facing published services"]
          and imp.get("pub_unrestricted") == moving["...open to anyone"] and imp.get("pub_unused") == moving["Unused VIPs"],
          f"impact counts equal the Attack surface dashboard's: {imp} vs {moving}")
    # backfill: past impact days gain rebuilt counts, today's nightly count is left alone
    cur.execute("INSERT INTO daily_impact_metrics (snapshot_date, site_label, metric, value) "
                "VALUES (current_date - 5, 'Riverside Health', 'hosts_active', 1) ON CONFLICT DO NOTHING")
    cur.execute("UPDATE published_services SET first_seen = first_seen - interval '10 days'")
    conn.commit()
    before = q(cur, "SELECT sum(value) FROM daily_impact_metrics WHERE snapshot_date = (SELECT max(snapshot_date) "
                    "FROM daily_impact_metrics) AND metric = 'pub_internet'")[0][0]
    rc = run("impact.py", "--backfill-attack-surface")
    past = q(cur, "SELECT count(*) FROM daily_impact_metrics WHERE snapshot_date = current_date - 5 "
                  "AND metric = 'pub_internet'")[0][0]
    after = q(cur, "SELECT sum(value) FROM daily_impact_metrics WHERE snapshot_date = (SELECT max(snapshot_date) "
                   "FROM daily_impact_metrics) AND metric = 'pub_internet'")[0][0]
    cur.execute("UPDATE published_services SET first_seen = first_seen + interval '10 days'")
    cur.execute("DELETE FROM daily_impact_metrics WHERE snapshot_date = current_date - 5")
    conn.commit()
    check(rc == 0 and past >= 1 and before == after,
          f"backfill fills past days and keeps the nightly count: {past} past rows, {before} -> {after}")

    # a second watch beside the first: its own CVEs, rows and per-CVE table; the oldest watch is listed first
    cfg_two = os.path.join(tmp, "config-two-watches.yaml")
    base_cfg = open(cfgp).read()
    assert 'lm_categories_regex: "(?i)iis"}\n' in base_cfg
    open(cfg_two, "w").write(base_cfg.replace(
        'lm_categories_regex: "(?i)iis"}\n',
        'lm_categories_regex: "(?i)iis"}\n    cve-2026-105519: {title: "IIS CVE-2026-105519", '
        'cves: ["CVE-2026-105519"], lm_categories_regex: "(?i)iis", '
        'fixed_by: {"CVE-2026-105519": {kbs: ["KB5143580"]}}}\n', 1))
    r = subprocess.run([sys.executable, "cve_watch.py", "--config", cfg_two], cwd=ROOT, capture_output=True, text=True)
    conn.commit()
    per = dict(q(cur, "SELECT watch, count(*) FROM cve_watch_hosts WHERE NOT retired GROUP BY 1"))
    cves = q(cur, "SELECT watch, cve_id FROM cve_watch_cves ORDER BY 1, 2")
    order = [x[0] for x in q(cur, "SELECT watch FROM cve_watch_hosts WHERE NOT retired GROUP BY watch "
                                  "ORDER BY min(first_seen), watch")]
    conn.commit()
    check(r.returncode == 0 and set(per) == {"nemesiis", "cve-2026-105519"} and per["cve-2026-105519"] > 0
          and ("cve-2026-105519", "CVE-2026-105519") in cves and ("nemesiis", "CVE-2026-105519") not in cves
          and order[0] == "nemesiis",
          f"two watches side by side, own CVEs, oldest listed first: {per} {cves} {order} {r.stdout[-300:]}")
    srv.shutdown()
    srv.server_close()

    print("== dashboard SQL")
    n = 0
    for path in sorted(glob.glob(os.path.join(ROOT, "grafana", "*.json"))):
        d = json.load(open(path))

        def walk(ps):
            for p in ps:
                yield p
                yield from walk(p.get("panels", []))
        for v in d.get("templating", {}).get("list", []):
            if v.get("type") == "query" and v.get("query"):
                try:
                    cur.execute(v["query"])
                    cur.fetchall()
                    n += 1
                except Exception as e:
                    conn.rollback()
                    check(False, f"{os.path.basename(path)} :: variable {v.get('name')} :: {e}".splitlines()[0])
        for p in walk(d.get("panels", [])):
            for t in p.get("targets", []):
                sql = t.get("rawSql")
                if not sql:
                    continue
                for ex in (EXPOSURES if "${exposure" in sql else ("all",)):
                    try:
                        cur.execute(dash_sql(sql, ex))
                        cur.fetchall()
                        n += 1
                    except Exception as e:
                        conn.rollback()
                        check(False, f"{os.path.basename(path)} :: {p.get('title')} :: exposure={ex} :: {e}"
                              .splitlines()[0])
    check(n > 0, f"{n} dashboard queries executed cleanly")

    # CVE watch drill-down: each tile's link lists exactly the servers the tile counts
    from urllib.parse import unquote
    d = json.load(open(os.path.join(ROOT, "grafana", "secops-cve-watch.json")))

    def walk_cw(ps):
        for p in ps:
            yield p
            yield from walk_cw(p.get("panels", []))
    cw = list(walk_cw(d["panels"]))
    drill = next(p for p in cw if p["type"] == "table" and p["title"].startswith("Servers behind a number"))
    mism, tried, vals = [], 0, {}
    for p in cw:
        links = (p.get("fieldConfig", {}).get("defaults", {}).get("links") or []) if p["type"] == "stat" else []
        if not links:
            continue
        focus = unquote(re.search(r"var-focus=([^&]+)", links[0]["url"]).group(1))
        assert f"viewPanel={drill['id']}" in links[0]["url"]
        cur.execute(dash_sql(p["targets"][0]["rawSql"]))
        tile = cur.fetchone()[0]
        vals[p["title"]] = tile
        cur.execute(dash_sql(drill["targets"][0]["rawSql"].replace("${focus:sqlstring}", "'%s'" % focus.replace("'", "''"))))
        listed = len(cur.fetchall())
        tried += 1
        if tile != listed:
            mism.append((focus, tile, listed))
    check(tried == 9 and not mism, f"every tile's drill-down lists what it counts ({tried} tiles, mismatches {mism})")
    check(vals["Patched"] + vals["Vulnerable"] + vals["No finding / can't tell"] == vals["Servers watched"] > 0,
          f"middle row: Patched + Vulnerable + No finding / can't tell = Servers watched ({vals})")
    donut = next(p for p in cw if p.get("title") == "Patch status")
    cur.execute(dash_sql(donut["targets"][0]["rawSql"]))
    cols = [c[0] for c in cur.description]
    slices = dict(zip(cols, cur.fetchone()))
    cur.execute(dash_sql(next(p for p in cw if p.get("title") == "Servers watched")["targets"][0]["rawSql"]))
    total = cur.fetchone()[0]
    links = {o["matcher"]["options"] for o in donut["fieldConfig"]["overrides"]
             if any(pr["id"] == "links" for pr in o["properties"])}
    per = {}
    for n in slices:
        cur.execute(dash_sql(drill["targets"][0]["rawSql"].replace("${focus:sqlstring}", "'%s'" % n.replace("'", "''"))))
        per[n] = len(cur.fetchall())
    check(sum(slices.values()) == total and per == slices and links == set(slices),
          f"donut slices add up to every server, and each slice drills to its servers ({slices}, total {total})")

    # "Behind a number": each tile's link lists what it counts, on every dashboard that has one. Count tiles: the
    # list's count column adds up to the tile; "rows" tiles count one row per thing listed; rate tiles add up to
    # the rate's numerator; "skip" tiles open a related list (bytes, a median). Linked table cells are checked the
    # same way for their first rows, with the row's key and site from the link.
    sys.path.insert(0, os.path.join(ROOT, "grafana"))
    import build_dashboards as bd

    def drill_sum(dp, focus, col, site=None, dkey=None):
        sql = dp["targets"][0]["rawSql"].replace("${focus:sqlstring}", "'%s'" % focus.replace("'", "''"))
        if site:
            sql = sql.replace("$site", "'%s'" % site.replace("'", "''"))
        if dkey is not None:
            sql = sql.replace("${dkey:sqlstring}", "'%s'" % str(dkey).replace("'", "''"))
        cur.execute(dash_sql(sql))
        names = [c[0] for c in cur.description]
        rows = cur.fetchall()
        return len(rows), sum(r[names.index(col)] or 0 for r in rows)

    S = "site_label IN ($site)"
    rd = bd.rng_d("report_date")
    DRILLS = [
        ("secops-overview.json", "Behind a number", "Count", 6, set(), set(), {
            "Mail in our name passing checks (range)": f"SELECT coalesce(sum(messages - dmarc_pass), 0) FROM dmarc_daily WHERE {S} AND {rd}"},
         {"New vs backlog (selected range)": ("New open (under 30 days)",)}),
        ("vuln-dashboard.json", "Hosts behind a number", "Findings", 12,
         {"Public hosts", "Possibly public hosts", "Published hosts", "Exposed hosts with a known-exploited weakness"}, set(), {
            "Past fix deadline (% of open)": f"SELECT coalesce(sum(n) FILTER (WHERE sla_breach), 0) FROM dash_vuln_site_summary WHERE {S}",
            "Known exploited (% of open)": f"SELECT coalesce(sum(n) FILTER (WHERE has_kev), 0) FROM dash_vuln_site_summary WHERE {S}"},
         {"Open vulnerabilities by severity and age": tuple(bd.AGE_COLS)}),
        ("secops-endpoint.json", "Behind a number", "Count", 25,
         {"People writing to USB", "Drives used", "PCs with a blocked device", "People blocked"},
         {"Data to removable media", "Median time to close (range)"}, {
            "Sensor coverage": f"SELECT count(*) FROM assets WHERE NOT retired AND NOT managed AND {S}"},
         {"Alerts by attack stage (range)": ("Alerts", "Crit/High")}),
        ("secops-identity.json", "Behind a number", "Count", 11, set(), set(), {
            "Unused accounts, % of enabled": "SELECT count(*) FROM identity_entities e WHERE NOT e.retired AND "
                "e.enabled IS NOT FALSE AND COALESCE(e.account_kind, 'human') <> 'out_of_scope' AND e.site_label IN "
                "($site) AND EXISTS (SELECT 1 FROM identity_risk_factors f WHERE f.source = e.source AND f.entity_id "
                "= e.entity_id AND f.factor_type = 'STALE_ACCOUNT')",
            "Unused staff accounts, %": "SELECT count(*) FROM identity_entities e WHERE NOT e.retired AND "
                "e.enabled IS NOT FALSE AND COALESCE(e.account_kind, 'human') = 'human' AND e.access_account IS NULL "
                "AND e.site_label IN ($site) AND EXISTS (SELECT 1 FROM identity_risk_factors f WHERE f.source = "
                "e.source AND f.entity_id = e.entity_id AND f.factor_type = 'STALE_ACCOUNT')",
            "MFA registered": f"SELECT count(*) FROM entra_mfa_registration WHERE is_mfa_registered IS NOT TRUE AND {S}"},
         {"Accounts by risk factor": ("Accounts",)}),
        ("secops-email.json", "Behind a number", "Count", 13, set(), set(), {
            "DMARC pass": f"SELECT coalesce(sum(messages - dmarc_pass), 0) FROM dmarc_daily WHERE {S} AND {rd}",
            "SPF aligned": f"SELECT coalesce(sum(messages - spf_aligned), 0) FROM dmarc_daily WHERE {S} AND {rd}",
            "DKIM aligned": f"SELECT coalesce(sum(messages - dkim_aligned), 0) FROM dmarc_daily WHERE {S} AND {rd}"},
         {"Top sending domains (threats)": ("Events",), "Top sending domains (bulk / graymail)": ("Events",),
          "Domains": ("Messages",), "Top failing sources": ("Failed msgs",)}),
        ("secops-external.json", "Behind a number", "Count", 7, set(), set(), {},
         {"External asset inventory": ("Open risks",)}),
        ("secops-worklist.json", "Behind a number", "Count", 19, set(), set(), {
            "Checked for vulnerabilities (%)": f"SELECT count(*) FROM ({bd.ACTIVE_HOSTS}) a WHERE a.{S} "
                                                 f"AND NOT {bd.ASSESSED_A}"},
         {"Open identity alerts by type": ("Open",), "Devices with no sensor, by kind": ("Devices",),
          "Network devices by maker": ("Devices",), "Triage queue: potential risks by title": ("Open",),
          "Coverage by site": ("Seen this week", "Sensors not reporting", "No sensor"),
          "By site": ("VPN", "Remote apps", "VPN + remote apps", "Legacy", "Enabled", "Enabled + stale")}),
    ]
    for fname, prefix, col, want, rows_tiles, skip, numerators, tables in DRILLS:
        ps = list(walk_cw(json.load(open(os.path.join(ROOT, "grafana", fname)))["panels"]))
        od = next(p for p in ps if p["type"] == "table" and p["title"].startswith(prefix))
        mism, tried, nonzero = [], 0, 0
        for p in ps:
            links = (p.get("fieldConfig", {}).get("defaults", {}).get("links") or []) if p["type"] == "stat" else []
            if not links:
                continue
            assert f"viewPanel={od['id']}" in links[0]["url"], (fname, p["title"])
            tried += 1
            if p["title"] in skip:
                continue
            focus = unquote(re.search(r"var-focus=([^&]+)", links[0]["url"]).group(1))
            cur.execute(dash_sql(numerators.get(p["title"], p["targets"][0]["rawSql"])))
            tile = cur.fetchone()[0] or 0
            rows, total = drill_sum(od, focus, col)
            got = rows if p["title"] in rows_tiles else total
            nonzero += tile > 0
            if int(tile) != int(got):
                mism.append((p["title"], focus, tile, got))
        check(tried == want and not mism and nonzero >= (want - len(skip)) // 2,
              f"{fname}: every tile's list adds up to the tile ({tried} tiles, {nonzero} non-zero, mismatches {mism})")
        cells, cmism = 0, []
        for title, cols in tables.items():
            tp = next(p for p in ps if p["type"] in ("table", "bargauge") and p["title"] == title)
            url_of = {}
            for c in cols:
                if tp["type"] == "bargauge":
                    url_of[c] = tp["fieldConfig"]["defaults"]["links"][0]["url"]
                else:
                    # a cell may offer several lists: check the one that opens this dashboard's drill panel
                    url_of[c] = next(lk["url"] for o in tp["fieldConfig"]["overrides"]
                                     if o["matcher"]["options"] == c for pr in o["properties"] if pr["id"] == "links"
                                     for lk in pr["value"] if f"viewPanel={od['id']}" in lk["url"])
            cur.execute(dash_sql(tp["targets"][0]["rawSql"]))
            names = [c[0] for c in cur.description]
            for r in cur.fetchall()[:6]:
                row = dict(zip(names, r))
                for c, url in url_of.items():
                    assert f"viewPanel={od['id']}" in url, (fname, title, c)
                    focus = unquote(re.search(r"var-focus=([^&]+)", url).group(1))
                    dk = re.search(r'var-dkey=\$\{__data\.fields\["([^"]+)"\]', url)
                    st = re.search(r'var-site=\$\{__data\.fields\["([^"]+)"\]', url)
                    got = drill_sum(od, focus, col, site=row[st.group(1)] if st else None,
                                    dkey=row[dk.group(1)] if dk else None)[1]
                    cells += 1
                    if int(row[c] or 0) != int(got):
                        cmism.append((title, c, row.get(dk.group(1)) if dk else row.get("Site"), row[c], got))
        if tables:
            check(cells and not cmism, f"{fname}: linked table cells list what they count ({cells} cells, "
                                       f"mismatches {cmism[:6]})")

    # Age of open vulnerabilities (Vulnerability Management): the donut and the table's "All severities" Total both
    # equal the Open vulnerabilities tile; each device type's donut adds up to the whole; with a week-old snapshot
    # 10% higher than tonight, the trend reads Falling and the change columns go negative. Snapshot removed after.
    age_vp = {p["title"]: p for p in walk_cw(json.load(open(os.path.join(ROOT, "grafana", "vuln-dashboard.json")))["panels"])}
    def age_one(title, sql=None):
        cur.execute(dash_sql(sql or age_vp[title]["targets"][0]["rawSql"]))
        return dict(zip([c[0] for c in cur.description], cur.fetchone()))
    def age_tab_q(title):
        cur.execute(dash_sql(age_vp[title]["targets"][0]["rawSql"]))
        n = [c[0] for c in cur.description]
        return {r[0]: dict(zip(n, r)) for r in cur.fetchall()}
    age_tile = list(age_one("Open vulnerabilities").values())[0]
    age_donut = age_one("Open vulnerabilities by age")
    age_rows = age_tab_q("Open vulnerabilities by severity and age")
    age_per_type = sum(sum(v or 0 for v in age_one(None, age_vp["Open vulnerabilities by age"]["targets"][0]["rawSql"]
                                           .replace("$devtype", f"'{t}'")).values()) for t in bd.vuln_age.DEVICE_TYPES)
    age_types = dict(q(cur, "SELECT device_type, sum(n) FROM dash_vuln_age GROUP BY 1"))
    check(age_tile > 0 and sum(v or 0 for v in age_donut.values()) == age_tile == age_rows[bd.AGE_ALL]["Total"] == age_per_type
          and list(age_donut) == bd.vuln_age.AGE_LABELS and len([t for t in age_types if t != "Other"]) >= 2,
          f"age: donut ({sum(v or 0 for v in age_donut.values())}) = table total ({age_rows[bd.AGE_ALL]['Total']}) = "
          f"Open vulnerabilities tile ({age_tile}) = sum over device types ({age_per_type}); types {age_types}")
    check(all(r["Trend"] == "Not enough history yet" for r in age_rows.values()),
          f"age: no week-old snapshot -> Not enough history yet ({ {k: r['Trend'] for k, r in age_rows.items()} })")
    cur.execute("""INSERT INTO daily_vuln_age_metrics
                   SELECT snapshot_date - 7, site_label, device_type, severity, age_band, exp_tier, exp_published,
                          ceil(n * 1.1)::bigint + 1
                   FROM daily_vuln_age_metrics WHERE snapshot_date = (SELECT max(snapshot_date) FROM daily_vuln_age_metrics)
                   ON CONFLICT DO NOTHING""")
    age_rows = age_tab_q("Open vulnerabilities by severity and age")
    age_chg = age_tab_q("Change over 7 days, by severity and age")
    check(age_rows[bd.AGE_ALL]["Trend"] == "↓ Falling" and age_rows[bd.AGE_ALL]["Change (7 days)"] < 0
          and age_chg[bd.AGE_ALL]["Total"] == age_rows[bd.AGE_ALL]["Change (7 days)"]
          and all((v or 0) <= 0 for r in age_chg.values() for k, v in r.items() if k != "Severity"),
          f"age: week-old snapshot 10% higher -> Falling, change columns negative and Total = Change (7 days) "
          f"({age_rows[bd.AGE_ALL]['Trend']}, {age_rows[bd.AGE_ALL]['Change (7 days)']}, {age_chg[bd.AGE_ALL]['Total']})")
    cur.execute("DELETE FROM daily_vuln_age_metrics WHERE snapshot_date < (SELECT max(snapshot_date) FROM daily_vuln_age_metrics)")
    conn.commit()
    # Each age-table cell's second list, the fixes: Findings adds up to the cell and the running total ends at 100%;
    # a fix's devices link opens the Devices needing a fix page with the cell and fix, and that page lists exactly
    # its Devices, holding exactly its Findings (its header row says the same).
    fx = next(p for p in age_vp.values() if p["type"] == "table" and p["title"].startswith("Fixes behind a number"))
    hd = next(p for p in age_vp.values() if p["type"] == "table" and p["title"].startswith("Hosts behind a number"))
    fdp = {p["title"]: p for p in walk_cw(json.load(open(os.path.join(ROOT, "grafana", "vuln-fix-devices.json")))["panels"])}
    fd_list, fd_head = fdp["Devices needing this fix"], fdp["This fix"]
    fix_links = [lk["url"] for o in fx["fieldConfig"]["overrides"] if o["matcher"]["options"] in ("Findings", "Devices")
                 for pr in o["properties"] if pr["id"] == "links" for lk in pr["value"]]
    fix_links_ok = len(fix_links) == 2 and all(
        u.startswith("/d/vuln-fix-devices/?") and "viewPanel" not in u and "var-focus=${focus:percentencode}" in u
        and "var-dkey=${dkey:percentencode}" in u and 'var-dfix=${__data.fields["Fix ID"]' in u for u in fix_links)
    def age_cell_sql(panel, focus, sev, dfix=""):
        return dash_sql(panel["targets"][0]["rawSql"].replace("${focus:sqlstring}", f"'{focus}'")
                        .replace("${dkey:sqlstring}", f"'{sev}'").replace("${dfix:sqlstring}", "'%s'" % dfix.replace("'", "''")))
    links_ok = all(any(f"viewPanel={fx['id']}" in lk["url"] for lk in pr["value"]) and
                   any(f"viewPanel={hd['id']}" in lk["url"] for lk in pr["value"])
                   for o in age_vp["Open vulnerabilities by severity and age"]["fieldConfig"]["overrides"]
                   if o["matcher"]["options"] in bd.AGE_COLS for pr in o["properties"] if pr["id"] == "links")
    fbad, fcells, fixes_checked = [], 0, 0
    for sev, row in age_rows.items():
        for col in bd.AGE_COLS:
            focus = "Open, any age" if col == "Total" else f"Open {col}"
            cur.execute(age_cell_sql(fx, focus, sev))
            n = [c[0] for c in cur.description]
            frows = [dict(zip(n, r)) for r in cur.fetchall()]
            fcells += 1
            if sum(r["Findings"] for r in frows) != (row[col] or 0) or (frows and float(frows[-1]["Running total %"]) != 100.0):
                fbad.append((sev, col, row[col], sum(r["Findings"] for r in frows)))
            for fr in frows[:2]:
                cur.execute(age_cell_sql(fd_list, focus, sev, fr["Fix ID"]))
                hn = [c[0] for c in cur.description]
                hrows = [dict(zip(hn, r)) for r in cur.fetchall()]
                cur.execute(age_cell_sql(fd_head, focus, sev, fr["Fix ID"]))
                head = dict(zip([c[0] for c in cur.description], cur.fetchone()))
                fixes_checked += 1
                if (len(hrows) != fr["Devices"] or sum(r["Findings"] for r in hrows) != fr["Findings"]
                        or (head["Devices"], head["Findings"], head["Fix"]) != (fr["Devices"], fr["Findings"], fr["Fix"])):
                    fbad.append((sev, col, fr["Fix ID"], fr["Devices"], len(hrows), fr["Findings"]))
    check(links_ok and fix_links_ok and fcells and fixes_checked and not fbad,
          f"age: each cell links to fixes and devices; fixes add up to the cell ({fcells} cells); each fix opens "
          f"its own page (links ok: {fix_links_ok}) listing its Devices and Findings ({fixes_checked} fixes); "
          f"mismatches {fbad[:5]}")

    # Hadrian coverage (External exposure): public published addresses Hadrian doesn't cover. An internet rule
    # Hadrian has no asset for reads Not in Hadrian; give an archived Hadrian asset that address and it reads
    # Archived; take the published port off the Hadrian asset of a covered service and it reads Port not seen;
    # private addresses never show; the tiles count the table's rows per status. Changes undone after.
    xp = list(walk_cw(json.load(open(os.path.join(ROOT, "grafana", "secops-external.json")))["panels"]))
    gap_t = next(p for p in xp if p["title"] == "Published but not covered by Hadrian")
    gap_s = {p["title"]: p for p in xp if p["type"] == "stat" and p["title"] in (
        "Published, not in Hadrian", "WAN rules, not in Hadrian", "Port not seen by Hadrian")}

    def gaps():
        cur.execute(dash_sql(gap_t["targets"][0]["rawSql"]))
        n = [c[0] for c in cur.description]
        rows = [dict(zip(n, r)) for r in cur.fetchall()]
        tiles = {}
        for t, sp_ in gap_s.items():
            cur.execute(dash_sql(sp_["targets"][0]["rawSql"]))
            tiles[t] = cur.fetchone()[0]
        return rows, tiles

    rows0, tiles0 = gaps()
    gbad = []
    nih = [r for r in rows0 if r["Hadrian"] == "Not in Hadrian"]
    covered = q(cur, "SELECT DISTINCT p.ext_ip, p.ext_port, e.asset_id FROM published_exposure p "
                     "JOIN external_assets e ON e.source = 'hadrian' AND NOT e.retired AND p.ext_ip = ANY (e.ips) "
                     "WHERE NOT p.retired AND p.ext_port ~ '^[0-9]+$' AND p.ext_port = ANY (e.ports) LIMIT 1")
    if not nih or not covered:
        gbad.append(("test data", len(nih), covered))
    else:
        ip = nih[0]["External address"]
        cur.execute("INSERT INTO external_assets (source, asset_id, name, ips, ports, site_label, retired) "
                    "VALUES ('hadrian', 'e2e-archived', 'archived.test', ARRAY[%s], '{}', 'Ungrouped', TRUE)", (ip,))
        cip, cport, caid = covered[0]
        old_ports = q(cur, "SELECT ports FROM external_assets WHERE source = 'hadrian' AND asset_id = %s", caid)[0][0]
        cur.execute("UPDATE external_assets SET ports = ARRAY['1'] WHERE source = 'hadrian' AND asset_id = %s", (caid,))
        rows1, tiles1 = gaps()
        cur.execute("DELETE FROM external_assets WHERE source = 'hadrian' AND asset_id = 'e2e-archived'")
        cur.execute("UPDATE external_assets SET ports = %s WHERE source = 'hadrian' AND asset_id = %s", (old_ports, caid))
        conn.commit()
        st1 = {(r["External address"], r["Port"]): r["Hadrian"] for r in rows1}
        if st1.get((ip, nih[0]["Port"])) != "Archived in Hadrian":
            gbad.append(("archived", ip, st1.get((ip, nih[0]["Port"]))))
        if st1.get((cip, cport)) != "Port not seen":
            gbad.append(("port", cip, cport, st1.get((cip, cport))))
        if (cip, cport) in {(r["External address"], r["Port"]) for r in rows0}:
            gbad.append(("covered service listed before", cip, cport))
        for rows_, tiles_ in ((rows0, tiles0), (rows1, tiles1)):
            by = collections.Counter(r["Hadrian"] for r in rows_)
            want = {"Published, not in Hadrian": by["Not in Hadrian"] + by["Archived in Hadrian"],
                    "WAN rules, not in Hadrian": by["WAN rule, not in Hadrian"],
                    "Port not seen by Hadrian": by["Port not seen"]}
            if want != tiles_:
                gbad.append(("tiles", want, tiles_))
        priv = [r for r in rows0 + rows1 if re.match(r"(10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.)", r["External address"])]
        if priv:
            gbad.append(("private", priv))
    check(not gbad and len(gap_s) == 3, f"Hadrian coverage: unscanned, archived and port-not-seen published "
                                        f"addresses flagged, tiles match ({len(rows0)} rows, wrong {gbad[:4]})")

    # Our public addresses: config public_ranges reaches the table (bad entry skipped); every address listed is in a
    # range; an address Hadrian sees with no rule reads No rule found; a Hadrian address with a live rule is Traced
    # and its path names the rule; retire that rule and it reads Rule removed, saying where it went (undone after);
    # the tile counts the table; external risks on that asset say where they lead.
    pa_t = next(p for p in xp if p["title"] == "Our public addresses")
    pa_s = next(p for p in xp if p["title"] == "Seen from outside, path not traced")
    risks_t = next(p for p in xp if p["type"] == "table" and p["title"] == "Open external risks")

    def paths():
        cur.execute(dash_sql(pa_t["targets"][0]["rawSql"]))
        n = [c[0] for c in cur.description]
        rows = {r[0]: dict(zip(n, r)) for r in cur.fetchall()}
        cur.execute(dash_sql(pa_s["targets"][0]["rawSql"]))
        return rows, cur.fetchone()[0]

    pbad = []
    ranges = q(cur, "SELECT name, cidr::text FROM public_ranges ORDER BY 1")
    if ranges != [("range-a", "203.0.113.0/24"), ("range-b", "198.51.100.0/25")]:
        pbad.append(("ranges", ranges))
    p0, t0 = paths()
    import ipaddress as _ip
    nets = [_ip.ip_network(c) for _, c in ranges]
    pbad += [("outside ranges", a_) for a_ in p0 if not any(_ip.ip_address(a_) in n_ for n_ in nets)]
    norule = [r for r in p0.values() if r["Hadrian sees it"] == "Yes" and r["Path"] in ("No rule found", "Outbound only")]
    traced = [r for r in p0.values() if r["Hadrian sees it"] == "Yes" and r["Path"] == "Traced"]
    if not norule or not traced:
        pbad.append(("test data", len(norule), len(traced)))
    else:
        ta = traced[0]["Address"]
        rule = q(cur, "SELECT source_name, service_key, object_name FROM published_services WHERE NOT retired "
                      "AND ext_ip = %s", ta)
        if not rule or rule[0][2] not in (traced[0]["Leads to"] or ""):
            pbad.append(("path names the rule", ta, traced[0]["Leads to"], rule))
        want_t = sum(1 for r in p0.values() if r["Hadrian sees it"] == "Yes"
                     and r["Path"] not in ("Traced", "Outbound only"))
        if t0 != want_t:
            pbad.append(("tile", t0, want_t))
        cur.execute("SELECT f.title, (SELECT string_agg(e.name, ',') FROM external_assets e WHERE e.source = 'hadrian' "
                    "AND e.asset_id = f.source_asset_id) FROM fact_vuln_findings_current f WHERE f.source = 'hadrian'")
        on_ta = [t for t, nm in cur.fetchall() if nm and nm in (traced[0]["Hadrian names"] or "")]
        cur.execute(dash_sql(risks_t["targets"][0]["rawSql"]))
        rn = [c[0] for c in cur.description]
        rr = [dict(zip(rn, r)) for r in cur.fetchall()]
        if on_ta and not any(rule[0][2] in (r["Leads to"] or "") for r in rr):
            pbad.append(("risks lead to", on_ta[:2], [r["Leads to"] for r in rr][:4]))
        for sn, sk, _ in rule:
            cur.execute("UPDATE published_services SET retired = TRUE WHERE source_name = %s AND service_key = %s",
                        (sn, sk))
        p1, _t1 = paths()
        for sn, sk, _ in rule:
            cur.execute("UPDATE published_services SET retired = FALSE WHERE source_name = %s AND service_key = %s",
                        (sn, sk))
        conn.commit()
        r1 = p1.get(ta, {})
        if r1.get("Path") != "Rule removed" or rule[0][2] not in (r1.get("Removed rule went to") or ""):
            pbad.append(("removed", ta, r1.get("Path"), r1.get("Removed rule went to")))
        # An address Hadrian sees with no rule: Outbound only (named, out of the "path not traced" tile) exactly
        # while a managed host sends from it (Falcon's external IP), No rule found once none does. Put back after.
        na = norule[0]["Address"]
        senders = q(cur, "SELECT source_asset_id, hostname FROM assets WHERE source = 'falcon' AND NOT retired "
                         "AND last_seen > now() - interval '7 days' AND external_ip = %s ORDER BY hostname", na)
        r0 = p0[na]
        if senders:
            ok0 = r0["Path"] == "Outbound only" and senders[0][1] in (r0["Outbound for (Falcon hosts)"] or "")
            cur.execute("UPDATE assets SET external_ip = NULL WHERE source = 'falcon' AND external_ip = %s", (na,))
            p2, t2 = paths()
            conn.rollback()
            ok2 = p2[na]["Path"] == "No rule found" and t2 == t0 + 1
        else:
            ok0 = r0["Path"] == "No rule found"
            eh = q(cur, "SELECT source_asset_id, hostname FROM assets WHERE source = 'falcon' AND NOT retired "
                        "AND last_seen > now() - interval '7 days' ORDER BY hostname LIMIT 1")[0]
            cur.execute("UPDATE assets SET external_ip = %s WHERE source = 'falcon' AND source_asset_id = %s", (na, eh[0]))
            p2, t2 = paths()
            conn.rollback()
            ok2 = p2[na]["Path"] == "Outbound only" and eh[1] in (p2[na]["Outbound for (Falcon hosts)"] or "") \
                and t2 == t0 - 1
        if not (ok0 and ok2):
            pbad.append(("outbound", na, r0["Path"], p2[na]["Path"], senders, t0, t2))
    # Chained load balancers (external ADC -> internal ADC): put a second ADC's vserver on a backend of the first,
    # with a server behind it. The path ends at that server (not the inner vserver's address), 2 hops, Traced while
    # every hop is UP; take the first vserver down and it's Nothing live behind it, "(load balancer down)". Undone.
    fe0 = q(cur, """SELECT host(pr.ip), s.vip, s.backend_ip, s.backend_port FROM public_address_paths pr
                    JOIN published_services p ON NOT p.retired AND p.ext_ip = host(pr.ip)
                    JOIN front_end_services s ON NOT s.retired AND s.vip = p.int_ip AND s.backend_ip IS NOT NULL
                    ORDER BY 1, 3 LIMIT 1""")
    if not fe0:
        pbad.append(("chain test data", fe0))
    else:
        caddr, cvip, bip, bport = fe0[0]
        states = q(cur, "SELECT row_key, vserver_state, backend_state FROM front_end_services WHERE vip = %s", cvip)
        cur.execute("INSERT INTO front_end_services (source, source_name, row_key, vserver, vserver_type, vip, vport, "
                    "vserver_state, backend_ip, backend_port, backend_state, collected_at) VALUES ('netscaler', "
                    "'e2e-adc2', 'e2e-inner', 'inner', 'lb', %s, %s, 'UP', '10.250.0.9', '443', 'UP', now())",
                    (bip, bport))
        cur.execute("UPDATE front_end_services SET vserver_state = 'UP', backend_state = 'UP' WHERE vip = %s", (cvip,))
        pu, _ = paths()
        cur.execute("UPDATE front_end_services SET vserver_state = 'DOWN' WHERE vip = %s", (cvip,))
        pd, _ = paths()
        cur.execute("DELETE FROM front_end_services WHERE source_name = 'e2e-adc2'")
        for rk, vs, bs in states:
            cur.execute("UPDATE front_end_services SET vserver_state = %s, backend_state = %s "
                        "WHERE vip = %s AND row_key = %s", (vs, bs, cvip, rk))
        conn.commit()
        u, d = pu.get(caddr, {}), pd.get(caddr, {})
        ends = u.get("Ends at (servers)") or ""
        if not ("10.250.0.9:443" in ends and f"{bip}:{bport}" not in ends and u.get("Load balancer hops") == 2
                and u.get("Path") == "Traced"):
            pbad.append(("chain up", caddr, u.get("Path"), ends, u.get("Load balancer hops")))
        if d.get("Path") != "Nothing live behind it" or "(load balancer down)" not in (d.get("Ends at (servers)") or ""):
            pbad.append(("chain down", caddr, d.get("Path"), d.get("Ends at (servers)")))
    check(not pbad, f"our public addresses: traced through the rules and chained load balancers, untraced ones "
                    f"flagged ({len(p0)} addresses, {len(norule)} with no rule, wrong {pbad[:4]})")

    # Split dashboards: the old uid stays, as a page linking to the new ones, out of the SecOps menu
    for old, new_uids in (("secops-endpoint-identity", ("secops-endpoint", "secops-identity")),
                          ("secops-email-external", ("secops-email", "secops-external"))):
        d = json.load(open(os.path.join(ROOT, "grafana", old + ".json")))
        text = " ".join(p.get("options", {}).get("content", "") for p in d["panels"])
        live = {json.load(open(os.path.join(ROOT, "grafana", u + ".json")))["uid"] for u in new_uids}
        check(d["uid"] == old and "secops" not in d["tags"] and all(f"/d/{u}/" in text for u in new_uids)
              and live == set(new_uids), f"{old} is a moved page linking to {', '.join(new_uids)}")

    # Top patches: Assets / Findings link by the fix's key (titles repeat across fixes); every site, as the table
    vp = list(walk_cw(json.load(open(os.path.join(ROOT, "grafana", "vuln-dashboard.json")))["panels"]))
    od = next(p for p in vp if p["type"] == "table" and p["title"].startswith("Hosts behind a number"))
    pt = next(p for p in vp if p["type"] == "table" and p["title"].startswith("Top 10 fixes"))
    cur.execute(dash_sql(pt["targets"][0]["rawSql"]))
    names = [c[0] for c in cur.description]
    mism, tried = [], 0
    for r in cur.fetchall():
        row = dict(zip(names, r))
        sql = (od["targets"][0]["rawSql"].replace("$site", "SELECT site_label FROM sites")
               .replace("${focus:sqlstring}", "'Closed by this fix'")
               .replace("${dkey:sqlstring}", "'%s'" % row["Fix ID"].replace("'", "''")))
        cur.execute(dash_sql(sql))
        hosts = cur.fetchall()
        tried += 1
        if (len(hosts), sum(h[4] for h in hosts)) != (row["Devices"], row["Findings"]):
            mism.append((row["Fix"], row["Devices"], row["Findings"], len(hosts)))
    check(tried and not mism, f"top patches: each fix lists its assets and findings ({tried} fixes, mismatches {mism})")

    # "Are we winning?": one row per area, verdict by its stated rule (open count now, less newly checked devices,
    # against the start of the range; band 5%, at least 1)
    ovp = list(walk_cw(json.load(open(os.path.join(ROOT, "grafana", "secops-overview.json")))["panels"]))
    wp = next(p for p in ovp if p["type"] == "table" and p["title"].startswith("Are we winning"))
    # tables with one snapshot day get one 10 days back, vulnerability counts doubled (so those read Winning),
    # accounts unchanged (Keeping up); taken out again after
    seeded = {"daily_source_metrics": "crit = crit * 2, high = high * 2, total = total * 2",
              "daily_kev_metrics": "kev_open_total = kev_open_total * 2", "daily_alert_metrics": None,
              "daily_identity_metrics": None}
    for t, scale in list(seeded.items()):
        if q(cur, f"SELECT count(DISTINCT snapshot_date) FROM {t}")[0][0] != 1:
            del seeded[t]   # already has history (alerts are rebuilt per event day): use it as it is
            continue
        cur.execute(f"CREATE TEMP TABLE win_seed AS SELECT * FROM {t} WHERE snapshot_date = (SELECT max(snapshot_date) FROM {t})")
        cur.execute("UPDATE win_seed SET snapshot_date = snapshot_date - 10" + (f", {scale}" if scale else ""))
        cur.execute(f"INSERT INTO {t} SELECT * FROM win_seed")
        cur.execute("DROP TABLE win_seed")
    cur.execute(dash_sql(wp["targets"][0]["rawSql"]))
    names = [c[0] for c in cur.description]
    wrong = []
    rows = [dict(zip(names, r)) for r in cur.fetchall()]
    for r in rows:
        st, nw, cv = r["Open at start"], r["Open now"], r["From newly checked devices"] or 0
        if st is None or nw is None:
            want = "Not enough history yet"
        else:
            band = max(float(st) * 0.05, 1)
            adj = float(nw) - float(cv)
            want = "Winning" if adj < st - band else "Keeping up" if adj <= st + band else "Falling behind"
        if r["Verdict"] != want:
            wrong.append((r["Area"], r["Verdict"], want))
    for t in seeded:
        cur.execute(f"DELETE FROM {t} WHERE snapshot_date = (SELECT max(snapshot_date) FROM {t}) - 10")
    conn.commit()
    verdicts = {r["Area"]: r["Verdict"] for r in rows}
    check(len(rows) == 6 and not wrong and verdicts.get("All vulnerabilities") == "Winning"
          and "daily_source_metrics" in seeded,
          f"are we winning: 6 areas, each verdict follows its rule ({[(r['Area'], r['Verdict']) for r in rows]}, "
          f"wrong {wrong})")

    # New vs backlog: new + backlog = open now (as "Are we winning?"), fixes split new / backlog add up to fixed,
    # every fix day has the split, and the verdict follows its rule (a start snapshot with 100 more in backlog
    # reads Shrinking; taken out again after)
    bp = next(p for p in ovp if p["type"] == "table" and p["title"] == "New vs backlog (selected range)")
    single = q(cur, "SELECT count(DISTINCT snapshot_date) FROM daily_source_metrics")[0][0] == 1
    if single:
        cur.execute("CREATE TEMP TABLE bl_seed AS SELECT * FROM daily_source_metrics")
        cur.execute("UPDATE bl_seed SET snapshot_date = snapshot_date - 10, backlog = backlog + 100, "
                    "backlog_ch = backlog_ch + 100")
        cur.execute("INSERT INTO daily_source_metrics SELECT * FROM bl_seed")
        cur.execute("DROP TABLE bl_seed")
    cur.execute(dash_sql(wp["targets"][0]["rawSql"]))   # same snapshots: "Open now" needs two days
    wn = [c[0] for c in cur.description]
    win = {r[0]: dict(zip(wn, r)) for r in cur.fetchall()}
    cur.execute(dash_sql(bp["targets"][0]["rawSql"]))
    bn = [c[0] for c in cur.description]
    brows = [dict(zip(bn, r)) for r in cur.fetchall()]
    # Backlog by site, on the same snapshots: the sites add up to each row's backlog, backlog at start and backlog
    # fixes; per device = device backlog / devices; each site's backlog lists that many findings on its devices
    sp = next(p for p in ovp if p["type"] == "table" and p["title"].startswith("Backlog by site"))
    hd = next(p for p in ovp if p["type"] == "table" and p["title"].startswith("Behind a number"))
    blinks = {o["matcher"]["options"]: pr["value"][0]["url"] for o in bp["fieldConfig"]["overrides"]
              for pr in o["properties"] if pr["id"] == "links"}
    slink = next(pr["value"][0]["url"] for o in sp["fieldConfig"]["overrides"]
                 if o["matcher"]["options"] == "Backlog open (30+ days)" for pr in o["properties"] if pr["id"] == "links")
    sbad, ssites = [], 0
    if not (f"viewPanel={sp['id']}" in blinks.get("Backlog open (30+ days)", "")
            and f"viewPanel={sp['id']}" in blinks.get("Fixed: backlog", "")
            and f"viewPanel={hd['id']}" in slink and "var-site=" in slink and "${dkey:queryparam}" in slink):
        sbad.append(("links", sorted(blinks), slink))
    for r in brows:
        area = r["Area"]
        cur.execute(dash_sql(sp["targets"][0]["rawSql"].replace("${dkey:sqlstring}", "'%s'" % area)))
        sn = [c[0] for c in cur.description]
        srows = [dict(zip(sn, x)) for x in cur.fetchall()]
        for c in ("Backlog open (30+ days)", "Backlog at start", "Fixed: backlog"):
            tot = sum(x[c] or 0 for x in srows)
            if tot != (r[c] or 0):
                sbad.append((area, c, tot, r[c]))
        for x in srows:
            st, bk = x["Backlog at start"], x["Backlog open (30+ days)"]
            want = ("Not enough history yet" if st is None or bk is None else
                    "Shrinking" if bk < st - max(st * 0.05, 1) else "Holding" if bk <= st + max(st * 0.05, 1) else "Growing")
            if x["Backlog"] != want:
                sbad.append((area, x["Site"], "verdict", x["Backlog"], want))
            if area == "Internet-facing risks (Hadrian)" and x["Backlog per device"] is not None:
                sbad.append((area, x["Site"], "per device on Hadrian", x["Backlog per device"]))
        for x in srows[:4]:
            if not x["Backlog open (30+ days)"]:
                continue
            ssites += 1
            got = drill_sum(hd, "Backlog (30+ days)", "Count", site=x["Site"], dkey=area)[1]
            if int(got) != int(x["Backlog open (30+ days)"]):
                sbad.append((area, x["Site"], "devices", x["Backlog open (30+ days)"], got))
            if area == "All vulnerabilities" and x["Devices"]:
                dev = q(cur, "SELECT count(*) FROM vuln_findings f WHERE f.site_label = %s AND f.source <> 'hadrian' "
                             "AND f.state IN ('OPEN','REOPENED') AND f.last_found >= now() - interval '30 days' "
                             "AND f.first_found < now() - interval '30 days'", x["Site"])[0][0]
                want = round(dev / x["Devices"], 1)
                if abs(float(x["Backlog per device"] or 0) - dev / x["Devices"]) > 0.0501:
                    sbad.append((area, x["Site"], "per device", x["Backlog per device"], want))
    check(not sbad and ssites >= 2, f"backlog by site: sites add up to new vs backlog, each site lists its "
                                    f"backlog's devices ({ssites} sites checked, wrong {sbad[:6]})")
    if single:
        cur.execute("DELETE FROM daily_source_metrics WHERE snapshot_date = (SELECT max(snapshot_date) FROM "
                    "daily_source_metrics) - 10")
    conn.commit()
    nulls = q(cur, "SELECT count(*) FROM daily_vuln_flow_metrics WHERE fixed_backlog IS NULL")[0][0]
    bad = []
    for r in brows:
        w_ = win.get(r["Area"], {})
        if (r["New open (under 30 days)"] or 0) + (r["Backlog open (30+ days)"] or 0) != (w_.get("Open now") or 0):
            bad.append((r["Area"], "open", r["New open (under 30 days)"], r["Backlog open (30+ days)"], w_.get("Open now")))
        if (r["Fixed: new"] or 0) + (r["Fixed: backlog"] or 0) != (w_.get("Fixed") or 0):
            bad.append((r["Area"], "fixed", r["Fixed: new"], r["Fixed: backlog"], w_.get("Fixed")))
        st, bk = r["Backlog at start"], r["Backlog open (30+ days)"]
        want = ("Not enough history yet" if st is None or bk is None else
                "Shrinking" if bk < st - max(st * 0.05, 1) else "Holding" if bk <= st + max(st * 0.05, 1) else "Growing")
        if r["Backlog"] != want:
            bad.append((r["Area"], "verdict", r["Backlog"], want))
    check(len(brows) == 3 and not bad and not nulls and (not single or brows[0]["Backlog"] == "Shrinking"),
          f"new vs backlog: adds up to open and fixed, verdict follows its rule ({[(r['Area'], r['Backlog'], r['Fixes from backlog %']) for r in brows]}, "
          f"unsplit fix days {nulls}, wrong {bad})")

    ov = list(walk_cw(json.load(open(os.path.join(ROOT, "grafana", "secops-overview.json")))["panels"]))
    sc = next(p for p in ov if p["type"] == "table" and p["title"] == "Site scorecard")
    od = next(p for p in ov if p["type"] == "table" and p["title"].startswith("Behind a number"))
    focus_of = {}
    for o in sc["fieldConfig"]["overrides"]:
        for pr in o["properties"]:
            if pr["id"] == "links" and "var-focus=" in pr["value"][0]["url"]:
                focus_of[o["matcher"]["options"]] = unquote(re.search(r"var-focus=([^&]+)", pr["value"][0]["url"]).group(1))
    cur.execute(dash_sql(sc["targets"][0]["rawSql"]))
    names = [c[0] for c in cur.description]
    mism, tried = [], 0
    for row in cur.fetchall():
        site = row[names.index("Site")]
        devices = row[names.index("Devices")] or 0
        for c, focus in focus_of.items():
            want = row[names.index(c)]
            if c in ("Crit/high vulns per device", "Known exploited per device", "Devices with known exploited %"):
                # per device / share of devices: the drill lists the devices, with the counts on them
                n_rows, total = drill_sum(od, focus, "Count", site)
                # unrounded, within the cell's rounding (SQL rounds halves up, Python's round() to even)
                got = (float(total) / devices if c.endswith("device") else 100 * n_rows / devices) if devices else None
                tried += 1
                if (want is None) != (got is None) or (got is not None and abs(float(want) - got) > 0.0501):
                    mism.append((site, c, want, got))
                continue
            if c.endswith("%"):
                continue
            got = drill_sum(od, focus, "Count", site)[1]
            tried += 1
            if int(want or 0) != int(got):
                mism.append((site, c, want, got))
    check(len(focus_of) == 12 and tried and not mism,
          f"site scorecard: each count lists its rows for that site ({tried} cells, mismatches {mism[:5]})")

    # Grafana's range bounds are UTC instants: cast through timestamptz (local day), never straight to ::date
    bare = sorted({(os.path.basename(f), p.get("title"))
                   for f in glob.glob(os.path.join(ROOT, "grafana", "*.json"))
                   for p in walk_cw(json.load(open(f)).get("panels", []))
                   for t in p.get("targets", []) if re.search(r"\{__(from|to):date\}'::date", t.get("rawSql", ""))})
    check(not bare, f"no panel casts the time range straight to a date (UTC date before 11:00 AEDT): {bare}")

    # reopen counter (FindingsWriter): fixed -> open counts, a vendor flip to Reopened counts, staying Reopened
    # doesn't, expired -> open doesn't; first collected as Reopened starts at 1
    sys.path.insert(0, ROOT)
    from findings_store import FindingsWriter, NormalizedFinding
    t0 = dt.datetime(2026, 1, 1, tzinfo=dt.timezone.utc)
    def put(rule, state):
        w = FindingsWriter(conn)
        w.add(NormalizedFinding(source="e2e_reopen", source_asset_id="a1", source_rule_id=rule, state=state,
                                severity="high", first_found=t0, last_found=t0, site_label="e2e"))
        w.flush()
        return q(cur, "SELECT times_reopened, last_reopened IS NOT NULL FROM vuln_findings "
                      "WHERE source = 'e2e_reopen' AND source_rule_id = %s", rule)[0]
    seq = [put("r1", st) for st in ("OPEN", "FIXED", "OPEN", "REOPENED", "REOPENED", "FIXED", "REOPENED",
                                    "EXPIRED", "OPEN")]
    fresh = put("r2", "REOPENED")
    cur.execute("DELETE FROM vuln_findings WHERE source = 'e2e_reopen'")
    conn.commit()
    check([n for n, _ in seq] == [0, 0, 1, 2, 2, 2, 3, 3, 3] and seq[2][1] and not seq[1][1] and fresh == (1, False),
          f"reopen counter: fixed->open and ->Reopened count once each, expired->open doesn't ({seq}, fresh {fresh})")

    # both watches picked at once: each server once, worst status, every watch's CVEs; tiles still match drills
    both = "'nemesiis','cve-2026-105519'"

    def dash2(sql):
        return dash_sql(sql.replace("${watch:sqlstring}", both))
    servers = next(p for p in cw if p.get("title") == "Servers")
    cur.execute(dash2(servers["targets"][0]["rawSql"]))
    cols = [c[0] for c in cur.description]
    srows = [dict(zip(cols, r)) for r in cur.fetchall()]
    expect = q(cur, """SELECT count(DISTINCT host_key), count(DISTINCT host_key) FILTER (WHERE status = 'Vulnerable')
                       FROM cve_watch_hosts WHERE watch IN (%s) AND NOT retired AND source <> 'Falcon only'
                       AND site_label IN (%s) AND EXISTS (SELECT 1 FROM unnest(string_to_array(
                         coalesce(nullif(team, ''), '(no team)'), ',')) t WHERE trim(t) IN (%s))"""
                 % (both, SITE_VALS, "'Systems','Cyber','Power BI','(no team)'"))[0]
    names = [r["Server"] for r in srows]
    shared = [r for r in srows if r["Watches"] == "cve-2026-105519, nemesiis"]
    cur.execute(dash2(donut["targets"][0]["rawSql"]))
    slices2 = dict(zip([c[0] for c in cur.description], cur.fetchone()))
    mism2 = []
    for p in cw:
        if p["type"] == "stat" and (p.get("fieldConfig", {}).get("defaults", {}).get("links") or []):
            focus = unquote(re.search(r"var-focus=([^&]+)", p["fieldConfig"]["defaults"]["links"][0]["url"]).group(1))
            cur.execute(dash2(p["targets"][0]["rawSql"]))
            tile = cur.fetchone()[0]
            cur.execute(dash2(drill["targets"][0]["rawSql"].replace("${focus:sqlstring}", "'%s'" % focus.replace("'", "''"))))
            if tile != len(cur.fetchall()):
                mism2.append(focus)
    vuln_in_both = sum(1 for r in srows if r["Status"].startswith("Vulnerable"))
    check(len(names) == len(set(names)) == expect[0] and shared and vuln_in_both == expect[1]
          and sum(slices2.values()) == len(names) and not mism2,
          f"two watches overlaid: each server once ({len(names)} of {expect[0]}), {len(shared)} in both, "
          f"vulnerable in either = Vulnerable ({vuln_in_both} of {expect[1]}), tiles match drills ({mism2})")
    for t in ("Vulnerable servers by exposure", "Patch status over time (% of servers)", "What Falcon sees per vulnerability (CVE)",
              "Falcon flags it on servers the watch doesn't cover", "Servers by exposure and status"):
        cur.execute(dash2(next(p for p in cw if p.get("title") == t and p["type"] != "row")["targets"][0]["rawSql"]))
        cur.fetchall()
    per_cve = q(cur, dash2(next(p for p in cw if p.get("title") == "What Falcon sees per vulnerability (CVE)")["targets"][0]["rawSql"]))
    check({r[1] for r in per_cve} == {"nemesiis", "cve-2026-105519"},
          f"per-CVE table lists each picked watch's CVEs ({len(per_cve)} rows)")
    tier = next(p for p in cw if p.get("title") == "Servers by exposure and status")
    cur.execute(dash_sql(tier["targets"][0]["rawSql"]))
    cols = [c[0] for c in cur.description]
    tiers_ = {r[0]: r for r in cur.fetchall()}
    tname = next(t_ for t_ in ("Public", "Possibly public", "Internal") if t_ in tiers_)
    row = dict(zip(cols, tiers_[tname]))
    cur.execute(dash_sql(drill["targets"][0]["rawSql"].replace("${focus:sqlstring}", "'Vulnerable in this tier'")
                         .replace("${dkey:sqlstring}", "'%s'" % tname)))
    check(len(cur.fetchall()) == row["Vulnerable"], f"Servers by exposure and status cell drills to the same servers ({row})")
    pct = next(p for p in cw if p.get("title") == "Patch status over time (% of servers)")
    cur.execute(dash_sql(pct["targets"][0]["rawSql"]).replace("AND ('__all' IN ('Systems','Cyber','Power BI','(no team)')", "AND (TRUE"))
    tot = collections.defaultdict(float)
    for t_, _m, v in cur.fetchall():
        tot[t_] += float(v)
    check(tot and all(abs(v - 100) < 0.6 for v in tot.values()),
          f"percent chart: every check adds up to 100% ({len(tot)} checks, e.g. {list(tot.values())[:3]})")
    servers = next(p for p in cw if p.get("title") == "Servers")
    cur.execute(dash_sql(servers["targets"][0]["rawSql"]))
    cols = [c[0] for c in cur.description]
    order = [(r[cols.index("Status")], r[cols.index("Exposure")]) for r in cur.fetchall()]
    rank = lambda st: 0 if st == "Vulnerable" else 1 if st == "Vulnerable: no fix" else 4 if st == "Patched" \
        else 3 if st == "No finding" else 2   # noqa: E731
    ex = {"Public": 0, "Possibly public": 1, "Internal": 2}
    keys = [(rank(st), ex[e]) for st, e in order]
    check(keys == sorted(keys) and order[0][0] == "Vulnerable", f"server list: vulnerable first, patched last, "
          f"public before possibly public before internal within each: {order}")
    conn.rollback()

    print("== remediation access (restricted Grafana login)")
    import remediation_access as ra
    conn.rollback()
    cur.execute("DROP SCHEMA IF EXISTS remediation CASCADE")
    cur.execute("DROP ROLE IF EXISTS e2e_remediation")
    cur.execute("CREATE ROLE e2e_remediation NOLOGIN")
    status = ra.ensure_views(cur, {"grafana": {"remediation_role": "e2e_remediation"}})
    conn.commit()
    check("views in schema remediation" in status, f"views created: {status}")
    # every script start runs ensure_schema, whose DDL drops views underneath; access must come back
    import db_schema as dbs
    dbs.ensure_schema(cfg)
    check("e2e_remediation" in ra.grantees(cur, "server_patch_compliance"),
          "ensure_schema keeps the restricted views and grants (set aside and rebuilt)")
    # the nightly dash_* swap must survive the views that depend on those tables, and keep the grants
    check(run("rollup_daily_metrics.py", "--dashboard-tables-only") == 0, "dash_* rebuild runs with remediation views in place")
    check("e2e_remediation" in ra.grantees(cur, "dash_asset_risk"), "rebuilt dash_* views keep the role's grant")
    conn.commit()

    def as_role(stmt):
        cur.execute("SET ROLE e2e_remediation")
        cur.execute("SET search_path = remediation, public")
        try:
            cur.execute(stmt)
            return cur.fetchall()
        finally:
            conn.rollback()
            cur.execute("RESET ROLE")
            cur.execute("RESET search_path")
    bad, ran = [], 0
    for name in ra.DASHBOARDS:
        d = json.load(open(os.path.join(ROOT, "grafana", name + ".json")))

        def walk2(ps):
            for p in ps:
                yield p
                yield from walk2(p.get("panels", []))
        stmts = [(v.get("name"), v["query"]) for v in d.get("templating", {}).get("list", [])
                 if v.get("type") == "query" and v.get("query")]
        stmts += [(p.get("title"), dash_sql(t["rawSql"])) for p in walk2(d.get("panels", []))
                  for t in p.get("targets", []) if t.get("rawSql")]
        for title, stmt in stmts:
            try:
                as_role(stmt)
                ran += 1
            except Exception as e:
                bad.append(f"{name} :: {title} :: {str(e).splitlines()[0]}")
    for b in bad[:5]:
        print("   ", b)
    check(ran > 0 and not bad, f"remediation dashboards run as the restricted role ({ran} queries, {len(bad)} failed)")
    for table in ("identity_entities", "security_alerts", "email_events", "impact_actions", "public.assets"):
        try:
            as_role(f"SELECT 1 FROM {table} LIMIT 1")
            check(False, f"restricted role can't read {table}")
        except Exception as e:
            check("permission denied" in str(e), f"restricted role can't read {table}")
    ws = as_role("SELECT count(*) FILTER (WHERE source = 'falcon' AND product_type = 'workstation'), "
                 "count(*) FILTER (WHERE source = 'falcon_unmanaged'), "
                 "count(*) FILTER (WHERE product_type IN ('server', 'domain_controller')) FROM assets")[0]
    check(ws[0] == 0 and ws[2] > 0, f"restricted assets: no managed workstations, servers kept {ws}")
    cur.execute("DROP SCHEMA remediation CASCADE")
    cur.execute("DROP ROLE e2e_remediation")
    conn.commit()

    print("== guest access (anonymous Grafana org)")
    cur.execute("DROP SCHEMA IF EXISTS guest CASCADE")
    cur.execute("DROP ROLE IF EXISTS e2e_guest")
    cur.execute("CREATE ROLE e2e_guest")
    status = ra.ensure_views(cur, {"grafana": {"guest_role": "e2e_guest"}})
    conn.commit()
    check("guest access: 5 views in schema guest" in status and "remediation access: off" in status,
          f"guest views built, remediation untouched: {status}")

    def as_guest(stmt):
        cur.execute("SET ROLE e2e_guest")
        cur.execute("SET search_path = guest, public")
        try:
            cur.execute(stmt)
            return cur.fetchall()
        finally:
            conn.rollback()
            cur.execute("RESET ROLE")
            cur.execute("RESET search_path")
    bad, ran = [], 0
    for name in ra.PROFILES["guest"]["dashboards"]:
        d = json.load(open(os.path.join(ROOT, "grafana", name + ".json")))
        stmts = [(v.get("name"), v["query"]) for v in d.get("templating", {}).get("list", [])
                 if v.get("type") == "query" and v.get("query")]
        stmts += [(p.get("title"), dash_sql(t["rawSql"])) for p in walk2(d.get("panels", []))
                  for t in p.get("targets", []) if t.get("rawSql")]
        for title, stmt in stmts:
            try:
                as_guest(stmt)
                ran += 1
            except Exception as e:
                bad.append(f"{name} :: {title} :: {str(e).splitlines()[0]}")
    for b in bad[:5]:
        print("   ", b)
    check(ran >= 8 and not bad, f"CVE watch dashboard runs as the guest role ({ran} queries, {len(bad)} failed)")
    for table in ("assets", "lm_devices", "external_assets", "vuln_findings", "identity_entities", "security_alerts"):
        try:
            as_guest(f"SELECT 1 FROM {table} LIMIT 1")
            check(False, f"guest role can't read {table}")
        except Exception as e:
            check("permission denied" in str(e), f"guest role can't read {table}")
    runs = as_guest("SELECT DISTINCT collector FROM collector_runs")
    check(runs == [("cve_watch",)], f"guest sees only cve_watch's own run history: {runs}")
    cur.execute("DROP SCHEMA guest CASCADE")
    cur.execute("DROP ROLE e2e_guest")
    conn.commit()

    print(f"\n{'ALL PASSED' if not failures else f'{len(failures)} FAILURE(S)'}")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
