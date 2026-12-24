# SecOps Dashboard

Pulls security data from the tools we actually run, maps every record to a **site**, and stores it in PostgreSQL for Grafana (and Power BI) dashboards that filter per site.

What it is and what it enables: [knowledge-base/overview.md](knowledge-base/overview.md). What it's for, who uses which output and how to read the numbers: [knowledge-base/ops-guide.md](knowledge-base/ops-guide.md). This readme covers setup and internals.

| Feed | Collector | What it gives the dashboards |
|---|---|---|
| CrowdStrike Falcon hosts + Exposure Management unmanaged assets | `falcon_hosts` | Sensor coverage, stale/RFM sensors, unmanaged devices per site |
| Falcon Exposure Management / Spotlight vulnerabilities | `falcon_spotlight` | Endpoint vulns → SLA, KEV, EPSS, MTTR, worst devices, top fixes |
| Falcon alerts (endpoint, identity, …) | `falcon_alerts` | Detections, open/unassigned, time to close |
| Falcon Identity Protection | `falcon_identity` | High-risk / stale / weak-password accounts, remediation list |
| Falcon patch status + server insights (Spotlight installed patches, Discover) | `falcon_patches` | Last confirmed patch, pending patches, reboot required per host; disk / CPU / memory / roles for servers |
| Falcon removable media (NG-SIEM search + on-demand scans) | `falcon_usb` | Files written to USB per person/PC/drive by category, USB-insertion scans and the malware they find |
| Hadrian Atlas | `hadrian` | External attack surface: internet assets + external risks (same SLA/KEV treatment as endpoint vulns) |
| Check Point Harmony Email & Collaboration | `checkpoint_hec` | Phishing / malware / DLP events per recipient site |
| Check Point HEC mail-flow counts | `checkpoint_hec_flow` | Inbound and internal mail per site per day, and what the Microsoft and Check Point layers did with it (inbox, junk, quarantine, restores) |
| Firewall / load balancer management (FortiManager; F5 and Cisco FMC placeholders) | `published_services` | What the edge publishes to the internet (VIP / NAT -> internal address, rule, allowed sources), matched to servers: the strongest exposure evidence for the CVE watch, and Falcon `Exposure-` tags |
| NetScaler (ADC) NITRO API, read-only | `front_ends` | What each load balancer the firewall publishes to forwards to: virtual servers, backends and their state, so NAT rule health follows a rule through to the real servers |
| (derived: firewall, load balancer, Hadrian, Falcon Discover) | `asset_exposure` | How exposed each managed host is (Public / Possibly public / Internal, and published by a firewall rule directly or through a load balancer), by the CVE watch's rules: the Exposure filter on Vulnerability Management, Servers and Server patch compliance |
| Falcon NG-SIEM (network listen / accept events) | `listening_ports` | Which ports the servers the firewall publishes to actually listen on or accept connections on: the port check in NAT rule health |
| Falcon (NG-SIEM process starts, Discover installed applications) + LogicMonitor categories | `server_roles` | What each server does (IIS, SQL Server, Exchange, DC, ...): Falcon evidence first, LogicMonitor filling gaps. Scopes CVE watches by role (`role: IIS`) |
| LogicMonitor | `logicmonitor` | Server inventory, owner team and SCCM patch group/schedule, for patch compliance and the Falcon server tags |
| Microsoft Entra ID (Graph) | `entra` | Risky users, risk detections, MFA registration |
| Azure Log Analytics / Sentinel | `azure_log_analytics` | Sign-in failures, legacy auth, MFA denials, CA blocks (KQL you control) |
| DMARC via parsedmarc → OpenSearch | `dmarc` | Pass/SPF/DKIM alignment per domain, failing senders |
| Spotlight (live, watched CVEs only) + the nightly LogicMonitor, Falcon and Hadrian data | `cve_watch.py` (every 30 min) | **CVE watch**: for an urgent CVE, which servers running the affected service are still vulnerable, and whether each is Public, Possibly public or Internal; Pushover when one is newly Public + Vulnerable |
| CISA KEV, FIRST EPSS, NVD | `kev_sync.py`, `epss_sync.py`, `nvd_enrich.py` | Vendor-neutral exploit context for every CVE |

It grew out of the Tenable-only [tenable-vuln-dashboard](https://github.com/t-d-knight/tenable-vuln-dashboard) and keeps its vulnerability model (SLA, KEV, EPSS, MTTR), but it's a separate product with no Tenable dependency. To reuse an existing tenable-vuln-dashboard database, see [Coming from tenable-vuln-dashboard](#8-coming-from-tenable-vuln-dashboard).

---

## 1. How it fits together

```
 vendor APIs ──► collectors/<feed>.py ──► site_resolver ──► Postgres tables ──► rollup_daily_metrics.py ──► daily_* snapshots
                 (one per feed,            (one site per                          (trend history)                │
                  isolated failures)        record, + why)                                                       ▼
                                                                                           Grafana: 10 dashboards, $site filter
```

* **`collect.py`** runs every enabled collector in order. Each is wrapped on its own: if HEC's API is down, Falcon and DMARC still land. Every run is recorded in `collector_runs`, and the **Data freshness** panel shows any feed that's gone stale — so a dead feed shows up as *stale*, not as a suspiciously quiet week.
* **Vulnerability-shaped data** (Spotlight vulns and Hadrian external risks) goes into the one vendor-agnostic `vuln_findings` table, so SLA, KEV, EPSS, MTTR, the "worst devices" list and "top fixes" apply to both without any per-vendor logic.
* **Everything else** has its own table (`assets`, `security_alerts`, `identity_entities`, `email_events`, `dmarc_daily`, …). Every table carries `site_label`, `site_tag` and `site_matched_by`.
* **Incremental where it's safe**: alerts, HEC events, risk detections and closed vulns pull from the last good run (minus an overlap). Identities, hosts and MFA state are pulled in full every run, because "what's still open" can only be known from a complete pull. Open vulns are full by default too; with `open_pull: incremental` (`falcon_spotlight`) they pull only what changed, plus a weekly full pull that expires anything that vanished -- worth it once the open count makes the full pull run for hours.

## 2. Install

Tested on Fedora Server; any modern distro works.

```bash
sudo dnf install -y python3 python3-pip git postgresql-server postgresql-contrib chromium   # chromium: PDF reports
git clone https://github.com/t-d-knight/secops-dash /opt/secops-dashboard
cd /opt/secops-dashboard
python3 -m venv venv && source venv/bin/activate
pip install -r requirements.txt
```

PostgreSQL:

```bash
sudo postgresql-setup --initdb && sudo systemctl enable --now postgresql
sudo -u postgres psql <<'SQL'
CREATE DATABASE secops_dashboard;
CREATE USER secops_user WITH ENCRYPTED PASSWORD 'ChangeMe123!';
GRANT ALL PRIVILEGES ON DATABASE secops_dashboard TO secops_user;
\c secops_dashboard
GRANT ALL ON SCHEMA public TO secops_user;
-- read-only role for Grafana (don't give Grafana the collector's account)
CREATE USER grafana_reader WITH ENCRYPTED PASSWORD 'ChangeMe456!';
GRANT CONNECT ON DATABASE secops_dashboard TO grafana_reader;
GRANT USAGE ON SCHEMA public TO grafana_reader;
ALTER DEFAULT PRIVILEGES FOR ROLE secops_user IN SCHEMA public GRANT SELECT ON TABLES TO grafana_reader;
SQL
```

Config:

```bash
cp config.yaml.example config.yaml     # sites, which collectors are on, non-secret settings
cp secrets.yaml.example secrets.yaml   # credentials only
chmod 600 secrets.yaml
```

Both are gitignored. Anything in `secrets.yaml` is deep-merged over the same path in `config.yaml` (lists of named items such as Entra tenants merge by `name`), so credentials never need to sit next to settings.

## 3. Site mapping

Each collector describes what it found with whatever signals it has, and `site_resolver.py` turns that into one site. Signal types are tried in `site_resolution.order` and **the first signal type that matches any site wins**:

| Matcher | Matches | Used by |
|---|---|---|
| `falcon_tags` | Falcon sensor/grouping tag (full tag or the part after the last `/`) | hosts, vulns, alerts |
| `falcon_groups` | Falcon host group **name** | hosts, vulns, alerts |
| `ou_contains` | substring of the AD OU / DN | hosts, identities |
| `ad_sites` | AD Sites & Services site (Falcon `site_name`) | hosts |
| `ad_domains` | AD domain (exact, or as a suffix) | hosts, identities, alerts |
| `hostname_regex` | regex on hostname | hosts, external assets |
| `cidrs` | IP in range (include public ranges for Hadrian) | hosts, unmanaged, external assets |
| `email_domains` | email/web domain or subdomain | DMARC, HEC, Entra, identities by UPN, Hadrian web assets |

Unmatched records land in `ungrouped_label`. **Tune it from data, not guesswork:** after the first run, the SecOps Overview's *Site mapping gaps* and *Unmapped examples* panels show how much fell through per feed and which signals those records carried. Add matchers and re-run; hosts re-resolve on every pull. (Sites removed from config disappear from the `$site` picker; historical rows keep their label.)

Falcon hosts are resolved once and the vulns/alerts collectors reuse the answer by agent ID, so a host can't land in two sites depending on which feed you look at.

## 4. Per-feed setup

### CrowdStrike Falcon (US-2)
One API client (Falcon console → Support and resources → API clients and keys) can serve all four Falcon collectors with these scopes:

| Scope | Access | Collector |
|---|---|---|
| Hosts, Host groups | Read | `falcon_hosts` |
| Assets (Discover / Exposure Management) | Read | `falcon_hosts` unmanaged assets, `falcon_patches` server insights — optional; if missing, the rest still loads |
| Vulnerabilities | Read | `falcon_spotlight`; `falcon_patches` installed patches |
| Alerts | Read | `falcon_alerts` |
| Identity Protection Entities | Read | `falcon_identity` |
| Identity Protection GraphQL | **Write** | `falcon_identity` (CrowdStrike's scope name for running GraphQL queries; the collector only reads) |
| NGSIEM | Read + **Write** | `falcon_usb` file writes (starting a search counts as a write; the collector only reads) |
| NGSIEM Lookup Files | Read | `falcon_usb` (names, titles, departments from `falconUserIdentityContext.csv`) |
| On-demand scans (ODS) | Read | `falcon_usb` USB-insertion scans |

The Identity Protection query lives in `collectors/queries/identity_entities.graphql`. Add fields from the GraphQL explorer in the Falcon console without touching Python.

Removable media (`falcon_usb`): there is no REST endpoint for the console's "Files written to USB" view; it's a search over the sensor's file-write events, so the collector runs the same search through the NG-SIEM API (`collectors/queries/usb_file_writes.cql`; paste it into Advanced Event Search to check it). Writes are rolled up per day, PC, person, drive, top folder and file category (`usb_categories.py`), with Office temp files dropped, so copying a whole program onto a stick is one row rather than hundreds. If the API client can't search yet, `mode: csv` loads console CSV exports of the query instead. USB-insertion scans come from the ODS API (`initiated_from: auto_usb`), and their detections are ordinary Falcon alerts linked by `scan_id`.

Suppressed Spotlight vulns (accepted risk, compensating control, false positive) are kept as `SUPPRESSED`: visible, but out of open counts and SLA. Vulns that disappear from the open pull without closing (host aged out) become `EXPIRED`, never `FIXED`, so they can't flatter MTTR.

### Hadrian Atlas ⚠️ confirm the API before enabling
Hadrian's API reference sits behind the customer login, so **paths, pagination style and field names are entirely config-driven** and the defaults in `config.yaml.example` are placeholders. Open the API docs in the Hadrian console and fill in `collectors.hadrian.assets` / `.risks` (`path`, `items_key`, `pagination`, `fields`). `fields` values are dotted paths into each record (`asset.id`). If the API takes a while to sort out, set `mode: csv` and point `csv.assets_path` / `csv.risks_path` at exported CSVs; the same field map is applied to column names.

External risks go into `vuln_findings` with `source='hadrian'`, `asset_type='internet'`, so KEV/SLA/MTTR work for them out of the box. Since we're on passive discovery for now, expect few validated risks until active scanning starts.

### Check Point Harmony Email & Collaboration
Infinity Portal → Global Settings → API Keys → New, service **Email & Collaboration**. Put Client ID / Secret Key in `secrets.yaml` (`collectors.checkpoint_hec.client_id` / `access_key`). Set `gateway` to the **Authentication URL shown when the key is created**. It's region-specific, and the global default in the example may not be ours. Site comes from the recipient address domain(s) found in each event.

### Microsoft Entra ID
App registration per tenant, **application** permissions, admin-consented:

| Feed | Permission | Licence |
|---|---|---|
| `risky_users` | `IdentityRiskyUser.Read.All` | Entra ID P2 |
| `risk_detections` | `IdentityRiskEvent.Read.All` | Entra ID P2 |
| `mfa_registration` | `AuditLog.Read.All` | Entra ID P1+ |
| `signins` (opt-in) | `AuditLog.Read.All` | Entra ID P1+ |

Feeds are independent: a 403 on one (e.g. no P2) is recorded and the rest still run; the run is marked `partial` and the morning notice names the failed feed. Drop unlicensed feeds from `feeds:` to stop the noise. `python3 tools/entra_probe.py --config config.yaml` shows which permissions the token actually carries and what each feed's query returns, without writing anything.

`signins` is the no-cost alternative to Log Analytics: it reads interactive sign-ins from Graph and stores only daily counts per site (success/failure, legacy auth, MFA denials, risky sign-ins, CA blocks) in `azure_log_metrics`, so the same sign-in panels fill. Use it *or* `azure_log_analytics`, not both. Each night recomputes the last `signins_days` (2); the first run (or `--full`) backfills `signins_backfill_days` (7, at most 30, which is all Graph keeps). Without P2, risky sign-ins stay empty.

### Azure Log Analytics / Sentinel (optional)
Grant the same app **Log Analytics Reader** on each workspace. Each query in `collectors.azure_log_analytics.queries` aggregates *server-side* in KQL and must return `day`, `key`, `dimension`, `value`. `key_type` tells the resolver what `key` is (`upn`, `email_domain`, `ip`, `hostname`, `ad_domain`). The shipped queries cover sign-in success/failure, legacy auth, MFA denials, risky sign-ins and CA blocks. Add more by adding YAML; no code needed. The whole lookback window is recomputed each run, so late-arriving logs are counted.

### DMARC (parsedmarc on cyber-dmarc)
Create a read-only OpenSearch user with `read` on `dmarc_aggregate*`. Point `opensearch_url` at the cluster; use `ca_file` for the cluster CA rather than `verify_tls: false`. parsedmarc maps `header_from` and friends as `text` (not aggregatable), so the collector scrolls raw aggregate records for the window and aggregates them itself. That's a few thousand rows a day, so it's cheap. The window (default 10 days) is recomputed each run because reporters send late.

### LogicMonitor (server inventory + SCCM patch schedule)
An LMv1 API token (access ID + key) on a user whose role can view devices; `company` is the portal name in `https://<company>.logicmonitor.com`. The collector pulls every device into `lm_devices`: hostname, IPs, OS, the SCCM update group (tier and subgroup parsed from its name) and that group's current deployment start and deadline, which the SCCM sync writes into custom properties. Only properties listed in `keep_properties` are stored, and credential-like ones never are. The `lm_device_patch` view joins each device to its Falcon host by short hostname. The SCCM times carry no zone; set `patch_timezone`.

### Falcon server tags from LogicMonitor (`tools/falcon_tag_sync.py`)
The one tool that writes to a vendor (AGENTS.md rule 4). On Falcon servers it keeps `FalconGroupingTags/Patch-*` (SCCM tier/group, or `Patch-None`) and `FalconGroupingTags/Team-*` (LogicMonitor's team property) in step with `lm_devices`, and touches no other tag. It needs its own API client with **Hosts: Write** (`falcon_tag_sync:` in secrets.yaml). Each run sends only the difference from the tags hosts carry now (as of the last `falcon_hosts` run).
```
venv/bin/python3 tools/falcon_tag_sync.py --config config.yaml                      # plan -> reports/falcon-tag-plan.csv
venv/bin/python3 tools/falcon_tag_sync.py --config config.yaml --apply --host SRV01  # pilot on one server
venv/bin/python3 tools/falcon_tag_sync.py --config config.yaml --apply --max-changes 800  # first full run
```
Afterwards the commented line in `crontab.example` runs it daily, refusing and alerting if more than `max_changes` hosts would change.

With `falcon_tag_sync.exposure_tags: true` it also keeps one `FalconGroupingTags/Exposure-*` tag per server for the broadest source scope the firewall publishes it to: `Exposure-Unrestricted` (any source), `Exposure-Geo` (country objects), `Exposure-Broad` (cloud / SaaS provider ranges, large or unclassified sources) or `Exposure-Strict` (named hosts / small subnets), from `published_services` alone, for building Falcon host groups. A service published only from a WAN interface (or `any`) whose external address the external scan doesn't see is `Exposure-WAN` instead: reachable across the WAN, not counted as internet-facing. Any internet-facing service outranks it. It refuses to touch them unless the last `published_services` run was complete and recent, so a bad firewall pull can't strip the tags.

With `falcon_tag_sync.risk_tags: true` it keeps `Risk-Unsupported` (OS past end of support), `Risk-KEV` (an open Spotlight finding on CISA's Known Exploited list) and `Risk-NoPatch90` (no confirmed patch in `risk_nopatch_days`) on servers. With `falcon_tag_sync.role_tags: [IIS, SQL, ...]` it keeps a `Role-<Name>` tag for each listed role the `server_roles` collector finds on a server (several per server); only the listed `Role-` values are ever added or removed. Each refuses to run if the feeds it rests on failed or are stale, rather than strip tags.

#### Host groups for the tags (`tools/falcon_group_sync.py`)
Makes a Falcon dynamic host group for each managed tag value (`falcon_group_sync.tag_prefixes`, default `Exposure-` and `Role-`), named `Auto <tag>`, whose assignment rule is "carries that tag", plus any `combos` (hosts carrying every listed tag, e.g. `Role-IIS` and `Exposure-Unrestricted`). Point prevention / response policies at those groups once; tagged servers then move in and out on their own. It only creates and updates groups it made (marked `[secops-dash]` in the description), never deletes one (a managed group that's no longer needed is listed in the plan) and never assigns policies.
```
venv/bin/python3 tools/falcon_group_sync.py --config config.yaml --rules   # existing tag rules: check the syntax first
venv/bin/python3 tools/falcon_group_sync.py --config config.yaml           # plan -> reports/falcon-group-plan.csv
venv/bin/python3 tools/falcon_group_sync.py --config config.yaml --apply
```

### Published services (`published_services`)
Reads what the edge publishes from its management plane, read-only. FortiManager: enabled ACCEPT policies from internet-facing interfaces whose destination is a VIP (or VIP group), one row per internal address and port, with the policy, VIP and allowed sources. Needs a **read-only** API admin whose trusted hosts are just this server. Check a source before enabling it: `venv/bin/python3 tools/published_probe.py --config config.yaml` (counts only). F5 BIG-IP and Cisco FMC adapters are placeholders: `collectors/published/` documents what each would read.

NAT rule health (Published Services & NAT dashboard): view `published_checks` says, at read time, whether each published service's internal address still belongs to something alive (Falcon in 7 days or LogicMonitor up; otherwise stale, retired or unknown) and flags conflicting NAT (two VIPs on one external address and port to different servers) and whole-host publishing (no port forward, policy service ALL). VIPs no enabled ACCEPT policy uses (none, disabled only, deny only) go to `published_unused` as cleanup candidates. Port check: each rule's ports (the VIP's mapped port, else the policy's services resolved through FortiManager's service objects) against what `listening_ports` saw the Falcon server listen on or accept; "Port not seen" becomes an issue once there are 30 days of listen history, since a listener is only logged when its service starts. Rules pointing into a load balancer / reverse proxy show as "Front end": listed under `collectors.published_services.front_ends` (not followed), or read by the `front_ends` collector (NetScaler), which follows them to the backends and flags a port the load balancer doesn't serve, a virtual server that's down, and one with no backend up. Proxy and global policies aren't read, so check one of those before deleting.

## 5. Running

```bash
./bootstrap.sh                          # first run: KEV/EPSS, all collectors (--full), NVD, rollups, preflight
./bootstrap.sh falcon_hosts,falcon_spotlight   # bring feeds online one at a time

python3 collect.py --config config.yaml --list            # what's enabled
python3 collect.py --config config.yaml --only entra      # one feed (even if disabled)
python3 collect.py --config config.yaml --full            # ignore incremental watermarks
python3 rollup_daily_metrics.py --config config.yaml [--dry-run]
```

Schedule: install `crontab.example` as the service account (paths assume `/opt/secops-dashboard`):

```bash
sed "s#/opt/secops-dashboard#$PWD#g" crontab.example | crontab -
```

| When | Job | Log |
|---|---|---|
| 01:00 daily | `run_collector.sh`: KEV/EPSS, all enabled collectors, NVD backfill, rollups | `logs/collector.log` |
| 03:30 Mondays | Weekly exec reports, region + every site (HTML + PDF) | `logs/report.log` |
| 03:30, 1 Jan/Apr/Jul/Oct | Quarterly exec reports | `logs/report.log` |
| 03:45 Mondays | `server_report.py`: Servers report (PDF + Excel, whole region) for the infrastructure, applications and database teams -> `Servers/Weekly/`, plus a copy per owner team (Falcon `Team-` tag) and one for unowned servers -> `Servers/Owners/<Team>/` | `logs/report.log` |
| 04:30, 1st of the month | `impact_report.py`: programme impact report (PDF) -> `Impact/Monthly/`; also run on demand | `logs/report.log` |
| 04:00, 1st of the month | Monthly action packs (Excel) | `logs/report.log` |
| 04:15, 1st of the month | `scorecard.py`: monthly security scorecards (PDF) next to the action packs | `logs/report.log` |
| 07:30 daily | `publish.py`: anything new to the file share | `logs/publish.log` |
| 13:00 Mondays | `publish.py` again: a slow Monday night can let the 07:30 run take the lock before the weekly reports; no-op when nothing is new | `logs/publish.log` |
| 09:00 daily | `backup.sh`: `pg_dump`, last 7 days kept in `backups/`; with `backup.offsite` enabled, also copied to an SMB share (`backup_offsite.py`, `keep_days` there) | `logs/backup.log` |
| 10:00 daily | `run_collector.sh --catch-up`: finishes any stage the night run didn't (power loss, reboot, Postgres restart) and re-pulls collectors that failed, but never a full Spotlight pull (it would hold the lock past the reports' wait); silent no-op otherwise | `logs/collector.log` |
| Every 30 min | `cve_watch.py` (config `cve_watch:`, the watches in `cve_watches.yaml`: check edits with `cve_watch.py --check`): live patch status and exposure of the servers an urgent CVE affects. Not on the collector lock: it only writes its own tables, so it keeps running through the nightly pull | `logs/cve_watch.log` |
| 10:00 Sundays | `maintenance.sh`: retention pruning, `VACUUM`, log rotation, deploy `*.bak-YYYYMMDD` copies over 14 days | `logs/maintenance.log` |

Everything after the collection waits on its lock (`flock -w`) instead of starting at a fixed time, so a long collection never leaves a later job working on half-collected data. The collector itself skips the night if the lock is still held at 01:00, so nothing heavy is scheduled before it.

`backup.sh` and `maintenance.sh` call `pg_dump`/`psql` and need password-free auth as the database user -- a `~/.pgpass` (mode 600) for the service account:

```
127.0.0.1:5432:secops_dashboard:secops_user:<password>
```

Backups land on the same disk as the database; copy `backups/` off the box (VM backup, NAS) for real recovery.

`run_collector.sh` takes a lock (no overlapping runs), runs everything even if a feed fails, and exits non-zero if anything did. For more frequent alert/email updates, add a second cron line that runs `collect.py --only falcon_alerts,checkpoint_hec` hourly. Those collectors are incremental.

To check what's deployed, run `git log -1 --oneline` in the app dir and compare it with `origin/main`. `./deploy.sh` pulls `origin/main`, backs up any locally edited tracked files, applies schema changes, pushes changed dashboards to Grafana and runs the checks. `./deploy.sh --check` only runs the checks. It refuses to run while the collector lock is held.

### Notifications

`notify.py` sends Pushover messages when something needs a look, and nothing when all is well. Turn it on with `notify.enabled: true` in `config.yaml`; the Pushover `app_token` and `user_key` go in `secrets.yaml`. It alerts on:

* a collector that failed, or a feed with no successful run in `notify.stale_hours` (36);
* an event feed (DMARC, email, alerts, USB, Log Analytics) that runs but has stored nothing new in `notify.quiet_days` (3), which usually means the source has stopped sending (per feed: `collectors.<name>.quiet_days`, 0 = off);
* a nightly run that exited non-zero or ran longer than `notify.max_run_hours`, or a disk over `notify.disk_warn_pct`;
* a failed report, backup or maintenance job (each crontab line ends in `|| notify.py send ...`);
* publishing: a low-priority note when reports go out, high priority when publishing fails;
* a nightly identity digest of new Falcon Identity Protection detections and OverWatch alerts, because those can live in a console nobody watches.

`notify.healthcheck_url` (optional) pings a dead-man's-switch service at the start and end of each run, so a box that's off or hung, and can't report itself, still gets noticed. Test it with `python3 notify.py --config config.yaml send --title Test --message Hello`. Every alert goes to the one Pushover user key.

## 6. Grafana

Install Grafana OSS (PostgreSQL datasource is built in):

```bash
sudo tee /etc/yum.repos.d/grafana.repo <<'EOF'
[grafana]
name=grafana
baseurl=https://rpm.grafana.com
repo_gpgcheck=1
enabled=1
gpgcheck=1
gpgkey=https://rpm.grafana.com/gpg.key
sslverify=1
sslcacert=/etc/pki/tls/certs/ca-bundle.crt
EOF
sudo dnf install -y grafana && sudo systemctl enable --now grafana-server
```

1. `python3 grafana/preflight_check.py --config config.yaml`: fix any `[FAIL]` (it also checks every enabled feed has succeeded).
2. Connections → Data sources → PostgreSQL → the `secops_dashboard` DB as **`grafana_reader`**.
3. Dashboards → Import each file, selecting that datasource for `DS_POSTGRESQL`:

| File | Dashboard |
|---|---|
| `grafana/secops-overview.json` | **SecOps Overview**: site scorecard across every feed, trends, data freshness, site-mapping gaps |
| `grafana/vuln-dashboard.json` | **Vulnerability Management**: SLA, KEV, EPSS, worst devices, top fixes, MTTR (endpoint + external) |
| `grafana/secops-endpoint.json` | **Endpoint**: sensor coverage, alerts, removable media (USB writes, scans, blocks) |
| `grafana/secops-identity.json` | **Identity**: Identity Protection remediation list, Entra risk/MFA, sign-in activity |
| `grafana/secops-email.json` | **Email**: HEC threats, DMARC alignment and failing senders |
| `grafana/secops-external.json` | **External exposure**: Hadrian assets and risks |
| `grafana/secops-endpoint-identity.json`, `grafana/secops-email-external.json` | Pages left at the split dashboards' old uids, linking to the new ones (push never deletes). Delete them in Grafana once nobody lands there |
| `grafana/secops-published-nat.json` | **Published Services & NAT** (for the network team): what needs doing about each published service (one action each: dead target, load balancer with nothing serving, conflicting or whole-host NAT, scope to review, unused VIP), what's published per server and per service, load balancers; every count opens the services behind it |
| `grafana/secops-attack-surface.json` | **Attack surface**: published services by scope, unused VIPs, external assets and risks, now and their change over 7 / 30 days (rebuilt from first / last seen, view `attack_surface_items`); what was reduced and what grew in the range, including rules narrowed / widened and hosts made less / more exposed (`attack_surface_changes`, logged by the published_services and asset_exposure collectors as they overwrite); exposed hosts needing work; every count opens the items behind it. The same counts feed the Programme impact scorecard and trend (impact.py; past days: `impact.py --backfill-attack-surface`) |
| `grafana/secops-servers.json` | **Servers**: days since last confirmed patch, reboot pending, uptime, patch level by build, per-server risk, top missing fixes, applications/database products, disk and load, domain controllers |
| `grafana/secops-patch-compliance.json` | **Server patch compliance**: servers against their SCCM patch schedule (from LogicMonitor), per team: on track, overdue past deadline, missed cycles, patch groups, schedule gaps, top missing fixes on servers not on track |
| `grafana/secops-impact.json` | **Programme impact**: Day 0 vs now scorecard, trends, Patch Tuesday remediation cohorts (coloured against the targets in `impact_spec.COHORT_TARGETS`), the hosts still holding each cohort's findings at day 60, action log |
| `grafana/secops-worklist.json` | **Cyber Team Worklist**: feed health, vulnerability-assessment coverage, stale/unmanaged endpoints, Hadrian triage queues, identity site-mapping gaps, DMARC |
| `grafana/secops-cve-watch.json` | **CVE watch**: per urgent CVE (`$watch`), every server running the affected service with its patch status, exposure tier, the external names tied to it and why; progress over time; what Falcon assesses per CVE. Refreshes every 5 minutes. Can be shared without sign-in through the Guest org (section 9) |
| `grafana/secops-preview.json` | **SecOps preview: new visuals**: trial panels (feed health as a status grid, patch status by team, opened vs fixed per week, annotated trend) before they move into the main dashboards. Not for decisions |

All of them share the `$site` variable and link to each other, carrying the site selection and time range. Severity is red → orange → amber → yellow everywhere and never green; green only ever means a good number.

The `secops-*` dashboards are generated by `grafana/build_dashboards.py`. Edit panels there and re-run it, rather than hand-editing the JSON. To update the live copies after that, `python3 grafana/push_dashboards.py --config config.yaml [name ...]` overwrites them through the API (needs `grafana.api_token` in secrets.yaml: a service account token with the Editor role).

## 7. Reports

Generated on the server by cron (`crontab.example`, see Running) into `reports/` (gitignored: real site names, counts and account names).

| Script | Schedule | Output |
|---|---|---|
| `exec_report.py --period week --all-sites` | Mondays 03:30 | `reports/week-YYYY-Www/`: six-page exec report (HTML + A4 PDF) for the region and every site (endpoint vulns, external attack surface, email, alerts & identity, removable media), with trend lines |
| `exec_report.py --period quarter --all-sites` | 1 Jan/Apr/Jul/Oct 03:30 | `reports/quarter-YYYY-Qn/`: same, for the last calendar quarter |
| `action_pack.py` | 1st of the month 04:00 | `reports/monthly-YYYY-MM/`: Excel action lists per site (stale accounts, weak/compromised and duplicate passwords, no MFA, sensors not reporting, external risks) |
| `scorecard.py` | 1st of the month 04:15 | `reports/monthly-YYYY-MM/`: one-page scorecard per site (region adds a by-site table) -- nine measures, start vs end of last month, direction only (no targets yet) |
| `publish.py` | Daily 07:30 (after the reports) | Copies new weekly/quarterly/monthly sets to a file share as `<Site>/<Weekly|Quarterly|Monthly>/<period> <Site> <Security Report|Action Pack|Security Scorecard>.<pdf|xlsx>` -- e.g. a NAS that syncs into SharePoint |

**PDF:** each exec report is also printed to an A4 PDF with headless Chromium (`dnf install chromium`; `reporting.pdf`, `reporting.chromium_path`). The preflight check renders a test page to confirm it works.

**Publishing:** set `publish.enabled: true` and the share in `config.yaml` (`method: smb` talks SMB2/3 directly via `smbprotocol` -- no mount, no root; `method: local` copies to a mounted path). Credentials go in `secrets.yaml` (`publish.smb.username` / `password`) or the `SECOPS_SMB_USERNAME` / `SECOPS_SMB_PASSWORD` environment variables. Test with `python3 publish.py --check` (write access) and `--dry-run` (what would be copied). `publish.formats` (default `pdf`, `xlsx`) picks what's sent -- SharePoint previews PDFs but downloads HTML. Already-published files are tracked by content hash in `logs/publish-manifest.json`, so a share that was unreachable catches up on the next run.

Exec reports mask email addresses; action packs don't (services need the account names), so distribute those per site, to that site's contacts only. Both scripts take `--site <label>` for a single site; `exec_report.py --since/--until` does an arbitrary period. Trend comparisons need daily snapshots, so they depend on the nightly collector actually running.

## 8. Coming from tenable-vuln-dashboard

A fresh database is the simplest start. To keep the old trend history instead, point `database.name` at the existing `tenable_trends` DB: `db_schema.ensure_schema()` upgrades it in place (additive: new columns, tables and rebuilt views). Then clear out the Tenable current-state data, which nothing refreshes any more:

```bash
python3 tools/retire_tenable.py --config config.yaml            # dry run: shows what goes
python3 tools/retire_tenable.py --config config.yaml --confirm  # removes source='tenable' findings, plugin catalog, asset_inventory schema
```

All `daily_*` history is kept, so trend lines show an honest step at cutover. Differences worth knowing:

* **`sites:`** keeps the old `key`/`label` shape. Add a `match:` block per site; a bare `key` still matches a Falcon tag of that value as a fallback.
* **`patch_impact_summary`** groups by remediation (one Falcon remediation action, e.g. a single Chrome update covering many CVEs) instead of Tenable plugin ID. Same columns, plus `fix_key`, `affected_sites`.
* **`dim_site`** comes from config (the `sites` table), so sites with no data yet still appear in the picker.
* **`cvss.is_remote_no_auth`** no longer treats a missing exploitability field as "exploit available". The old repo has that bug; it only stayed hidden because Tenable always sent the field.
* **Power BI:** `daily_site_metrics`, `daily_sla_metrics`, `daily_product_metrics` and the views keep their names and columns; the asset page that compared `cs_assets_raw` with `tn_assets_raw` should point at `assets` instead.

## 9. Grafana access beyond the cyber team

Sites get **reports, not Grafana**. Grafana OSS can't filter rows per user: any viewer can send arbitrary SQL to the data source, and a locked dashboard variable can be edited out of the URL.

Remediation teams (infrastructure, applications, database) can get a separate **Remediation** Grafana org with the Servers, Server patch compliance and Vulnerability Management dashboards. Its data source logs in as a Postgres role that can only read a `remediation` schema of views (no identity, USB, email, alerts or managed workstations). That schema is maintained by `remediation_access.py` once `grafana.remediation_role` is set. Entra SSO and the rollout steps are in [knowledge-base/grafana-access.md](knowledge-base/grafana-access.md).

The **CVE watch** dashboard can also be opened **without signing in**, through an anonymous **Guest** org whose data source logs in as a Postgres role that can read only the `guest` schema: the `cve_watch_*` tables, the site list and the watch's own run history. Set `grafana.guest_role` to turn it on. The steps, and what guests can and can't see, are in the same doc.

## 10. Testing

Keeping the repo shareable: see [CONTRIBUTING.md](CONTRIBUTING.md) -- placeholders for anything organisation-specific, and a pre-commit check (`git config core.hooksPath .githooks`) that blocks real identifiers taken from your local config. Rules for AI coding agents working in the repo: [AGENTS.md](AGENTS.md). Who's working on what, and what they found: [robots_fighting.md](robots_fighting.md).

`tests/run_e2e.py` runs every collector against an in-process mock of each vendor API (multi-page pagination included), into a throwaway Postgres DB. It then runs the rollups and **executes every SQL query in every dashboard JSON**:

```bash
PGHOST=127.0.0.1 PGUSER=postgres python3 tests/run_e2e.py
```

It needs a Postgres where it can `DROP`/`CREATE` a database called `secops_e2e`. Run it after changing a collector, the schema or a dashboard.

## 11. Hit-by-a-bus notes

* `config.yaml`: sites, matchers, which feeds are on, retention. `secrets.yaml`: credentials. Neither is in git.
* Shared modules: `config.py`, `db.py`, `db_schema.py` (all DDL + views), `http_client.py` (timeouts/retries), `site_resolver.py`, `findings_store.py` (vuln upsert), `cvss.py`, `product_classify.py` + `product_groups.yaml`.
* Adding a feed: write `collectors/<name>.py` with `NAME` and `run(ctx)`, register it in `collectors/__init__.py`, add its tables to `db_schema.py` (with site columns), add a config block, add a mock to `tests/mock_vendors.py`. Vulnerability-shaped data should go through `FindingsWriter` instead of a new table.
* A feed looks wrong? Check the Data freshness panel, then `SELECT * FROM collector_runs WHERE collector='…' ORDER BY started_at DESC LIMIT 5;`. Each run stores its stats and full error.
* Dependencies: Python 3.9+, `requests`, `pyyaml`, `psycopg2-binary`, PostgreSQL 13+ (15+ for the RLS phase).
