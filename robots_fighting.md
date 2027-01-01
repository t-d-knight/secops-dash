# robots_fighting.md

This is the coordination file for everyone changing this repo or the live install, people and AI agents
alike. Read it before you start and before you push or deploy. If you disagree with a change someone else
made, **write it here instead of silently reverting it**.

The standing rules are in [AGENTS.md](AGENTS.md) and [CONTRIBUTING.md](CONTRIBUTING.md). This file is for
who is doing what right now, and what they found.

> **This file is committed.** Keep it generic like the rest of the repo: placeholders, no real hostnames,
> accounts, sites or production figures (the pre-commit check scans it). Real-world context belongs in
> your untracked `NEXT-STEPS.local.md`.

## Before you push
1. `git fetch origin` and compare `main` with your `HEAD`. If `main` has moved, rebase or merge, then
   rerun the checks below before pushing.
2. Never force-push `main`. Don't delete or rewrite someone else's branch.
3. One concern per commit, and the message says which areas from the table below it touches.
4. `tools/check_identifiers.py` is clean. Run `tests/run_e2e.py` for collectors, rollups, reports or
   dashboard queries.
5. **If your change moves report numbers** (rollups, report queries, measure definitions, classification):
   run `tests/demo_samples.py` before and after **on the same day**, and paste the figures that changed
   into the log. The demo data uses a fixed seed but dates relative to today, so runs on different days
   can't be compared.
6. Every new threshold or number in a report or measure is labelled **policy** (and who set it) or
   **assumed** (and why). Record it in `config.yaml.example` or the ops guide's "Reading the numbers"
   section.

## Before you deploy or touch the live install
- Claim the **Live install** row below first. One person or agent deploys at a time.
- Diff the server copy against yours before replacing anything, and keep the dated `.bak`. If the server
  has changes that aren't in git, stop and record them here. Don't overwrite them.
- Don't deploy or run anything heavy while the nightly collector holds `logs/.collector.lock`.
- Afterwards, log what was deployed (commit hash) and what you checked.

## Who's working on what
Claim the area you're editing. Add yourself, a date and a note, and remove your row when you're done.
A claim older than 14 days with no log entry can be taken over, but say so in the log first.

| Area (files) | Claimed by | Since | Notes |
|---|---|---|---|
| Live install: deploys, server config, crontab, Grafana pushes | unclaimed | | |
| Schema (`db_schema.py`) | unclaimed | | Every collector and report depends on it |
| Rollups (`rollup_daily_metrics.py`, `impact.py`) | unclaimed | | Changes move every trend line |
| Weekly report (`exec_report.py`) | unclaimed | | Large file; reporting review in CONTRIBUTING "Writing reports" |
| Scorecard / impact / servers report / action pack | unclaimed | | |
| Report comparison samples and review note | unclaimed | | |
| Grafana dashboards (`grafana/`) | unclaimed | | |
| Collectors (`collectors/<name>.py`, one row each when claimed) | unclaimed | | |
| Falcon tag sync (`tools/falcon_tag_sync.py`), the only vendor writer | unclaimed | | Changes need the owner's say-so (AGENTS.md rule 4) |
| Migration scripts (branch `migration-scripts`) | unclaimed | | Two commits not on `main` yet |

## State of the repo when this file was written
- 2026-11-11: local and remote `main` identical at `c26f43d`. Branch `migration-scripts` is two commits
  ahead of its base and not merged.

## Log (newest first; add yours at the top)
Each entry heading is `### YYYY-MM-DD, <who> for <whom>: <what>`. In the entry:
- **Status:** local / pushed / deployed (with the commit). Say "local" plainly if it isn't pushed.
- **Changed:** what moved and which areas it touched.
- **Verified:** the checks you ran and what they showed.
- **Not verified / open:** what you didn't check, what's still wrong, and what you suspect but haven't
  proved. Don't claim an improvement the evidence doesn't show.

Keep entries short and link to the commit for detail. When the log passes about 300 lines, move entries
older than a month to `docs/robots_fighting-archive.md`.

### 2026-12-30, Claude for TK: devices behind a fix moved to their own page
- **Status:** deployed (owner, confirmed 2027-01-01): the fix drill-down now lists the devices. Dashboards only (new dashboard `vuln-fix-devices`, nav=False).
- **Why:** owner, live: clicking a fix's Findings / Devices in "Fixes behind a number" showed nothing. Likely
  cause (not confirmed live): that link swapped one full-screen panel (viewPanel) for another on the same
  dashboard, which Grafana doesn't reliably refresh; the first level, opened from the normal view, works.
- **Changed:** the fix links now open **Devices needing a fix** (`vuln-fix-devices`): a header row (fix, product,
  severity, age, devices, findings) and the device list, from dash_vuln_age_fix with the cell, fix and filters
  in the URL. The `dfix` variable and filter left the Vuln page. Added to the remediation org's dashboards.
- **Verified:** e2e ALL PASSED; the fix links are checked to open the new page without viewPanel and carry
  focus / dkey / dfix, and the page's list and header match the fix's Devices and Findings.
- **Not verified / open:** none for the click-through (works live). Root cause (viewPanel swap) inferred, not proved.

### 2026-12-30, Claude for TK: age section: green-to-red colours, fixes behind each count
- **Status:** deployed 2026-12-30 (owner). Rollups (new dash table) and dashboards.
- **Why:** owner, 2026-12-30, after deploying `1e649bd`: age colours green to deep red; the severity x age table's
  drill-down should list the remediations that resolve the most.
- **Changed:** `dash_vuln_age_fix` (per host x fix x severity x band x device type x exposure, fix keyed as
  patch_impact_summary); `dash_vuln_age` is now built from it, so the two always agree. Donut green -> deep red;
  "All severities" row in plain text (it fell back to green). Each table cell now has two links: **Fixes behind a
  number** (fixes ranked by findings closed in that cell, % and running total %, titles from dash_patch_impact)
  and the existing host list; a fix's Findings / Devices open the host list filtered to that fix (new hidden
  variable `dfix`). Row renamed "Hosts and fixes behind a number". Remediation role allow-list updated.
- **Verified:** e2e ALL PASSED. New check: every cell links to both lists, its fixes add up to it with the running
  total ending at 100%, and each of the top fixes' device lists matches its Devices and Findings.
- **Not verified / open:** live: dash_vuln_age_fix row count and build time at full scale (the rollup prints both),
  and how long the fixes list takes for "All severities / Total". Grafana sorts donut slices by size; the
  colours now carry the age order.

### 2026-12-30, Claude for TK: Vulnerability Management: open vulnerabilities by age, device type filter, 7-day trend
- **Status:** deployed 2026-12-30 (owner). Schema (new table), rollups (new dash table + daily snapshot), dashboards.
- **Why:** owner, 2026-12-30: a donut of open vulnerabilities by age (7 / 14 / 30 / 60 / 90+ days) near the top,
  filterable by device type (server / workstation / external), and a table of the raw numbers by severity and age
  with trend direction.
- **Changed:** `vuln_age.py` (bands and device-type rule, shared). Rollup: `dash_vuln_age` (per host x severity x
  band x device type x exposure, straight from vuln_findings) and `daily_vuln_age_metrics` (nightly sum of it,
  also written by `--dashboard-tables-only`). Vuln page: new row "How long they've been open" after the headline
  tiles (donut, severity x age table with Change (7 days) + Trend, change-by-band table), `Device type` variable
  (this row only), cells drill to "Hosts behind a number". The rest of "Where we stand" moved under a new "Over
  time" row (panels unchanged). Both tables added to the remediation role's allow-list. Ops guide row added.
- **Verified:** e2e ALL PASSED. New checks: donut = table total = Open vulnerabilities tile = sum over device
  types; every linked age cell lists what it counts; no history -> "Not enough history yet"; a week-old snapshot
  10% higher -> Falling, change columns negative.
- **Not verified / open:** live, and not seen rendered in Grafana (donut legend, colours, layout). Trend shows "Not
  enough history yet" for 7 nights after deploy (no backfill). Device type rule is assumed (ops guide). Report
  numbers unchanged (dashboard only), so no demo sample run.

### 2026-12-26, Claude for TK: external names that resolve to a load balancer tied to its servers; outbound-only addresses
- **Status:** deployed 2026-12-27 (at `c31cc84`); front_ends and asset_exposure re-run. The new
  `external_names_via_load_balancer` stat is non-zero and the Public tier grew; Gateway virtual servers were read
  with no permission error. Not yet checked: the test service's reason text and its public address showing Traced.
- **Why:** owner, 2026-12-26, testing with a published service: its public name resolves internally to the internal
  ADC's VIP, so the internal-DNS tie (which only matched a server's own address) linked it to nothing, and its
  Hadrian domain asset (no addresses) led nowhere. The address Falcon reports for the host is its outbound one,
  which Hadrian also scans: that read "No rule found" in Our public addresses.
- **Changed:** `cve_watch.dns_through_front_ends()`: a name resolving to a vserver address is also added to the
  servers behind it, through chained load balancers (FE_MAX_HOPS; every vserver on the address, DNS carries no
  port); the reason says "resolves internally to <lb vserver> (<vip:port>), in front of its address <ip>". Used by
  both asset_exposure and cve_watch; stat external_names_via_load_balancer. Open external risks' **Leads to** falls
  back to the server a name is tied to ("(by name)"). public_address_paths: **Outbound only** when nothing
  publishes the address but managed hosts send from it (Falcon external_ip, 7 days), with **Outbound for**; left out
  of the "path not traced" tile.
- **Verified:** e2e ALL PASSED. New checks: the scan's name resolving to a vserver address is tied to the server
  behind it with that reason, stat 1; an address with no rule reads Outbound only exactly while a host sends from it
  (No rule found otherwise), and the tile follows. The by-name Leads to only runs (all dashboard SQL), not asserted.
- **Not verified / open:** live. A name on a shared VIP (several vservers, e.g. content switching by hostname) is
  tied to every server behind it.

### 2026-12-26, Claude for TK: FortiManager external addresses stored as list text ("['x']"): fixed
- **Status:** deployed 2026-12-26 (live at `0055eb1`). Collector fix; takes effect at the next published_services run.
- **Why:** live, 2026-12-26: the NAT page showed External as `['<address>']`, and a query on ext_ip LIKE '<block>.%'
  found nothing. Current FortiManager firmware returns a VIP's extip as a list; the adapter did str() on it, so
  every list-shaped external address was stored as the list's text. Anything matching on the address silently
  failed: seen_externally (so WAN rules Hadrian does see read "WAN only", not internet-facing), the Hadrian coverage
  panel, public_ranges / public_address_paths, cve_watch's external-scan match.
- **Changed:** `_ext_ips()` / `_ext_port()` in collectors/published/fortimanager.py take a string, a list or {range}
  entries; a VIP with several external addresses gives one row each (the first keeps its old key, later ones get
  the address appended, so no history resets). service_key never included the address, so existing rows are
  updated in place.
- **Verified:** e2e ALL PASSED. Mock VIPs vip-web01 / vip-web04 now send extip as a list (live shape); new check:
  stored as the plain address, the external scan matches it, no list-shaped values left.
- **Not verified / open:** live. Expect counts to move after the next run: internet-facing up and WAN only down
  (WAN rules on addresses Hadrian sees), Hadrian coverage and Our public addresses filling in. Mock rows were the
  only test of this shape; tools/published_probe.py doesn't print extip.

### 2026-12-26, Claude for TK: NetScaler Gateway virtual servers collected
- **Status:** deployed 2026-12-26 (live at `0055eb1`). Collector change (front_ends) plus schema (published_checks,
  public_address_paths remade). Needs the read-only NITRO user to be allowed `vpnvserver` (GET).
- **Why:** owner, 2026-12-26: "go ahead with the Gateway vserver support". Rules into a Gateway read "Port not on
  front end" / "Front end down" because vpnvserver wasn't read.
- **Changed:** front_ends reads /nitro/v1/config/vpnvserver: one row per Gateway with an address, vserver_type 'vpn',
  no backend, via "Gateway (ends here)". published_checks: a Gateway that's UP serves the rule (no "No live
  backend"), fe_ends names it, fe_gateway_up; public_address_paths: Traced through an UP Gateway.
- **Verified:** e2e ALL PASSED. Mock gateway (and an address-less one, skipped); new check: a rule into it is served
  while UP, its public address Traced "(Gateway, ends here)"; Gateway DOWN gives Front end down / Nothing live.
- **Not verified / open:** live. ASSUMED vpnvserver carries ipv46 / port / servicetype / curstate like lbvserver.
  Port matching still applies: a rule publishing ports the Gateway's vserver doesn't listen on (e.g. EDT on a
  separate port range) still reads "Port not on front end". GSLB vservers still not read.

### 2026-12-26, Claude for TK: NAT rule health follows chained load balancers to the servers
- **Status:** deployed 2026-12-26 (live at `0055eb1`). Schema change (published_checks and the views on it remade by
  `./deploy.sh`); dashboards Published Services & NAT and External exposure.
- **Why:** owner, 2026-12-26: "go ahead with the NAT page one-hop fix too". A rule into the external ADC was judged
  by the external ADC's own backends, which are mostly the internal ADC's VIPs.
- **Changed:** published_checks follows each rule's virtual servers through any load balancer behind them (port
  matching, up to 4 hops, every hop UP) to the servers at the end: fe_backends / fe_backends_up now count those,
  new fe_ends (names, "(down)", "(load balancer down)") and fe_hops. **No live backend** = no server UP at the end
  of the chain. NAT page: **Behind the load balancer** on To do and Published servers, plus hops on the detail list;
  help says Gateway (VPN) and GSLB virtual servers aren't read.
- **Verified:** e2e ALL PASSED. Changed expectation: a rule into a DOWN vserver now counts 0 of 2 servers up (was
  2 of 2: its backends were up, but nothing passes a down vserver). New check: web-lb's rule ends at the inner ADC's
  server (not its VIP, not the one on another port), 2 hops; "(load balancer down)" while web-lb marks the inner VIP
  down; both count once UP; No live backend when nothing at the end is up.
- **Not verified / open:** live. Gateway (vpnvserver) and GSLB vservers still aren't collected, so rules into them
  read "Port not on front end" / "Front end down" (the live screenshot's nsexternal rows include a 3478 port, typical
  of a Gateway's EDT).

### 2026-12-26, Claude for TK: public address paths follow chained load balancers to the servers
- **Status:** deployed 2026-12-26 (live at `0055eb1`). Schema change (view `public_address_paths` remade by `./deploy.sh`).
- **Why:** owner, 2026-12-26: "is it having trouble with ... the external netscaler pointing to the internet one?"
  Yes: the path view (like published_checks' front end check) stopped at the first load balancer, so "Leads to"
  named the external ADC and "Traced" only meant its backends (the internal ADC's VIPs) answered. Exposure tiering
  (cve_watch.load_published) already followed the chain (owner rule 2026-12-18).
- **Changed:** the view follows a backend that is another virtual server's address on to that one (port matching,
  up to 4 hops, as cve_watch) and lists the servers at the end (**Ends at (servers)**, named from Falcon or
  LogicMonitor; "(down)" = the monitor fails, "(load balancer down)" = a virtual server on the way isn't UP) with
  the hop count. Through a load balancer, **Traced** now needs an end server UP with every hop UP. Open external
  risks' **Leads to** shows the end servers where there are some.
- **Verified:** e2e ALL PASSED. New check: a second ADC's vserver on a backend of the first, with a server behind it:
  the path ends at that server (not the inner vserver's address), 2 hops, Traced; with the first vserver DOWN it
  reads Nothing live behind it, "(load balancer down)".
- **Not verified / open:** live. published_checks (Published Services & NAT page) still judges a front end by its
  own first-hop backends ("No live backend" there means the internal ADC's VIP, not the servers).

### 2026-12-26, Claude for TK: our public ranges: trace every address to what it leads to
- **Status:** deployed 2026-12-26 (live at `808c4f6`; public_ranges loaded, 2 ranges). Schema change (table `public_ranges`, view `public_address_paths`);
  needs `collectors.published_services.public_ranges` in the live config.yaml, then a published_services run.
- **Why:** owner, 2026-12-26: any address in our public ranges is, or was, forwarded to something on premises, and
  the path is found through the NetScaler and/or FortiGate rules.
- **Changed:** config `public_ranges` copied to a table each published_services run (bad entries skipped, logged).
  View `public_address_paths`: every address in the ranges that Hadrian has or had, a rule publishes or did, or the
  NetScaler serves directly, with the path (firewall object:port → target:port, front end backends up, NetScaler
  virtual servers on the address) and a state: Traced / Nothing live behind it / Rule removed / No rule found.
  External exposure: row "Our public addresses" (tile for Hadrian-seen addresses not traced, a count, the table);
  **Leads to** column on Open external risks.
- **Verified:** e2e ALL PASSED. New check: the ranges reach the table (bad entry skipped); every address listed is in
  a range; a Hadrian address with no rule reads No rule found; a Hadrian address with a live rule is Traced and names
  the rule; retiring that rule makes it Rule removed with where it went; the tile counts the table; risks on that
  asset lead to the rule.
- **Not verified / open:** live, and the view's speed at estate scale (published_checks is materialised once per
  query). Only collected firewalls and NetScalers are followed: a path through anything else reads No rule found.
  Hadrian domain assets without resolved services carry no IPs, so they can't be placed in a range.

### 2026-12-26, Claude for TK: Hadrian coverage: published addresses Hadrian doesn't scan
- **Status:** deployed 2026-12-26 (live at `808c4f6`). Dashboard-only (External exposure); no schema change.
- **Why:** owner, 2026-12-26: "flag anything that hasn't actually been mapped in the external risks" (a published
  service missing from Hadrian entirely).
- **Changed:** External exposure gets a row "Is Hadrian seeing everything we publish?": three tiles and a table, one
  row per public external address and port the firewall publishes (published_checks) that Hadrian doesn't cover.
  Statuses: **Not in Hadrian** (internet rule, no current Hadrian asset has the address), **Archived in Hadrian**
  (only an archived or removed Hadrian asset had it; the collector skips archived assets, so they drop off this
  page), **WAN rule, not in Hadrian** (since 2026-12-12 a WAN rule only counts as internet-facing if Hadrian sees
  it, so these were invisible), **Port not seen** (Hadrian has the address, not the published port). Private
  addresses left out; ranges count as covered when any address in them is seen.
- **Verified:** e2e ALL PASSED. New check: the test data's unscanned internet rule reads Not in Hadrian; an archived
  Hadrian asset on that address makes it Archived; removing the port from a covered service's Hadrian asset makes it
  Port not seen; no private addresses; tiles count the table's rows per status.
- **Not verified / open:** live. **Matched on address only**: a service sharing a public address Hadrian already
  sees (several names behind one load balancer address) isn't flagged even if Hadrian doesn't know its name. Hadrian
  domain assets with no resolved service carry no IPs, so their addresses can read as Not in Hadrian. Catching
  missing names needs a list of expected public names (not built).

### 2026-12-25, Claude for TK: backlog by site (Overview drill-down)
- **Status:** deployed 2026-12-26 (live at `692a268`). Dashboard-only (Overview); no schema or rollup change.
- **Why:** owner, 2026-12-25, after the first live look at New vs backlog (most of what's open is backlog, few fixes
  come from it): "go ahead with the backlog by site drill-down", to see which sites are sitting on the old findings.
- **Changed:** new **Backlog by site** panel in Overview's "Behind a number" row. **Backlog open** and **Fixed:
  backlog** in New vs backlog open it for the clicked row's area; each site's backlog opens that site's devices in
  the existing list. Per site: devices, backlog, backlog per device (devices only; not for internet-facing),
  backlog share of open, backlog at start and change, backlog fixes and their share, and the same Shrinking /
  Holding / Growing verdict. Most backlog per device first, Ungrouped last. New vs backlog links now keep the time
  range. Verdict colours shared between the two tables.
- **Verified:** e2e ALL PASSED. New check: for each area, the sites add up to New vs backlog's backlog, backlog at
  start and backlog fixes; each verdict follows its rule; no per-device figure on internet-facing; per device matches
  a direct count; the first sites' backlog lists that many findings on their devices.
- **Not verified / open:** live. Like New vs backlog, start, change and verdict stay empty until there are two
  snapshots in range.

### 2026-12-25, Claude for TK: known-exploited bands and the 5% band recorded as policy
- **Status:** deployed 2026-12-26 (live at `692a268`). Wording only (Overview scorecard hover text); deploy with the next change.
- **Why:** owner, 2026-12-25: "keep the 20/50 bands for known exploited". Owner had already kept the 5% band "for now"
  (2026-12-24). Both were labelled assumed.
- **Changed:** scorecard hover text and code comments say the bands are the owner's. The ops guide's "Reading the
  numbers" table gets rows for the "Are we winning?" verdict, the scorecard's known-exploited %, and new vs backlog
  (30 days = backlog).
- **Verified:** dashboards rebuilt; the only JSON change is the hover text.
- **Not verified / open:** e2e not rerun (no query changed).

### 2026-12-25, Claude for TK: new vs backlog (30 days) on the Overview
- **Status:** deployed 2026-12-25 (live at `b66abc4`; 90-day backfill run 2026-12-25). Schema change (three nullable columns). After `./deploy.sh`, once:
  `venv/bin/python3 rollup_daily_metrics.py --config config.yaml --backfill-days 90` to split past fixes (FIXED
  findings are kept 180 days, so stay under that).
- **Why:** owner, 2026-12-25: we may be keeping up with new findings without ever going back for old ones; track
  new vs backlog on a 30-day line.
- **Changed:** `daily_source_metrics.backlog` / `backlog_ch` (open 30+ days at each nightly snapshot, from deploy
  on) and `daily_vuln_flow_metrics.fixed_backlog` (fixes of findings 30+ days old when fixed; recomputed with the
  flow window, so history comes from the backfill). Overview, under "Are we winning?": "New vs backlog" table per
  area (new open, backlog open, backlog at start and change, fixes new / backlog, backlog share of fixes, verdict
  Shrinking / Holding / Growing on the same 5% band); open counts link to the devices holding them. Trends:
  "Backlog: open 30+ days" and "Fixed per week: new vs backlog". Vuln's "Backlog change" tile renamed "Net change"
  so "backlog" means one thing. Vulnerability Management left alone: the open-count table isn't readable by the
  Remediation org.
- **Verified:** e2e: new + backlog = open now and fixes split adds up to fixed, per area; verdict follows its rule;
  no fix day left unsplit; linked cells match the device lists.
- **Not verified / open:** live. The backlog verdict reads "Not enough history yet" until two nightly snapshots
  after deploy fall in the range; the backlog trend starts at deploy.

### 2026-12-25, Claude for TK: scorecard: known exploited per device; fixed bands on the known-exploited share
- **Status:** deployed 2026-12-25 (live at `b66abc4`). Dashboard-only.
- **Why:** owner, 2026-12-25, after the live look: "Devices past fix deadline %" read 96-100% at every site (by the
  documented deadlines nearly every device has something overdue), and "Devices with known exploited %" sat at
  80-98% with site-against-site colours making 80% look nearly fine.
- **Changed:** past-deadline column replaced by "Known exploited per device" (drill lists the devices with their
  counts); sorted by it. Known-exploited share coloured on fixed bands: red from 50%, orange from 20%, green
  below. **Bands assumed, not policy.**
- **Verified:** e2e passed; per-device cells match their drill lists.
- **Not verified / open:** live.

### 2026-12-25, Claude for TK: e2e sends Grafana's real time-range format; last bare ::date fixed
- **Status:** deployed 2026-12-25 (live at `b66abc4`; Preview dashboard only; tests).
- **Why:** owner, 2026-12-25: "I thought we had the timezones fixed". `dc0c3dd` (2026-12-13) fixed the dashboards'
  range casts, but e2e substituted plain local dates for `${__from:date}` / `${__to:date}`, so it couldn't catch
  the bug coming back, and the Preview "Feed health by night" panel still cast straight to `::date`. Live Postgres
  is Australia/Melbourne (owner), so the rollup and dashboards agree on the date.
- **Changed:** Preview panel casts through timestamptz. e2e substitutes the bounds as Grafana sends them (UTC ISO,
  `...T21:20:00.000Z`), and a static check fails any panel that casts a range bound straight to `::date` (any hour).
- **Verified:** e2e passed at 08:28 AEDT (UTC date a day behind); the check's pattern finds 7 bare casts in the
  pre-`dc0c3dd` Overview and the Preview panel before this fix.
- **Not verified / open:** Preview panel not viewed live.

### 2026-12-25, Claude for TK: e2e takes "today" from the database
- **Status:** pushed to `main`. Tests only; nothing to deploy.
- **Why:** owner, 2026-12-25: four checks failed before 11:00 AEDT. The Postgres container runs in UTC, a day
  behind Python's local date then: the rollup stamps snapshots with the local date while checks queried
  `CURRENT_DATE`, and action outcomes compared a Python date with the database's.
- **Changed:** the e2e database is created in the machine's timezone (TZ, else /etc/localtime), as on the server;
  dates the tests compare with database data come from the database's `current_date` (`DB_TODAY`); the SCCM check
  compares instants, not their printed form. The HEC block marker stays on Python's date (the collector writes it).
- **Verified:** e2e passed at 08:20 AEDT, inside the window where the four checks used to fail.
- **Not verified / open:** assumes the live Postgres runs in the server's local timezone (`SHOW timezone;`). If
  it runs in UTC, the same date gap would affect live dashboards that read `snapshot_date = CURRENT_DATE` between
  midnight and 11:00.

### 2026-12-25, Claude for TK: count how often each finding reopens
- **Status:** deployed 2026-12-25 (live at `b66abc4`). Schema change: `./deploy.sh` runs ensure_schema (two new columns,
  a one-off backfill on Hadrian rows only).
- **Why:** owner, 2026-12-24: find out why Hadrian risks reopen. Internet-facing risks rose while new < fixed, and
  nothing recorded reopens (a reopened row's `last_fixed` is cleared).
- **Changed:** `vuln_findings.times_reopened` and `last_reopened`, kept by FindingsWriter's upsert for every
  source: +1 when a finding goes fixed -> open, or the vendor flips it to Reopened; staying Reopened, or coming
  back from expired / suppressed, doesn't count. A finding first collected as Reopened starts at 1 with no date;
  Hadrian rows already Reopened get 1 at deploy. External exposure: "Reopened (range)" tile (drill lists them
  with their state now), "Times reopened" column on open external risks.
- **Verified:** e2e: a fixed/open/Reopened/expired sequence gives the expected counts and dates; External tiles
  and drills reconcile (7 tiles).
- **Not verified / open:** live. Counts start at deploy, so the tile reads low for the first month. The writer
  only rewrites changed rows, so the extra CASE costs nothing on unchanged Spotlight rows. Four e2e checks
  depend on the hour: before 11:00 AEDT (Python's local date ahead of the DB's UTC date) three date checks
  fail; with PGTZ=Australia/Melbourne they pass but the SCCM timezone check fails. Not caused by this
  change; the tests should take "today" from the database.

### 2026-12-24, Claude for TK: site scorecard sized to each site; "Are we winning?" fixes
- **Status:** deployed 2026-12-25 (live at `b66abc4`). Dashboard-only.
- **Why:** owner, 2026-12-24, after the first live look: a big site gets marked down just for being big. Live
  screenshot also showed the alerts row comparing all open alerts (every severity) against a critical/high tile,
  internet-facing risks growing while new < fixed, and "Past fix deadline" larger than "Device vulns (crit/high)"
  (deadline counted every severity). 5% band stays (owner: keep for now).
- **Changed:** Site scorecard: Devices (sensor seen in 7 days), crit/high vulns per device, % of devices with a
  known-exploited vuln, % of devices past a fix deadline, sensors not reporting % and no security sensor %;
  alerts, accounts, risky users and internet-facing risks stay counts (each is a job); sorted by known-exploited
  share; colours compare sites per column. Drill lists the devices behind each per-device figure (same device set
  as the impact scorecard). "Are we winning?": alerts row is critical/high (`open_crit_high`, matching the tile);
  new "Came back or dropped off" column = change not explained by new, fixed and newly checked devices (reopened
  findings up, retired/expired down), so each row adds up; "Fixed / closed" -> "Fixed"; table tall enough to show
  the accounts row.
- **Verified:** e2e; per-device cells match their drill lists (devices and counts). Demo: the bigger site no
  longer ranks worst by default.
- **Not verified / open:** live. Drill lists stop at 5000 rows, so the device lists on a big site could be cut
  short. Alert closures aren't stored per day for crit/high, so that row shows new only.

### 2026-12-24, Claude for TK: plain-language names on the remaining dashboards
- **Status:** deployed 2026-12-24 (live at `1b1a723`). Dashboard-only.
- **Why:** owner, 2026-12-24: finish the plain-language pass before deploying.
- **Changed:** Attack surface (KEV/Crit -> "Known exploited"/"Critical", "With a known-exploited vulnerability",
  "Out-of-support OS", "Sensor not reporting 7+ days", scope -> "who can reach them"); Published Services & NAT
  (Scope -> "Who can reach it", "Widest reach", backend -> "Server address"/"Server state"/"Servers behind it",
  "No security sensor"); Server patch compliance (KEV/Crit, "Days since restart", "Critical/high
  vulnerabilities"); Programme impact (SLA -> fix deadline, cohorts -> "How fast each Patch Tuesday gets fixed",
  findings -> vulnerabilities); CVE watch (per CVE / outside the watch's scope / Exposure x status reworded).
  Values the collectors store (NAT scope tiers, CVE watch statuses such as "No finding") are left as they are so
  tiles still match the table cells. Added hover text to five Endpoint panels that never had it (also missing
  live). Counts and SQL unchanged.
- **Verified:** e2e passed; every column override still matches a column; every panel on every dashboard has
  hover text.
- **Not verified / open:** live. The impact PDF report keeps its own wording (impact_report.py), not changed.

### 2026-12-24, Claude for TK: plain-language names on Servers and Worklist
- **Status:** deployed 2026-12-24 (live at `1b1a723`). Dashboard-only.
- **Why:** owner, 2026-12-24: same plain-language pass as the other pages.
- **Changed:** Servers: KEV -> "Known exploited", uptime -> "Days since restart", "Not restarted 35+ d",
  "Out-of-support OS", Type value DC -> "Domain controller", OU -> "AD location (OU)". Worklist: feed, triage,
  coverage and unmanaged-device names in plain words ("Seen this week", "Checked for vulnerabilities (%)",
  "Real machines with no sensor", "Passwords stolen by malware (infostealer)"); notes and hover text rewritten.
  Counts and SQL unchanged apart from the Type label.
- **Verified:** e2e passed (365), tile and cell drill checks follow the new names; every panel has hover text.
- **Not verified / open:** live.

### 2026-12-24, Claude for TK: Overview "Are we winning?"; plain language on Overview and Vulnerability Management
- **Status:** deployed 2026-12-24 (live at `1b1a723`). Dashboard-only.
- **Why:** owner, 2026-12-24: actionable for teams, understandable for execs; show where we're at and whether
  we're winning, losing or keeping up.
- **Changed:** Overview gets an "Are we winning?" row: per area (all, critical/high and known-exploited
  vulnerabilities, internet-facing risks, alerts, high-risk accounts) open at start vs now over the time picker,
  new and fixed, findings from newly checked devices, and a verdict. Verdict = open now less newly checked
  devices vs the start: down by more than 5% (at least 1) Winning, within it Keeping up, else Falling behind.
  **The 5% band is assumed, not policy**: owner to confirm or set one. Overview and Vuln tiles, columns, row
  notes, hover text and drill focus names in plain words (e.g. KEV -> known exploited, SLA -> fix deadline,
  EPSS -> chance of attack, remote/no-auth -> attackable with no login, assets -> devices, Fix key -> Fix ID).
  Counts and SQL unchanged apart from the new table.
- **Verified:** e2e passed, new check: six areas, each verdict follows its rule. Demo DB: verdicts read sensibly;
  every Overview / Vuln panel still has hover text.
- **Not verified / open:** live. On demo data critical/high new > fixed while the open count fell (findings also
  leave by retirement or expiry), which is why the verdict uses the open count; check whether live data shows the
  same gap, since it could also mean "fixed" is under-counted.

### 2026-12-24, Claude for TK: plain-language names on Endpoint, Identity, Email, External exposure
- **Status:** deployed 2026-12-24 (live at `1b1a723`). Dashboard-only.
- **Why:** owner, 2026-12-24: half the job is getting the information to people who don't know or care what a
  vector is. Plain words first, the vendor term in brackets or the hover text.
- **Changed:** tile and column names, e.g. RFM -> "Sensors with reduced protection", contained -> "Hosts isolated
  from the network", tactics -> "attack stage", stale -> "unused" accounts, sAMAccountName -> "Logon name", DLP ->
  "Sensitive data sent", KEV -> "Known exploited", SLA breach -> "Past fix deadline", DMARC row -> "Mail sent in
  our name (DMARC)", legacy auth / Conditional Access charts renamed. Counts and SQL unchanged.
- **Verified:** e2e 363 passed, 474 dashboard queries clean (tile and cell checks follow the new names).
- **Not verified / open:** Overview, Vulnerability Management, Servers and Worklist still carry jargon (CVSS, EPSS,
  KEV, SLA, remote/no-auth); not renamed in this pass.

### 2026-12-24, Claude for TK: split Endpoint / Identity and Email / External; collapsed noisy rows
- **Status:** deployed 2026-12-24 (live at `1b1a723`). Dashboard-only; `./deploy.sh` pushes the four new dashboards.
- **Why:** owner, 2026-12-24: endpoint and identity (and email and external) are fixed by different people; and the
  pages should show what needs looking at, not everything at once.
- **Changed:** new dashboards `secops-endpoint`, `secops-identity`, `secops-email`, `secops-external`, each with its
  own "Behind a number" list. The old uids stay as small "moved" pages linking to the new ones, out of the SecOps
  menu (push_dashboards never deletes; delete them in Grafana when nobody lands there). Overview scorecard links
  point at the new pages. Collapsed, nothing removed: every "Behind a number" row (as CVE watch already did);
  Endpoint's coverage lists and removable-media detail (tiles stay open; files written / blocked devices / drive
  scans each in a collapsed row); Overview site mapping (freshness stays open); Worklist identity site mapping;
  Vuln exposed hosts (same hosts as Attack surface); Servers patching (Falcon's days-since-patch; Server patch
  compliance is the one to act on), capacity, domain controllers, no sensor; Patch compliance all servers. Preview
  is out of the SecOps menu (`nav=False`), still reachable by its link.
- **Verified:** e2e 363 passed, 474 dashboard queries clean; tile and table-cell checks pass on all four new pages;
  the moved pages link to the right uids. One older test read top-level panels only; it now looks inside rows.
- **Not verified / open:** live. That links with `viewPanel` open a panel inside a collapsed row is assumed from the
  CVE watch, which has done so since c4045e4. Old bookmarks land on the moved pages.

### 2026-12-24, Claude for TK: drill-downs on Worklist, Endpoint & Identity and Email & External
- **Status:** deployed 2026-12-24 (live at `1b1a723`). Dashboard-only: `./deploy.sh` pushes them; no schema or rollup change.
- **Why:** owner, 2026-12-24: the data behind any number should be one click away for the teams doing the work.
- **Changed:** each of the three pages has one "Behind a number" list with the same seven columns (What, Item,
  Site, Severity, Count, Detail, When; Count adds up to the clicked number), built by new helpers `item_cols`,
  `items_drill`, `link_tiles`, `cell_links`. Every tile links to it (Endpoint & Identity 36, Email & External 19,
  Worklist 19), plus table cells: alert tactics, risk factors, sending domains, DMARC domains and sources, external
  asset risks, unmanaged classes, MAC vendors, detection types, coverage by site, access accounts by site (cells
  with a Site column list for that site). The Worklist's old list moved to the new shape. Rate tiles open the
  numerator's list (e.g. MFA % opens users without MFA); "Data to removable media" opens the files list and
  "Median time to close" the alerts closed in range.
- **Verified:** e2e 357 passed, 468 dashboard queries clean. The tile check is now table-driven over all five
  drill dashboards: every tile's list adds up to the tile (two skipped as above), and the first rows of each
  linked table add up cell by cell (7 / 9 / 23 cells). Demo DB spot check: lists hold the expected kinds of row.
- **Not verified / open:** live look and speed. Personal data in the lists (USB users, email senders, account
  names) is what those pages already show; nothing new is exposed, but the lists make it easier to export.

### 2026-12-24, Claude for TK: drill-downs on SecOps Overview and Vulnerability Management
- **Status:** deployed 2026-12-24 (live at `1b1a723`). Dashboard-only: `./deploy.sh` pushes them; no schema or rollup change.
- **Why:** owner, 2026-12-24: the data behind any number should be one click away for the teams doing the work.
- **Changed:** Overview: every tile and every scorecard count opens a new "Behind a number" panel (vulns per
  host, alerts, accounts, users without MFA, threat emails, DMARC-failing sources, silent sensors, unmanaged
  devices); scorecard cells list for that row's site and still offer the detailed dashboard. Vuln: the summary,
  exposed-host and KEV tiles and Top patches (Assets / Findings) open "Hosts behind a number", whose Findings
  column adds up to the tile; it gains an Exposure column and keeps the Exposure filter. Top patches shows its
  Fix key, because fix titles repeat across fixes. Link helpers take `keep=` for filters to carry.
- **Verified:** e2e 351 passed, 466 dashboard queries clean. New checks: Overview's 6 tiles, Vuln's 12 tiles, 30
  scorecard cells and the top fixes each list what they count, totals equal. Vuln SQL also runs as the
  remediation role (existing check). Demo DB: top 4 fixes list exactly their assets and findings.
- **Not verified / open:** live: how the pages look, and how long the live lists take (Overview's vulns and the
  Vuln remote / product / patch lists read vuln_findings; KEV via vuln_finding_cves' primary key). Live lists can
  differ slightly from the tiles' nightly count. Overview tiles count vulns seen in 30 days; Vuln counts every
  open finding, so the two pages' totals differ by design (not changed here).

### 2026-12-24, Claude for TK: attack surface change log; attack surface counts in the impact scorecard
- **Status:** deployed 2026-12-24 (live at `1b1a723`). After `./deploy.sh` (new table): `venv/bin/python3 impact.py
  --backfill-attack-surface` once, to rebuild past days' counts. The change log starts with the first nightly run.
- **Why:** owner, 2026-12-24: management want to see progress, and the numbers have to agree wherever they show.
- **Changed:** schema: table `attack_surface_changes`. Collectors: published_services logs a service's scope /
  reach changing (Narrowed / Widened) before its upsert; asset_exposure logs a host's tier / published flag
  changing (Less / More exposed) before it replaces the table, not on a partial run. impact_spec: the attack
  surface measures (shared with the dashboard), six METRICS, four SCORECARD rows. impact.py counts them from
  attack_surface_items / asset_exposure; `--backfill-attack-surface` fills past impact days, gaps only. Scorecard
  (impact report and dashboard): a measure added after Day 0 compares from its own first day, "(from DD Mon)".
  Dashboards: Attack surface gets "Tightened and loosened" tiles, the changes in its Reduced / Grew lists and a
  changes drill panel; Programme impact gets an Attack surface trend. Sample impact report refreshed.
- **Verified:** e2e 344 passed, 465 dashboard queries clean; new checks: unrestricted -> strict logged Narrowed,
  Public + published -> Internal logged Less exposed, the "Rules narrowed" tile counts it, impact counts equal the
  dashboard's, backfill fills a past day and leaves the nightly count. 3 failures, all the known before-11:00
  AEDT date checks (stale sensors x2, action outcome case 5; rollups / impact outcomes untouched). "(from DD Mon)"
  checked against the demo DB in both the report and the dashboard query.
- **Report numbers:** demo_samples before / after (same morning): the impact report gains 4 rows; other figures in
  the scorecard and impact samples moved by a few units because the demo generator draws one random number per
  metric row, so new metrics shift later draws (old code run twice shows the exec report drifts on its own too).
  No existing measure's definition changed.
- **Not verified / open:** live. Whether asset_exposure tiers flap night to night (DNS, Falcon's exposure flag)
  enough to flood the log: watch the first week's "Hosts more / less exposed" counts.

### 2026-12-24, Claude for TK: Attack surface dashboard; Published Services & NAT reworked
- **Status:** deployed 2026-12-24 (live at `1b1a723`). `./deploy.sh` runs ensure_schema (new view) and pushes both dashboards.
- **Why:** owner, 2026-12-23: wanted an actionable attack surface view (what was reduced or grew over 7-30
  days, where it's slipping) with every number drillable to the items, to hand to the teams doing the work; the
  NAT page (34 panels) was "practically unusable".
- **Changed:** schema: view `attack_surface_items` (published services, unused VIPs, external assets and risks,
  with opened / closed dates and the measures each counts in). Dashboards: new `secops-attack-surface` (measures
  now and their 7 / 30 day change, added and removed in range, reduced / grew lists, exposed hosts, trends, two
  drill panels); `secops-published-nat` rebuilt around one action per published service ("What needs doing",
  "To do"), per-server and per-service views, load balancers, and one detail drill panel reached from every
  count. Docs: readme and ops-guide dashboard tables.
- **Verified:** e2e: 459 dashboard queries ran cleanly; one failure, action outcomes case 5, is the known
  UTC-vs-local date check (run at 02:00 AEDT; impact code untouched). On the e2e data with fake history (one
  service added 3 days ago, one retired 5 days ago): 7-day change 0, its drill lists both, added and removed
  in range 1 each, so the counts match their lists.
- **Not verified / open:** live data and Grafana rendering (links, colours, layout). Past counts use each
  service's current scope (the collector overwrites it) and treat a Hadrian archive as "gone"; accepted /
  expired external risks are left out. Next: a change log (scope narrowed / widened, exposure tier changes) and
  daily counts in daily_impact_metrics, then drill-downs on the other dashboards (no headline tile on them
  clicks through yet).

### 2026-12-22, Claude for TK: Risk- tags and named / any-of host groups for the update push
- **Status:** pushed to `main`; needs `./deploy.sh`, config (`falcon_tag_sync.risk_tags: true`,
  `exposure_tags: true`; `falcon_group_sync` names / combo / `Risk-` prefix), then dry runs before any --apply.
- **Owner decisions (2026-12-22):** servers only (workstations later); prefix `Risk-` (AGENTS.md rule 4);
  "Public Exposure" = any of Exposure-Unrestricted / -Geo / -Broad / -Strict (not WAN-only); "Unsupported
  Software" = OS past end of support only (no app lifecycle data collected).
- **Changed:** falcon_tag_sync: Risk-Unsupported, Risk-KEV (open Spotlight finding seen within
  days_last_seen with a CVE on CISA KEV), Risk-NoPatch<N> (last confirmed patch older than N days; no data =
  no tag); refuses on a failed/stale falcon_hosts, falcon_spotlight or falcon_patches run. falcon_group_sync:
  `names` (display names), combos with `any: true` (FQL `,`) and `group_name`; Risk- values known up front.
- **Verified:** e2e all passed (320): expected tags, workstation untouched, stale tag removed, off = untouched,
  failed feed refuses; group plan names and the any-of rule.
- **Not verified:** live. The tag rule syntax is still unverified (`--rules`), and so is FQL `,` as OR in a host
  group assignment rule; NoPatch counts depend on falcon_patches covering every server.

### 2026-12-22, Claude for TK: falcon_usb --full no longer wipes days NG-SIEM has aged out
- **Status:** pushed to `main`; needs `./deploy.sh`.
- **Why:** live, 2026-12-22: the `--full` backfill I recommended for the blocks rollup re-searched 30 days.
  NG-SIEM holds about a week, so 22 Nov - 14 Dec came back empty and replaced the stored file-write rows
  (usb_file_writes_daily) with nothing. Owner restoring those days from the 21 Dec dump.
- **Changed:** a day older than `overlap_days` whose search returns nothing keeps its stored rows (file writes
  and blocks). Recent empty days are still replaced.
- **Verified:** e2e all passed (315): a stored day 4 days back survives `--full` with no events for it; days with
  events still replaced, not doubled.
- **Not verified / open:** a genuinely empty old day can't be told from an aged-out one; it keeps whatever was
  stored, which was right when stored.

### 2026-12-22, Claude for TK: CVE watch no longer goes quiet on a misplaced watches_file
- **Status:** pushed to `main`; needs `./deploy.sh` (cve_watch.py only, no schema or dashboard change).
- **Why:** live, 2026-12-17: `watches_file` at the top level of config.yaml (lost indent) meant the file was
  never read. Every run printed "no watches configured" and exited 0 without a collector_runs row or an alert,
  so the dashboard sat on 17 Dec figures for four days. `--check` said "0 watch(es), 0 error(s)".
- **Changed:** enabled with no watches anywhere -> run recorded as `error`, last rows kept, one alert (the
  existing failing-run alert), message names the misplaced key. A watch setting outside `cve_watch:` beside
  working watches -> `partial`, one alert when it first appears. Every watch disabled -> `ok` run, rows
  retired, no vendor calls. `--check` errors (exit 1) on both config problems.
- **Verified:** e2e: the 7 new checks pass. 3 date-dependent checks fail (stale sensor, sensors not reporting,
  action outcomes) on the same run of unchanged `4782d9d` too, past midnight AEDT: pre-existing, the morning
  failures noted 2026-12-18.
- **Not verified:** on the server. The owner is fixing the indent in config.yaml by hand.

### 2026-12-21, Claude for TK: blocked USB devices (Device Control) rollup
- **Status:** pushed to `main`; needs `./deploy.sh` (schema + dashboard), then
  `collect.py --only falcon_usb --full` once to backfill what NG-SIEM still holds. No new API scopes.
- **Changed:** `falcon_usb` gains a third part (`blocks: true`, default on): `collectors/queries/usb_blocks.cql`
  (DcUsbDeviceBlocked, DcUsbDevicePolicyViolation) -> `usb_blocks_daily` per day x PC x user x device x outcome;
  attempts = distinct minutes (one plug-in raises one event per interface). Device = serial from
  DeviceInstanceId, else VID&PID (Windows-made serials with `&` dropped). Retention in maintenance.sh.
  Panels at the end of the "Removable media (Falcon)" row (Endpoint & Identity dashboard).
- **Verified:** e2e all passed (304, 5 new): interface events folded to attempts, serial-less device keyed by
  VID&PID, sites by aid, a Connected event ignored, re-pull replaces days; every dashboard query runs.
- **Not verified:** live NG-SIEM field names on Dc events (UserName and ComputerName may be absent; the query
  tolerates it), whether PolicyViolation means "would block" in monitor mode on this tenant, and whether a
  read-only (not blocked) policy logs per-write attempts. Not in the exec report or action pack yet.

### 2026-12-15, Claude for TK: CVE watch: pick several watches to overlay them
- **Status:** pushed to `main`; needs `./deploy.sh` (dashboard only, no schema or collector change).
- **Changed:** the Watch variable is multi-select with All. In-scope panels read a per-server merge of the
  picked watches: worst status (vulnerable in any = Vulnerable), most exposed tier, open CVEs and fixes
  joined, no fix / restart pending if any vulnerable watch says so; new Watches column, Detail gives each
  watch's status. The Falcon-only list and per-CVE table show one row per watch (Watch column). Progress:
  the % chart counts a server once per watch; the exposure chart splits lines by watch when several are
  picked. One watch picked reads as before.
- **Verified:** e2e: two watches overlaid list each server once, tiles match their drill-downs, donut adds
  up, every panel runs (also as the guest role). Single-watch checks unchanged.
- **Not verified:** in Grafana itself (multi-value `:sqlstring` / `:queryparam` rendering, drill links
  carrying several watches); the three before-11:00 date failures still show on morning runs.

### 2026-12-14, Claude for TK: NAT rule health follows rules into NetScaler load balancers
- **Status:** pushed to `main`; needs `./deploy.sh`, a read-only NITRO user per appliance, config
  `collectors.front_ends`, then `collect.py --only front_ends`. Owner approved naming NetScaler.
- **Changed:** new collector `front_ends` (adapter `netscaler`, NITRO GET only: lb / cs vservers, service
  group and service bindings, cs policy targets) -> `front_end_services`. `published_checks`: every
  vserver address is a front end; new issues Port not on front end, Front end down, No live backend.
  `listening_ports` also searches the backends. Dashboard row "Front ends (load balancers)".
  Exposure tiers and Exposure- tags unchanged (servers behind an external ADC aren't yet counted as
  internet-facing: owner's call).
- **Verified:** e2e all passed: bindings through groups, services and cs policies, each new issue, a
  refused login keeps the rows.
- **Not verified:** live NITRO field names and state values, port 0 / * / 65535 as any port, gateway
  (vpnvserver) and GSLB vservers not read.

### 2026-12-14, Claude for TK: a short hostname two domains share no longer merges two servers
- **Status:** pushed to `main`; needs `./deploy.sh`, then a `server_roles` run (cve_watch picks it up on
  its next run).
- **Changed:** `hostkeys.py`: a short name carried by recently seen sensors in more than one domain is a
  clash; those servers are keyed by FQDN, and a LogicMonitor device with that name belongs to the sensor
  it shares an address with. Used by cve_watch (assets, LogicMonitor, Falcon-only rows, probe),
  collectors/server_roles.py and tools/falcon_tag_sync.py (whose join would otherwise give both servers
  the device's patch group and team). Names that don't clash keep the short key, so nothing else moves.
- **Verified:** e2e all passed, with a clash case: one row per machine, role, LogicMonitor device and
  Team- tag on the server sharing the address only.
- **Not verified / open:** live. Other dashboards and reports still join on short names in SQL; they can
  still merge a clashing pair.

### 2026-12-14, Claude for TK: CVE watch: role from an installed app alone isn't judged
- **Status:** pushed to `main`; needs `./deploy.sh` (dashboards) and the next cve_watch run.
- **Changed:** a role-scoped watch's server whose role rests only on a Discover installed-app record (no
  role process seen, no LogicMonitor category) and that Spotlight has no record for is now "Role
  unconfirmed" (counted under Can't tell), not judged by the fixed_by rule. Scope evidence says
  "(installed app only)"; `--probe` counts them. Spotlight's own record still wins where it has one.
- **Why:** the owner found a server flagged "Vulnerable, no fix" for an IIS CVE that has no IIS web
  server, only IIS Express, which Discover reports as "Internet Information Services"; the no-fix build
  rule then marked it vulnerable. A handful of servers were in this position.
- **Verified:** e2e all passed, including the new case and an app-only server Spotlight has an open
  record for (still Vulnerable).
- **Not verified / open:** the live counts after deploy. Short-hostname clashes across domains still
  merge two machines into one row: fix by keying on the sensor, not done yet.

### 2026-12-14, Claude for TK: NAT rule health stage 2 (are the published ports listening)
- **Status:** pushed to `main`; needs `./deploy.sh`, then `collect.py --only published_services` and
  `--only listening_ports`, and enabling `collectors.listening_ports` for the nightly run.
- **Changed:** FortiManager adapter resolves each rule's services to ports (service custom objects and
  groups; port forward's mapped port wins) -> `published_services.ports`. New collector `listening_ports`
  (NG-SIEM NetworkListen* / NetworkAccept* on published Falcon servers only, accumulated in
  `server_listen_ports`). `published_checks` gains port_state and issue "Port not seen" (only after 30
  days of history: ASSUMED, listeners log at service start). Config `front_ends` (load balancers /
  reverse proxies) -> target "Front end" instead of unknown (owner: an ADC fronts many web servers).
  Dashboard: port tiles, port column, "Port check" table. Also `tools/sql.py` (read-only query helper).
- **Verified:** e2e all passed (263): port resolution shapes, listen / accept rows for targets only,
  each port state, the 30-day gate, front ends, a bad front-end address skipped.
- **Not verified:** live NG-SIEM event names / fields (LocalPort, Protocol numbers, LocalAddressIP4/6)
  and that accepts are kept; live FortiManager service object shapes. The collector's stats count each
  kind: zero listens or accepts after a day means an assumption is wrong.

### 2026-12-14, Claude for TK: Published Services & NAT gets its own dashboard
- **Status:** pushed to `main`; `./deploy.sh` pushes the new dashboard (uid `secops-published-nat`).
- **Changed:** the "Published by the firewall" and "NAT rule health" rows moved from Email & External to
  a new dashboard for the network team, plus a "Published by service" table (service x reach x scope).
  Main org only: not added to the remediation or guest profiles.
- **Verified:** e2e all passed (258), 277 dashboard queries run. Run after 11:00 AEDT: the three
  morning-only failures didn't appear, consistent with the UTC-date suspicion (still not looked into).
- **Not verified:** the live dashboard.

### 2026-12-14, Claude for TK: NAT rule health (stage 1: live targets, rule checks, unused VIPs)
- **Status:** pushed to `main`; needs `./deploy.sh` (schema: `services` column, `published_unused`, view
  `published_checks`), a `published_services` run, and `grafana/push_dashboards.py`.
- **Changed:** FortiManager adapter also yields `UnusedNat` (VIPs no enabled ACCEPT policy uses, any
  interface) and each record's policy service names. Collector stores unused VIPs in `published_unused`
  (retired only on a complete pull, as before). View `published_checks`: target Live / Live, unmanaged /
  Stale / Retired / Unknown, issues Conflicting NAT and All ports. New "NAT rule health" row on Email &
  External. Probe prints unused and service counts. Exposure, tags and cve_watch unchanged.
- **Assumed:** LogicMonitor device is up if hostStatus is "normal" or it sent data in 2 days; Falcon
  host live if seen in 7 days (as the worklist's active hosts).
- **Verified:** e2e: new NAT health checks pass (each target state, conflict, all ports, three unused
  reasons, internal-only VIP not unused); probe output counts only; 3 failures are the same pre-existing
  morning-only ones.
- **Not verified:** live FortiManager returns `service` on policies in the shape assumed (list of names
  or {name}); proxy / global policies not read, so a VIP only they use shows as unused.
- **Next:** stage 2, Falcon listen events per internal port; stage 3, FortiManager policy hit counts via
  device proxy; stage 4, FortiAnalyzer session outcomes per rule.

### 2026-12-13, Claude for TK: charts lost everything after local midnight until 11:00
- **Status:** pushed to `main`; dashboards need re-pushing (`grafana/push_dashboards.py`).
- **Changed:** `IN_RANGE_TS` / `IN_RANGE_D` in `grafana/build_dashboards.py` (every dashboard's time
  filter). Grafana's `${__to:date}` is a UTC ISO string; `::date` took the UTC date, so on a database
  in a zone ahead of UTC the range ended at local midnight until the UTC date rolled over (11:00 AEDT).
  Now cast to timestamptz first, so whole days are local days. Found by the owner: the CVE watch
  progress chart "stopped" at midnight while runs carried on.
- **Verified:** in Postgres with timezone Australia/Melbourne at 07:30 local: old cutoff 13 Dec 00:00
  (today excluded), new cutoff 14 Dec 00:00. e2e: 252 pass, 3 fail, and the same 3 fail without the
  change (stale sensor x2, action outcome case 5): pre-existing, morning-only, likely the same
  UTC-vs-local date class of bug in that code. Not looked into.
- **Not verified:** the live dashboards after re-push.

### 2026-12-12, Claude for TK: server roles collector; CVE watches scoped by role
- **Status:** pushed to `main`; not deployed (collector off until `collectors.server_roles.enabled`).
- **Changed:** new collector `server_roles` -> tables `server_roles` (one row per server and role, with
  evidence and sources) and `server_role_processes` (NG-SIEM role-process sightings, accumulated).
  Evidence: process starts (NG-SIEM), installed applications (Discover), Falcon product type / groups /
  tags, LogicMonitor categories as fallback. Defaults in `server_roles.py` (generic Microsoft roles);
  config `server_roles.roles` changes or adds. A source failing makes the run partial and retires
  nothing. `cve_watch.py`: a watch's `role:` scopes it by role (plus its category regex); rows carry
  `scope_evidence`; the headline and progress counts now cover every in-scope server, not just
  LogicMonitor's ("Falcon only" still excluded). Dashboard: "In scope by" column, wording.
  Why: owner's live probe, IIS by LogicMonitor 246, w3wp.exe 284, Discover IIS 297, vs an external
  register of 289; Falcon is the better source (owner).
- **Verified:** e2e (255 checks, all pass): roles from each evidence type, servers only, IIS add-ons
  don't count as IIS, LogicMonitor-only server keeps its role, Discover failure -> partial + nothing
  retired, role-scoped watch includes Falcon's servers with their evidence and the headline counts
  them, `--probe` shows the role split, removing the role reverts. Identifier check clean.
- **Not verified / open:** live NG-SIEM / Discover run and timings; the application regexes were
  written against the names in the owner's probe output. `Role-` tags in falcon_tag_sync not built yet.

### 2026-12-12, Claude for TK: CVE watch retires rows of removed watches
- **Status:** pushed to `main`; not deployed.
- **Changed:** each `cve_watch.py` run retires `cve_watch_hosts` rows for watches no longer configured
  (or disabled), so they leave the dashboard's Watch dropdown instead of showing frozen numbers.
  `cve_watch_counts` history is kept. Prompted by splitting a two-CVE watch into one watch per CVE:
  a live check found a server with the Windows fix but not the separately shipped .NET fix, which the
  combined watch hides inside "Vulnerable". Config example notes the one-watch-per-CVE option.
- **Verified:** e2e (246 checks, all pass), including a row for an unconfigured watch being retired.
- **Not verified / open:** live run after the owner's config split.

### 2026-12-12, Claude for TK: gap analyses can leave out a known server pool
- **Status:** pushed to `main`; not deployed.
- **Changed:** new `server_roles.py` with `gap_exclusion_sql` / `excluded_count`. Config
  `server_roles.gap_exclude_falcon_groups` / `gap_exclude_falcon_tags` (regexes over assets.groups /
  assets.tags). `tools/role_probe.py` and the `cve_watch.py --probe` scope gap leave matching servers
  out of every count and print how many were left out. Owner's call: a large session-host pool is
  managed as its own group and would swamp the gap counts. Empty by default (nothing excluded).
- **Verified:** e2e (245 checks, all pass): a tag exclusion drops the server from the role probe
  (category and role counts) and from the scope gap, and the "left out" count prints. Identifier check clean.
- **Not verified / open:** the owner's real group / tag regex lives in their local config only; live run pending.

### 2026-12-12, Claude for TK: role probe reads Falcon too (Falcon first for roles)
- **Status:** pushed, not deployed.
- **Why:** TK: Falcon runs on every server; LogicMonitor only reports what it's configured for. Roles (and CVE
  watch scope) should come from Falcon first, with LogicMonitor filling gaps. The CVE watch probe showed
  Falcon's computed "Web server" role is too loose for IIS, so better Falcon evidence is needed.
- **Changed:** `tools/role_probe.py` Falcon section (`--no-falcon` to skip): Discover installed applications on
  servers matching role hints, and one NG-SIEM search for role processes (w3wp, sqlservr, dns, certsrv, vmms,
  Exchange, ...) started on servers in 7 days, each split by in / not in LogicMonitor. Counts only. Reuses the
  falcon_usb client / repository and its search helper. Mocks for both.
- **Verified:** e2e ALL PASSED.
- **Not verified / open:** Discover applications filter (`host.product_type_desc`), facet and host field
  (`host.aid`) and the NG-SIEM query are from the docs (the probe prints the field names it gets back). Process
  starts only show for 7 days, so long-running services appear only after a restart in that window.

### 2026-12-12, Claude for TK: CVE watch: build / KB rule per server, not per CVE
- **Status:** pushed, not deployed.
- **Why:** TK's patch-status chart for a watch with a `fixed_by` rule jumped from ~60% patched to ~100% "No
  finding" overnight, then sank. Spotlight produced its first records for the CVE; the rule was dropped for
  EVERY server as soon as any had a record, so servers Spotlight hadn't assessed yet became "No finding" (and
  out-of-support builds lost "No fix"). The sink was Spotlight's open records arriving over the morning.
- **Changed:** `cve_watch.run_watch`: the rule applies to each server Spotlight has no record of the CVE on
  (open or closed); Spotlight's record wins where it has one. Details say "(no Falcon finding on this server
  yet)" vs "(Falcon not assessing it yet)". Docstring and example config updated; remove the rule once
  Spotlight covers the estate.
- **Verified:** e2e ALL PASSED (the old "rule ignored once assessed" check rewritten for the new rule; the 3
  failures seen earlier today didn't recur, so they look time-of-day dependent, not fixed).
- **Not verified / open:** history already written between Spotlight's first records and the deploy keeps the
  wrong split (cve_watch_counts). A server Spotlight assessed and judged not vulnerable, with no record, is still
  judged by its KB / build until the rule is removed.

### 2026-12-12, Claude for TK: host groups for the tags (second vendor writer)
- **Status:** pushed, not deployed. Run by hand; nothing scheduled.
- **Why:** TK: building a host group and its rule for every tag by hand would take half a day; the groups should
  follow the tags automatically. Recorded in AGENTS.md rule 4.
- **Changed:** `tools/falcon_group_sync.py` (new): one dynamic group per tag value under `tag_prefixes`
  (default Exposure-, Role-; tags in use from assets + the known Exposure- values + `extra_tags`), plus config
  `combos` (AND of tags). Creates, or updates the rule / description of groups it made (`[secops-dash]` in
  the description); same-named groups it didn't make are skipped; never deletes (unneeded ones listed); never
  assigns policies. Dry run, CSV plan, `max_changes`, `--rules` lists existing tag rules. Writer client:
  `falcon_group_sync` creds, else falcon_tag_sync's. Mock host-group create / update; e2e section.
- **Verified:** e2e group-sync checks pass (plan, cap, apply, idempotent second run, hand-made and unneeded
  groups untouched, --rules). Same 3 unrelated failures as before. Identifier check clean.
- **Not verified / open:** the assignment-rule syntax for grouping tags (`tags:'FalconGroupingTags/X'`) and the
  create / update body shape are from the docs, mock only. Check `--rules` against a group built by hand first,
  then pilot. Policies still have to be pointed at the groups by hand.

### 2026-12-12, Claude for TK: a WAN rule alone isn't internet exposure ("WAN available")
- **Status:** pushed, not deployed.
- **Why:** TK: a rule that only admits from WAN interfaces probably isn't internet-facing; unless there's
  evidence it's clearly public, call it WAN available.
- **Changed:** `published_services.reach` (internet | wan) from the policy's srcintf: FortiManager
  `wan_interfaces` (wan*, SD-WAN zones, `any`; wins over `internet_interfaces`, which now only names the
  internet: ISP / outside / untrust). Central NAT records are wan. View `published_exposure`: a wan row counts
  as internet only when the external scan (Hadrian) sees its external address. CVE watch: WAN-only publication
  -> "WAN available" in the reason, tier Internal (`exposure.wan_tier: possible` -> Possibly public); it no
  longer corroborates DNS / egress inference. Tag sync: `Exposure-WAN` below every internet scope, and refuses
  Exposure- tags when WAN services exist but the last hadrian run isn't complete and recent. Email & External
  dashboard reads the view (scope stats = internet-facing only, new WAN only stat). Probe prints reach counts.
  Touches: collectors (published), schema, cve_watch, tag sync, Grafana, docs, tests.
- **Verified:** e2e: new checks pass (reach per interface, WAN rule seen externally -> Public, WAN-only ->
  Internal, wan_tier, Exposure-WAN, probe). Same 3 failures as before (unrelated). Identifier check clean.
- **Not verified / open:** the evidence is only "the external scan sees the external address"; a globally
  routable external address alone doesn't count (the probe counts those so the owner can decide). On first
  deploy, servers now tagged Exposure-Unrestricted from wan1 rules will move to Exposure-WAN in one plan:
  expect a large first diff (max_changes). Old rows (reach NULL) read as internet until the next pull.

### 2026-12-12, Claude for TK: role probe (step 0 of server role tags)
- **Status:** pushed, not deployed (run by hand; nothing scheduled).
- **Why:** TK wants servers tagged by function (`Role-` tags, as with IIS for CVE watch) for targeted hunts and
  Falcon policies. Rules have to be written from the real LogicMonitor category / group names, which aren't known.
- **Changed:** `tools/role_probe.py` (new, read-only, names and counts only): LogicMonitor categories, kept
  property values, Falcon `host_insights.asset_roles`, role x category overlap, Spotlight product families on
  servers; LM API GETs for device groups (size + appliesTo) and property names. Mock `/device/groups`; e2e check.
- **Decided (owner, 2026-12-12):** prefix `Role-`; Falcon evidence (computed asset roles, installed products) may
  add roles; widening `tools/falcon_tag_sync.py` to a `Role-` prefix approved (AGENTS.md rule 4 to be updated
  with the code, opt-in and piloted like `Exposure-`).
- **Verified:** e2e: the new check passes. 3 other failures (stale sensor x2, action outcome case 5) also fail with
  the test changes stashed, so they predate this; not investigated. Identifier check clean.
- **Not verified / open:** LM v3 `/device/groups` field names (`numOfHosts`, `numOfDirectHosts`, `appliesTo`)
  are from the docs, mock only. Next: role rules in config + `server_roles` table from the probe output.

### 2026-12-11, Claude for TK: Public needs the firewall to route the address here; inference capped
- **Status:** pushed, not deployed.
- **Why:** TK: servers on networks whose internal domain matches a public domain were marked Public by the
  internal-DNS match, and a server marked Public by the 1:1 egress rule isn't believed to be published. Both rules
  infer exposure without an inbound path; the firewall config (published_services) now gives the path directly.
- **Changed:** `cve_watch.classify_exposure`: Public = a firewall rule publishes the server (non-strict scope), its
  own NIC holds a public IP the external scan sees, or `public_hosts`. The DNS match, the 1:1 egress rule and the
  same-hostname rule are Public only when that public address is a VIP the firewall routes to this server;
  otherwise Possibly public with the reason saying no rule routes it here (`exposure.inference_tier: note` -> a
  note only). Alerts (Public only) therefore need a firewall-confirmed path or a public NIC address.
- **Verified:** e2e, all passed, 230 checks (1 new covering each case directly; mock now publishes the 1:1 server
  through a VIP, so the corroborated path is exercised end to end).
- **Not verified / open:** servers published through something FortiManager doesn't manage (cloud reverse proxy,
  another edge) now show as Possibly public at best; list them in `public_hosts` if they must page.

### 2026-12-11, Claude for TK: FortiManager address types come back as numbers: classify by fields
- **Status:** pushed, not deployed. The published_services collector is enabled on the live install.
- **Why:** the live collector logged source address types as numbers (despite `verbose`), so geography, FQDN
  and range objects all fell to "broad, not classified" and nothing came out geo-restricted; `ipmask` only
  matched because type 0 fell through to the default.
- **Changed:** FortiManager adapter: an address object's kind comes from its fields (`country` -> geography,
  `fqdn`, `start-ip` -> iprange, `subnet` -> ipmask, `wildcard`); a type name is used only when it is one. A
  load-balance VIP is also recognised by having real servers and no mapped IP. `cve_watch.py`: live host /
  patch counts per watch in the run stats (the last watch's used to overwrite the first's).
- **Verified:** e2e, all passed, 229 checks, with the mock now returning numeric types as the live one does.
- **Not verified / open:** whether policy enums (status, action) and real-server status also come back as
  numbers live; `_on` accepts 1 / "enable" / "accept", and a numeric real-server status counts as active.

### 2026-12-11, Claude for TK: build/KB check fixed (KB before build); CVE-2026-105519 as its own watch
- **Status:** pushed, not deployed. The bad logic was live for one manual run (and any cron runs until TK
  reverted min_build): every IIS server "missing" CVE-2026-105519, 14 Pushover alerts, most likely false.
- **Why:** with min_build filled in, all 246 servers came out missing, including the 103 with the KB active.
  Falcon's kernel_version is the kernel file's version; an IIS-only out-of-band update doesn't replace the
  kernel, so patched servers still report the previous build. The code trusted the build over an active KB.
- **Changed:** `cve_watch.fixed_by_evidence`: KB active -> fixed, KB pending -> restart pending, build at/above
  min_build -> fixed; a build below proves nothing alone; Falcon's installed-patch list present without the KB
  -> missing (`absent_kb_is_missing`, default on: TK's fallback); no list -> can't tell. Dashboard Watch list
  ordered oldest watch first (opens on it). Example config: CVE-2026-105519 as its own watch (TK: keep NemesIIS
  focused), min_build / KBs / no-fix there.
- **Verified:** e2e, all passed, 229 checks (KB active with an older kernel -> fixed; list without the KB ->
  missing; no list + old build -> can't tell; the switch; two watches side by side, oldest first).
- **Not verified / open:** how many servers Falcon returns no installed-patch list for (they stay "can't tell").

### 2026-12-11, Claude for TK: CVE watch progress as % of servers; shared outbound NAT no longer a tier
- **Status:** pushed, not deployed.
- **Why:** TK's screenshot: the trend chart was squeezed into the last hours of a 7-day range, and "Possibly public:
  vulnerable" sat near the whole estate, most likely the shared-egress-NAT rule (outbound NAT says nothing about
  inbound access; the firewall config is now read directly). TK wants the donut's split as a % over time.
- **Changed:** `cve_watch_counts.slice` (donut slice per run). Dashboard: "Patch status over time (% of servers)",
  100% stacked in the donut's colours; "Vulnerable servers by exposure" (counts) below it; default range 24h.
  `cve_watch.py`: shared egress NAT seen externally is a note in "Why exposed", not Possibly public, unless
  `exposure.shared_nat_counts_as_possible: true` (the earlier rule TK approved; now off by default).
- **Verified:** e2e, all passed, 227 checks (3 new: slice recorded per run, percentages add to 100 per check,
  the switch restores the old rule).
- **Not verified / open:** that shared NAT really is what filled "Possibly public" live (TK to check the
  "Why exposed" column on that tile's drill-down). Pre-deploy points have no slice: their vulnerable share shows
  as Unpatched.

### 2026-12-11, Claude for TK: published services classified by source scope; unmatched list
- **Status:** pushed, not deployed. Nothing tagged in Falcon yet (exposure_tags off, never --apply'd).
- **Why:** TK's first live probe worked, but most services counted as "restricted" because any srcaddr other than
  `all` did; geo / internet-service / large-range sources are still public. TK wants the scope visible and
  tagged (unrestricted / geo / strict ...), and the published addresses no server claims listed.
- **Changed:** FortiManager adapter resolves srcaddr through address objects and groups (two more read calls per
  ADOM, Policy & Objects) into a scope: unrestricted (all, 0/0, negated blocklist), geo (geography), broad
  (internet services, ranges > strict_max_addresses (256, **assumed**), unclassified types), strict; broadest
  member wins. `published_services.src_scope`. CVE watch: anything but strict -> Public, reason names the scope.
  Tags renamed before first use: one `Exposure-Unrestricted|Geo|Broad|Strict` per server, its broadest scope.
  Email & External Exposure dashboard: "Published by the firewall" row (scope counts, no-known-server list,
  published servers). Probe prints scopes, the tags it would set, and the address types it met.
  `http_client`: unverified-TLS warning once per run instead of per request.
- **Verified:** e2e, all passed, 224 checks (scope cases: /29 strict, country group geo, internet service broad,
  /16 range broad, negated blocklist unrestricted, unclassified type broad; tags by broadest scope); new dashboard
  panels run against the test data (9 services, 7 with no known server).
- **Not verified / open:** live address-object shapes (subnet as list vs string, geography `country`); the probe
  prints the types it met. Whether geo should rank above broad is a judgement call.

### 2026-12-11, Claude for TK: published services from FortiManager; Falcon Exposure- tags
- **Status:** pushed, not deployed. Off until `collectors.published_services` is configured and enabled;
  Exposure- tags off until `falcon_tag_sync.exposure_tags: true`.
- **Why:** TK wants published servers worked out from the firewall config rather than inferred, fed into the CVE
  watch, and tagged in Falcon to populate host groups. Owner approved naming the vendor and widening the tag
  writer to the `Exposure-` prefix (AGENTS.md rule 4 updated).
- **Changed:** new collector `published_services` with adapters in `collectors/published/` (FortiManager
  built; F5 BIG-IP and Cisco FMC placeholders documenting what they'd read). New table `published_services`.
  `cve_watch.py`: published to any source -> Public (strongest evidence, rule named), listed sources -> Possibly
  public. `tools/falcon_tag_sync.py`: `Exposure-Published` / `Exposure-Restricted`, opt-in, refused after a
  partial / stale published pull. `tools/published_probe.py` (counts only). Config, secrets example, readme.
- **Verified:** e2e, all passed, 223 checks (14 new: policy logic incl. disabled / deny / internal interface /
  unused VIP / VIP group range / load balance / dynamic mapping in a foldered package; exposure tiers; tag add /
  restricted / remove / off / refused when partial; source down or empty keeps rows; placeholder source;
  removed policy retires; probe prints no addresses).
- **Not verified / open:** everything against a real FortiManager: JSON-RPC paths (notably packages in folders),
  `verbose` enum names, mappedip shapes, Bearer API key auth, internet interface naming (normalised interfaces /
  zones). Central NAT mode is simplified (every enabled VIP). IPv6 VIPs, proxy policies, global header/footer
  policies not read.

### 2026-12-11, Claude for TK: CVE watch donut + 3x3 tiles
- **Status:** pushed, not deployed.
- **Changed:** dashboard only. "Patch status" donut on the left (unpatched red, restart pending amber, no fix
  purple, patched green, no finding light green, can't tell grey; slices don't overlap and add up to every server;
  each slice drills down). Number tiles move to a 3 x 3 grid on its right; new "Servers watched" tile.
- **Verified:** e2e, all passed, 209 checks (1 new: slices add up to the total and each drills to its servers;
  tile drill check now covers 8 tiles).
- **Not verified / open:** how the donut and grid read in the live Grafana at its screen width.

### 2026-12-11, Claude for TK: CVE watch drill-downs; server list sorted by urgency
- **Status:** pushed, not deployed.
- **Changed:** dashboard only. Clicking a top tile's number, or a count in Exposure x status, opens "Servers
  behind a number" full screen with just those servers (same pattern as the Servers / patch compliance drills:
  hidden `focus` / `dkey` variables, `viewPanel`; Watch, Site and Team carried over). Server lists sort
  vulnerable, vulnerable no fix, can't tell, no finding, patched; public -> possibly public -> internal within
  each (TK's order).
- **Verified:** e2e, all passed, 208 checks (3 new: every tile's drill lists exactly what it counts, an
  Exposure x status cell drills to the same servers, sort order).
- **Not verified / open:** the click-through in the live Grafana (viewPanel takes the numeric id on 10.x; 11+
  changed the full-screen URL, as noted in the access doc).

### 2026-12-11, Claude for TK: CVE watch progress chart shows patched alongside vulnerable
- **Status:** pushed, not deployed. (3e39625's deploy stopped on a config.yaml indentation error; TK fixed the
  file and ran the skipped schema and dashboard steps by hand.)
- **Changed:** dashboard only: "Vulnerable vs patched over time": vulnerable per exposure tier (left axis) plus
  a Patched line (right axis, so the small public counts aren't flattened). Patched = Falcon closed or build/KB
  says fixed; "No finding" isn't counted as patched.
- **Verified:** e2e, all passed; the chart's query run against the test data returns the expected series.
- **Not verified / open:** how the two axes read in the live Grafana.

### 2026-12-11, Claude for TK: CVE watch dashboard puts "no fix" up front
- **Status:** pushed, not deployed.
- **Why:** TK wants it obvious when a vulnerable server has no fix option; the no-fix column sat far right.
- **Changed:** dashboard only: "No fix available" tile in the top row (eight tiles, 3 wide); Status reads
  "Vulnerable: no fix" in purple (main and Falcon-only tables) instead of a separate column.
- **Verified:** e2e, all passed, 205 checks; dashboard queries run, including as the guest role.
- **Not verified / open:** how it looks in the live Grafana (tile widths on a narrow screen).

### 2026-12-11, Claude for TK: CVE watch flags servers whose OS gets no fix
- **Status:** pushed, not deployed. Needs `no_fix_builds` in the live `config.yaml` (example has it).
- **Why:** some IIS servers in scope run out-of-support Windows (2012 R2, 2008 R2) that gets no out-of-band
  update; TK wants them flagged rather than left as "can't tell".
- **Changed:** `cve_watch.py`: `fixed_by.<cve>.no_fix_builds` (build -> OS name). While the CVE is judged by
  build/KB, such a server is Vulnerable ("no fix released for ..."); whenever the CVE is open on it (Spotlight or
  build/KB) it's flagged `no_fix`. New `cve_watch_hosts.no_fix`; dashboard: "No fix" column, "Of which no fix"
  in Exposure x status; Pushover lines say "(no fix for its OS)".
- **Verified:** e2e, all passed, 205 checks (2 new: flagged while unassessed; still flagged once Spotlight has it
  open).
- **Not verified / open:** whether CVE-2026-105519 actually affects 2012 R2 / 2008 R2 IIS (Microsoft lists
  supported versions only). Flagging them assumes it does, which is the safe side.

### 2026-12-11, Claude for TK: CVE watch reads Falcon's 'pending' KBs as restart pending
- **Status:** pushed, not deployed.
- **Why:** TK's probe after deploying 928ad66: both live calls work (installed patches accepts the aid filter),
  installed-patch ids are KB numbers, and Falcon's only status values are `active` and `pending`. The code
  treated `pending` as not installed, so a server waiting on a restart read "can't tell".
- **Changed:** `cve_watch.py`: a listed KB that is `pending` = installed, restart pending = still vulnerable;
  `active` = fixed (unless a min_build says the running build is older). **Assumed** meaning of `pending`, from
  Falcon's separate pending-patch count. Example config note.
- **Verified:** e2e, all passed, 203 checks (pending case and failed-status exclusion updated).
- **Not verified / open:** that `pending` means "installed, awaiting restart" on every server (spot-check one
  in the console). Out-of-support OS builds in scope (2012 R2, 2008 R2) have no out-of-band KB and read
  "can't tell" for CVE-2026-105519.

### 2026-12-11, Claude for TK: CVE watch reads sensor, build and installed patches live
- **Status:** pushed, not deployed.
- **Why:** people are watching the dashboard during patching; TK wants it as close to real time as the sources
  allow, not waiting on the nightly copies.
- **Changed:** `cve_watch.py` now asks Falcon each run, for just the watched servers, for sensor last seen and
  Windows build (Hosts) and for installed KBs and reboot-required (Spotlight installed patches, aid filter, 50
  per call). Per server, whatever a live call doesn't return falls back to the nightly copy; a refused call makes
  the run partial. LogicMonitor and Hadrian stay nightly (they don't move within the day). New
  `cve_watch_hosts.reboot_required`; dashboard: "Restart pending" column and a "Restart pending (vulnerable)"
  tile. `--probe` tries both live calls on a sample of five servers.
- **Verified:** e2e, all passed, 203 checks (2 new, 2 extended: live last seen beats a stale nightly one, live KB
  and restart pending, refused live call -> nightly list + partial).
- **Not verified / open:** that the installed-patches endpoint accepts `aid:[...]` as a filter (the probe says;
  if not, the nightly list is used and every run reports partial).

### 2026-12-11, Claude for TK: CVE watch judges an unassessed CVE by Windows build / installed KB
- **Status:** pushed, not deployed. Needs `fixed_by` in the live `config.yaml` (example has the server KBs).
- **Why:** Spotlight has no findings for CVE-2026-105519 yet, so every server read "no finding" for it. TK
  asked whether installed KBs could show patch state from data already collected.
- **Changed:** `cve_watch.py`: per-CVE `fixed_by` rule (min Windows build revision per build, and/or KBs), used
  only while Spotlight has no findings for that CVE anywhere. Build is read live from Falcon each run (Hosts
  read), falling back to the nightly copy; KBs come from the nightly installed-patch list. KB installed but build
  below = restart pending = vulnerable; nothing known = can't tell, never fixed. Missing counts as Vulnerable
  (and alerts if Public). `cve_watch_cves` gains build/KB counts; dashboard shows them. `--probe` lists the
  servers' Windows builds and whether installed-patch ids look like KB numbers.
- **Verified:** e2e, all passed, 201 checks (7 new: live build over nightly, restart pending, KB-only fix, build
  fix, stale sensor below the fix, pending KB ignored, rule dropped once Spotlight assesses).
- **Not verified / open:** the shape of Falcon's installed-patch ids and status values on the live tenant (the
  probe prints both); the fixed build revisions per server OS (TK to take from each KB page; only the client
  KB's 26100 build is known so far). Status filter treats anything mentioning pending/failed/missing/not as not
  installed.

### 2026-12-11, Claude for TK: CVE watch Team filter; CVE-2026-105519 joins the IIS watch
- **Status:** pushed, not deployed. The CVE itself is a live `config.yaml` change (TK); the example matches.
- **Why:** TK wants the team filter on the CVE watch dashboard, and a second exploited IIS CVE (out-of-band
  Windows update, 10 Dec) tracked alongside NemesIIS. Same servers, so same watch; the watch key stays
  `nemesiis` so history and alert state carry on.
- **Changed:** dashboard: Team variable (from `cve_watch_hosts`, so the guest role can read it), applied to every
  panel; "All" also covers progress points from before the split. Schema: `cve_watch_counts` gains `team`,
  its primary key goes (team joined the grain; plain index instead). `cve_watch.py` counts per team. Example
  config: third CVE, neutral title.
- **Verified:** e2e, all passed, 194 checks (1 new: counts split by team). Migration from the deployed table shape
  (old primary key, a row in it) run twice by hand against Postgres 18: row kept with team NULL, key dropped.
- **Not verified / open:** Grafana sending the custom all value `'__all'` unquoted for the Team variable (the e2e
  substitutes a team list, not the All path). If "All" shows no data live, that's the place to look. Whether
  Spotlight assesses CVE-2026-105519 yet (the per-CVE panel shows it).

### 2026-12-11, Claude for TK: CVE watch headline covers LogicMonitor's servers only
- **Status:** pushed, not deployed. The previous CVE watch commit was deployed by TK the same day (schema,
  dashboards pushed, checks passed; crontab not yet updated).
- **Why:** TK's `--probe` on the live install confirmed the LM category regex and that Spotlight assesses both
  CVEs, and showed the .NET Framework CVE open on most Windows hosts. "Falcon only" would have pulled in Windows
  servers that don't run IIS and buried the IIS ones in the tiles.
- **Changed:** dashboard: tiles, main table and Exposure x status cover LogicMonitor servers; "Falcon only" moved
  to its own collapsed row. `cve_watch_counts` (progress chart) counts LogicMonitor servers only. Falcon-only
  servers are still stored and still alert when Public + Vulnerable. Spotlight page size 400 -> 5000 (the
  endpoint's max, as the nightly collector uses).
- **Verified:** e2e, all passed, 193 checks (1 new: counts exclude Falcon-only). The probe also confirmed the
  Discover exposure lookup and that internal DNS answers for Hadrian's names quickly.
- **Not verified / open:** a real (non-probe) run; how many servers land Public via internal DNS, and whether
  any of those are reverse proxies.

### 2026-12-11, Claude for TK: CVE watch (every 30 min) + guest org for its dashboard
- **Status:** pushed, not deployed. Needs: deploy (creates the tables, pushes the dashboard to the main org),
  `cve_watch:` enabled in `config.yaml`, the new crontab line. The Guest org is opt-in (`grafana.guest_role`
  plus the Grafana steps in `knowledge-base/grafana-access.md`).
- **Why:** an urgent IIS CVE (NemesIIS) being mass-exploited. TK wants the IIS servers' patch status on a
  dashboard the team can open without signing in, refreshed every 30 min, with an exposure tier
  (Public / Possibly public / Internal) and a Pushover alert for Public + Vulnerable. Servers only (LM has no
  workstations).
- **Changed:** new `cve_watch.py` (own cron line, own lock, never the collector lock or `ensure_schema`;
  writes only `cve_watch_*` and its `collector_runs` row), schema (3 tables), new dashboard
  `secops-cve-watch`, `remediation_access.py` generalised to profiles (`remediation` unchanged, new `guest`),
  `push_dashboards.py` pushes to every restricted org with a token, example config/secrets, crontab, readme,
  grafana-access doc. Exposure rules and the internal-DNS match of Hadrian names are in the module docstring.
  Thresholds: `stale_sensor_days` 3 and `nat_max_hosts` 1 are **assumed**; `alert_tiers: [Public]` is **policy**
  (TK, 2026-12-11).
- **Verified:** e2e, all passed, 192 checks (26 new: every status and exposure rule, servers-only, internal DNS
  tie via localhost, per-CVE coverage, alert once / no repeat / clear on patch / re-alert on reopen, retire,
  failure alert once, `--probe` writes nothing, guest role runs the dashboard and is refused the other tables).
  Remediation access tests still pass on the refactored module. `check_identifiers.py` clean.
- **Not verified / open:** against the live APIs and data: that LM puts an IIS category in `system.categories`
  (`--probe` prints the categories; change `lm_categories_regex` if not), that Spotlight accepts the
  `cve.id:[...]` filter and has the NemesIIS CVEs yet, that Discover's managed records carry `aid` and filter on
  `internet_exposure`, and how many Hadrian names resolve in internal DNS (or how long that takes). Hosts behind a
  reverse proxy tie to the proxy, not the backend (list them in `exposure.public_hosts`). Grafana anonymous
  access not tried on the live version.

### 2026-11-24, Claude for TK: ops guide accuracy pass, new overview doc
- **Status:** pushed. Docs only, nothing to deploy.
- **Changed:** ops guide: the Remediation Grafana org is marked as not switched on yet. Per-team Servers
  copies are noted as depending on the Falcon tag sync, which isn't on cron. Azure Log Analytics is added
  to the sources table. New `knowledge-base/overview.md` covers what the tool is, what it does, how it
  works and what it enables, linked from the readme and ops guide. Readme diagram now says 9 dashboards.
- **Verified:** guide schedule against `crontab.example`, dashboard list against `grafana/`, sources
  against `collectors/`, per-team split against `server_report.py`. `check_identifiers.py` clean.
- **Not verified / open:** whether any `Team-` tags exist on the live tenant (if they do, some per-team
  folders will already be populated). When the tag sync or the Remediation org goes live, update the
  ops guide and the overview's "Built but not switched on yet" section.

### 2026-11-23, Claude for TK: Hadrian risks ignored in the console no longer count as open
- **Status:** pushed, not deployed. Takes effect on the first Hadrian run after deploy (every risk is
  re-read each night, so the existing rows flip then).
- **Why:** when Hadrian can't validate a fix itself (e.g. it can't read the version), the only way to close
  the risk in its console is Ignore. Live API check: that's `activityStatus: Ignored` with `riskVisibility`
  still `Visible`. The collector only knew Open/Closed, so these fell through to OPEN, were re-confirmed
  every night and showed as unresolved in the weekly report.
- **Changed:** collector `hadrian`: Ignored -> SUPPRESSED (accepted risk). An Ignored risk with a comment
  starting `Validated:` (configurable, case-insensitive) -> FIXED, dated by the earliest such comment (TK:
  fixes checked by hand get that comment; the evidence stays in Hadrian). Comments are read
  (`GET .../risks/{id}/comments`, `risks:read`) for Ignored risks only; if that fails, they stay SUPPRESSED
  and the run is `partial`. An unrecognised `activityStatus` stays OPEN and is counted in stats. New stats
  `risks_by_state`, `risks_validated_by_comment`. Workflow in the ops guide ("Reading the numbers"). This
  replaces an interim rule pushed the same day (e289ed8: Ignored + NotFound -> FIXED): the rescan isn't
  evidence when Hadrian can't validate the fix.
- **Verified:** e2e, all passed, 166 checks (5 new: Validated comment -> FIXED dated by the earliest one;
  "validation required" / "Not validated:" notes -> SUPPRESSED; stats). The mock's comments follow the
  response shape seen live. The weekly report's external section counts only OPEN/REOPENED as open.
- **Not verified / open:** the comment-read failure path (no test). The live run after deploy: until
  `Validated:` comments are added in Hadrian, the existing ignored risks show as accepted risk, not fixed.
  Fix dates before the rollups' recompute window don't change earlier weeks' "fixed" counts. Considered
  and rejected: counting accepted risk as "resolved" (CONTRIBUTING "Keep outcomes separate"). Later idea:
  show accepted risk as its own outflow ("Risk accepted") next to Fixed.

### 2026-11-23, Claude for TK: Spotlight full pull survives dropped cursors; catch-up stays short
- **Status:** pushed (358965e). Deployed 2026-11-23 by TK with `deploy.sh` (output not reviewed here).
  Crontab reinstalled from `crontab.example` the same day after a diff (only functional change: the
  Monday 13:00 publish; previous crontab saved to `logs/crontab.bak-20261123`). Before the deploy, a
  catch-up that had started an old-code full Spotlight pull was killed, so that day's `collector_runs`
  row for it stays `running`. The weekly and servers reports for that week had already been generated and
  the 07:30 publish had run.
- **Why:** from 2026-11-21 Falcon expired the `after` cursor ("Search context expired") part-way through
  most weekly full open-vuln pulls. The retry restarted the whole multi-hour pull and failed again, the run
  overran into the morning, every job waiting on the collector lock (weekly reports, publish, backup)
  slipped, and the 10:00 catch-up re-ran the same full pull and held the lock again.
- **Changed:** collector `falcon_spotlight`: the full pull goes by `created_timestamp` windows (1 day
  default); a window that loses its cursor is halved and re-pulled; vanished vulns are expired only if all
  windows finished and the total is within 5% of Falcon's own count. If a window still fails at the
  minimum width, the run falls back to an incremental + closed pull, expires nothing and reports
  `partial` (alerted, not retried by the catch-up). `collect.py --catch-up` / `run_collector.sh
  --catch-up` never do a full pull. `falcon_client`: `cursor_retry_wait` configurable. `crontab.example`:
  second Monday publish at 13:00. Example config, readme, ops guide.
- **Verified:** e2e, all passed, 161 checks (7 new: windowed full pull and expiry, window split on a
  dropped cursor, fallback to incremental with nothing expired, total cross-check, catch-up incremental
  only). Mock only: it implements the window filter and the 404 the way the live logs show them.
- **Not verified / open:** against the real API: that Spotlight's combined endpoint honours
  `created_timestamp:>=` / `<` bounds as the mock does (if not, the total cross-check stops any expiry and
  the run goes `partial`), that `meta.pagination.total` is an exact count for millions of records, and
  whether Falcon's cursor drops are about time, load or record count (a catch-up dropped one after well
  under an hour). The first full pull after deploy (next Saturday, or the next night if the last good full
  is 8+ days old) is the real test: look for `full_pull_windows`, `full_pull_splits` and `falcon_total` in
  its stats. Full pulls are still long, so a full-pull Monday still delays the weekly reports. The first
  new-code full pull is the night of 23-24 Nov 2026 (forced: the last good full is 8+ days old).

### 2026-11-20, Claude for TK: doc catch-up before leave
- **Status:** pushed, docs only. Nothing to deploy.
- **Changed:** readme: feed table adds `checkpoint_hec_flow` and `logicmonitor`; eight dashboards, not seven,
  with the preview dashboard listed; clone URL; a "Notifications" section (what alerts, config keys, test
  command); how to check what's deployed. Ops guide: LogicMonitor and mail-flow sources, monthly scorecard
  in reports and schedule, patch compliance and preview dashboards, drill-downs, and a short "While the owner
  is away" section (nobody else operates or fixes it; check freshness before quoting; don't touch the server).
  Statuses below for f3f85e4 and 2053c10 corrected to pushed.
- **Verified:** alert triggers, thresholds and `deploy.sh` steps read from `notify.py`, `config.yaml.example`
  and `deploy.sh`; cron times from `crontab.example`. Identifier check (pre-commit hook).
- **Not verified / open:** deployed commit unknown: no deploy has been logged here since 2026-11-16, so every entry from then on says "not
  deployed".

### 2026-11-19, Claude for TK: Remediation org access (restricted DB views, two-org dashboard push)
- **Status:** pushed (f3f85e4), not deployed. Inactive until `grafana.remediation_role` is set and the
  role exists.
- **Changed:** Schema (`db_schema.py`: sets the `remediation` schema aside before the DDL and rebuilds it last,
  in the same transaction), rollups (`rollup_daily_metrics.py`: the `dash_*` swap drops and recreates its
  remediation views), new `remediation_access.py`, `grafana/push_dashboards.py` (pushes the three remediation
  dashboards to a second org with `grafana.remediation_api_token`), e2e, example configs, readme section 9,
  ops guide access table, `knowledge-base/grafana-access.md` (decisions, rollout, nested groups).
  Decisions (TK): one Remediation org; servers, cloud, external and unsensored machines, not managed
  workstations; upgrade Grafana first.
- **Verified:** e2e, all passed, 154 checks. As a restricted role: 72 queries from the three dashboards run;
  identity, alerts, email, action log and `public.assets` are refused; no managed workstation is visible;
  access survives `ensure_schema` and the `dash_*` rebuild. Two-org push tested against a local fake Grafana
  (main got 9 dashboards, remediation 3, each with its own data source).
- **Not verified / open:** a real Grafana with two orgs; prod's Postgres version (the `REVOKE CREATE ON
  SCHEMA public` step matters below 15); Entra setup. The `set_aside` / rebuild runs on every script start:
  cheap (22 views), but it does mean DDL on every collector run while the role is configured.

### 2026-11-19, Claude for TK: Preview dashboard; Grafana access design for remediation teams
- **Status:** pushed (2053c10), not deployed. `deploy.sh` pushes the new dashboard with the rest.
- **Changed:** Grafana dashboards. New `secops-preview` ("SecOps preview: new visuals"): feed health as a
  status-history grid (last run per collector per day; an `EdgeBlocked` error shows as "Blocked by vendor"),
  patch status by team as stacked bars, critical+high opened vs fixed per week as bars, and annotations (Patch
  Tuesday, first data per feed, impact action log) on an open critical+high trend. `dashboard()` takes
  `annotations`. Docs: `knowledge-base/grafana-access.md`, a design for Entra SSO with a separate Remediation
  org and a restricted Postgres login. Nothing is built for that yet; the decisions are listed in the doc.
- **Verified:** every preview query and annotation runs on the demo DB; the team bands sum to each team's
  server count. e2e passes, 234 dashboard queries. The grant list in the doc is generated from the Servers,
  Patch compliance and Vulnerability Management dashboard SQL.
- **Not verified / open:** rendering in Grafana 10.2.6 (status-history and barchart options). The demo has one
  night of collector runs and almost no team data, so the preview only means much on prod. Annotation queries
  aren't covered by e2e (they're dashboard-level, not panels).

### 2026-11-19, Claude for TK: Drill-downs on four more dashboards
- **Status:** pushed (7a2bfcb), not deployed.
- **Changed:** Grafana dashboards, e2e. Generic helpers in `build_dashboards.py` (`drill_links`, `focus_case`,
  `textbox_var`, `site_links`); patch compliance moved onto them, and its "Top missing fixes" counts now drill
  too (new hidden `pfix`). New "behind a number" panels: Servers (OS-version counts, top missing fixes,
  applications), Vulnerability Management (KEV CVE -> hosts; top products -> hosts, live, 30-day last-seen
  window = `reporting.days_last_seen` default), Worklist (sensors not reporting / missing a sensor by site;
  Hadrian triage title -> assets). Overview site scorecard: the site and its counts open the matching dashboard
  filtered to that site. Every drill panel says how to export CSV (Inspect -> Data).
- **Verified:** demo DB: 210 linked cells, 0 mismatches where the cell is a server/host/asset count, and no
  non-zero cell opens an empty list. e2e passes, 229 dashboard queries.
- **Not verified / open:** clicking in Grafana 10.2.6 (as for the patch compliance drill). If prod's
  `reporting.days_last_seen` isn't 30, the product drill's window should follow it. Product drill is live,
  the table is last night's snapshot, so totals can differ by a day's churn.

### 2026-11-19, Claude for TK: Patch compliance drill-down
- **Status:** pushed, not deployed (needs the rebuilt dashboard imported into Grafana).
- **Changed:** Grafana dashboards (`build_dashboards.py`, `secops-patch-compliance.json`), e2e. Counts in
  "By patch group" and "By team" are links that reopen the dashboard with hidden textbox variables
  `pgroup` / `focus` set and the new "Servers behind a number" panel full screen (`viewPanel=<id>`). Each
  focus (`PC_FOCUS`) is the same condition its column counts.
- **Verified:** on the demo DB, every group and team cell's count equals the drill panel's row count
  (32 cells, 0 mismatches; thin data, one group, nothing overdue). e2e passes, 226 dashboard queries.
- **Not verified / open:** clicking in a real Grafana. Prod is 10.2.6 (pre-Scenes), so a numeric
  `viewPanel` should work; `${__data.fields[...]:percentencode}` and `${site:queryparam}` with "All" are
  untested there.

### 2026-11-19, Claude for TK: Sample reports refreshed
- **Status:** pushed, not deployed (samples only, nothing to deploy).
- **Changed:** Report comparison samples. All seven `reports/sample-*` files were regenerated with
  `tests/demo_samples.py` (week 46, as at 19 Nov).
- **Verified:** with the fixed seed, current-state counts are unchanged from the previous samples. Only dates
  and period activity moved: week 46, alerts 32/34, opened findings +199%, critical MTTR 0.9 d (95%),
  impact Day 0 = 5 Oct, with action-log outcomes split into remediated, accepted and done-without-evidence.
  `check_identifiers.py` clean.
- **Not verified / open:** nothing beyond the usual: samples aren't checked against prod.

### 2026-11-18, Claude for TK: Servers report per owner team
- **Status:** pushed, not deployed.
- **Changed:** Servers report (`server_report.py`), publishing (`publish.py`), tests, docs. After the region set,
  the weekly run writes one copy per `FalconGroupingTags/Team-<Name>` tag found on active servers, plus
  `Unassigned` (no Team- tag), to `reports/servers-<date>/owners/<Name>/`. Pages 1-3 and the workbook are cut
  to that team; page 4 (No sensor) stays region-only because unmanaged machines carry no tags. A server with
  two teams is in both. `publish.py` sends them to `Servers/Owners/<Name>/<date> <Name> Servers Report.*`; the
  region copy stays in `Servers/Weekly/`. `--no-teams` gives the old behaviour.
- **Verified:** `tests/run_e2e.py` all passed (new section: folders per tag, two-team server in both, untagged DC
  in Unassigned, region unchanged, publish paths and `--sets servers` dry run). `tests/demo_samples.py` before
  and after on the same day: the region Servers sample differs only in its title ("Whole region" added); no
  numbers moved. Identifier check clean.
- **Not verified / open:** PDF rendering per team (e2e runs `--no-pdf`); run time with many teams on the live
  install (one Chromium render each). Teams come from Falcon tags, so they're as current as the last tag
  sync plus the next `falcon_hosts` pull.

### 2026-11-17, Claude for TK: HEC collectors stop for the day on a CDN block
- **Status:** pushed (c05c95c), not deployed. Includes `tools/hec_probe.py`, the support-ready probe.
- **Changed:** collectors (`checkpoint_hec`, `checkpoint_hec_flow`), tests. An HTML 403 from Check Point's CDN
  (CloudFront in front of the API) now writes `logs/.hec-blocked` (local date + CloudFront request ID).
  The flow collector's other worker threads stop at once, and both collectors skip without calling the API
  for the rest of that local day, so the 10:00 catch-up doesn't add to the block. The next night's run tries
  again and clears the marker. Config `checkpoint_hec.block_marker` overrides the path.
- **Verified:** `tests/run_e2e.py` all passed, with a new edge-block section against the mock (marker
  contents, one request before stopping, flow workers stop, same-day skip sends nothing, next day recovers).
  Identifier check clean.
- **Not verified / open:** the real block page's request ID line is matched from a truncated paste
  (`Request ID: ...`; the `x-amz-cf-id` header is tried first). Skipped runs still record `error`, so the
  catch-up's Pushover alert repeats the reason; intended, but say if it's noise. Request volume (the likely
  cause) is unchanged: throttling `checkpoint_hec_flow` is still to do.

### 2026-11-16, Claude for TK: server patch compliance dashboard
- **Status:** pushed to `main`. Not deployed (owner pulls and deploys on the separate network).
- **Changed:** `lm_devices.team` from new `collectors.logicmonitor.team_property` (normalised "A, B"); tag sync reads
  it, `falcon_tag_sync.team_property` kept as a fallback. Views `server_patch_compliance` (one row per active Falcon
  server: SCCM schedule state from LogicMonitor + status from Falcon's last confirmed patch) and
  `server_patch_compliance_status` (sort order, on-track, judged). New dashboard `secops-patch-compliance`
  (Team variable; tiles, status, by patch group, by team, overdue, behind, top fixes, schedule problems, all
  servers). `dashboard()` takes extra template variables. Ops guide "Reading the numbers" row, readme table.
  Touches: collectors, schema, Grafana (new dashboard only; the others regenerate unchanged), tools, tests, docs.
- **Verified:** `tests/run_e2e.py` all pass (new section: overdue, behind, reboot pending, in window, stale
  deployment, teams combined; dashboard SQL now also runs template-variable queries). Every panel query run against
  real Falcon + LogicMonitor data in a throwaway local database (since dropped); fixed the per-group summary picking
  a stray old window.
- **Not verified / open:** thresholds are **assumed** (35 days = monthly cycle, 45 days = stale deployment), no
  policy yet. Not looked at in a running Grafana. No trend over time yet (needs a nightly snapshot). Falcon's
  "last patch confirmed" as proof of patching in the window is unconfirmed: spot-check a few overdue servers.

### 2026-11-16, Claude for TK: LogicMonitor collector and Falcon server tag sync
- **Status:** pushed to `main` in two commits (impact outcomes; LogicMonitor collector + tag sync). Not deployed:
  the live install is on a separate network; the owner pulls and deploys. Claims on schema, impact and Grafana from
  2026-11-11 released.
- **Changed:** `collectors/logicmonitor.py` (new, read-only, LMv1) -> `lm_devices` + view `lm_device_patch`
  (schema); SCCM update group, tier/subgroup and current deployment window from custom properties; only
  `keep_properties` stored, credential-like names always dropped. `tools/falcon_tag_sync.py` (new): the one vendor
  writer, approved by the owner today and recorded in AGENTS.md rule 4. Adds/removes only `Patch-*` / `Team-*`
  grouping tags on Falcon servers; dry run by default, `--host` pilot, `max_changes` cap, refuses stale
  LogicMonitor data, own API client (Hosts: Write). `FalconClient.patch` added for it. Config/secrets examples,
  readme, commented daily cron line. Touches: collectors, schema, tools, tests, docs.
- **Verified:** `tests/run_e2e.py` all pass on a local Postgres 18 container (new LogicMonitor and tag-sync sections:
  paging, LMv1 signature, site via Falcon twin, timezone, property allowlist, retire, plan/cap/pilot/apply/stale).
  Read-only collector run and tag-sync dry run against the real APIs into a throwaway local database (since dropped):
  join to Falcon servers works for nearly all SCCM-grouped devices; duplicate LogicMonitor entries resolved by the
  merge rule. Identifier check clean.
- **Not verified / open:** the Falcon tag PATCH request shape and allowed tag characters (mock only; pilot with
  `--host` first). SCCM raw times assumed local (`patch_timezone`). `Patch-None` may include SCCM-sync misses, not
  only ungrouped servers.

### 2026-11-16, Claude for TK: impact outcomes now e2e-verified
- **Status:** committed and pushed with the entry below's work (first of the two commits).
- **Verified:** `tests/run_e2e.py` all pass including "impact action log outcomes" (10 cases + report render).
- **Not verified / open:** `tests/demo_samples.py` before/after comparison still not run; the live workbook headings
  note in the 2026-11-11 entry still applies.

### 2026-11-11, Claude for TK: impact report keeps outcomes separate (redesign step 1)
- **Status:** local, uncommitted. Claims held on impact, schema and Grafana until the e2e suite has run.
- **Changed:** one shared rule, `impact_spec.OUTCOME_SQL`, used by both the report and the dashboard. Every action
  is exactly one of: remediated (Done + closed date + ticket ref or evidence), Done with no evidence, risk accepted,
  risk accepted needing review (review date passed, or approver/date missing), or open. Impact report page 1 swaps
  "Resolved" for a factual headline plus Remediated / Risk accepted / Open / Awaiting owner tiles, and its table
  shows the outcome. The Grafana impact stats and table follow the same rule. The action log gains Evidence,
  Approved by, Reason accepted and Review date columns (`db_schema` ADD COLUMN IF NOT EXISTS, template and loader).
  Older workbooks still load. Demo data covers every outcome. Ops guide "Reading the numbers" gains the policy row.
  Touches: impact, schema, Grafana (impact dashboard only), tests.
- **Verified:** syntax; `build_html` rendered from fake actions without a DB (headline and tiles reconcile to
  10 items); template headings; dashboard JSON regenerated (only `secops-impact.json` changed); identifier check clean.
- **Not verified / open:** `tests/run_e2e.py` (new "impact action log outcomes" section: the SQL rule over 10 cases,
  plus a report render) and `tests/demo_samples.py` before/after. Both need Postgres; waiting on a container engine
  on the Mac. On the live action log workbook, the four new column headings have to be added by hand (the
  loader doesn't edit the workbook). Until then, existing accepted risks show as "approver or review date missing"
  and Done items with no ticket ref as "no evidence". That's intended, but expect the first report to show more
  attention items than before.

### 2026-11-11, Codex for TK: report redesign comparison spike
- **Status:** local only; no push or deployment. Comparison artifacts are untracked under `spikes/report-redesign-2026-11-11/`.
- **Changed:** added static alternatives for weekly executive page 1, impact outcomes and scorecard context; no report logic changed. Claimed and released the sample/report area during this spike.
- **Verified:** compared displayed values and dates with committed fictional `reports/sample-*` artifacts; impact statuses reconcile to 10 actions and scorecard retains nine measures. `tools/check_identifiers.py --all` is clean.
- **Not verified / open:** browser/print rendering, snapshot-measure denominators, and whether the proposed layouts answer reviewers' needs. No DB, vendor API, generator or e2e suite used.

### 2026-11-11, Claude for TK: coordination file added
- **Status:** pushed to `main` (docs commit "Agent rules, coordination file and report-writing rules").
- **Changed:** added this file, adapted from the fireground-sim project's version, plus AGENTS.md
  (rules and a brief to hand on, imported by CLAUDE.md) and "Writing reports" in CONTRIBUTING.md.
  Linked from the readme. Docs only, no code touched.
- **Note:** TK does most of the work here. These docs set out what should happen and how things should
  behave; adopt the process as people join, not before.
- **Verified:** identifier check clean.
- **Open:** the sample-report comparison in rule 5 hasn't been tried as a before/after check yet.
  Confirm it's practical the first time a report change needs it.

## 2026-12-22 — Falcon writer tools: say which API client and scope on a 401/403

First live `falcon_group_sync.py --rules` died with a raw traceback on a 403 ("scope not permitted"), which
didn't say which API client it had used or what scope to add. `collectors/falcon_client.access_problem()`
turns a 401/403 into one line naming the client (which secrets.yaml block, or the collectors' read-only
fallback) and the scope needed. Group sync: on the read (exit 2) and on --apply (stops at the first
refusal rather than failing every group). Tag sync: on --apply. The known Risk-NoPatch group value now
follows falcon_tag_sync.risk_nopatch_days, so changing the days doesn't orphan the group. e2e: mock
`DENY` set returns Falcon's 403 body; four new checks.

## 2026-12-22 — Role- tags from an allow-list

- **Why:** TK approved the `Role-` prefix on 2026-12-12; today: build it, allow-list only, for Falcon host groups.
- **Changed:** `tools/falcon_tag_sync.py`: `role_tags: [..]` (empty = off). Tags come from current `server_roles`
  rows on servers / DCs with a sensor; a server can carry several. Only the listed `Role-<Name>` values are
  managed (`is_managed(..., exact=)`), so hand-made Role- tags and roles taken off the list are never touched.
  Refuses on an unknown role name (typo) or a failed / stale `server_roles` run (ok or partial within
  `max_roles_age_hours`; partial retires nothing). Prints per-role counts and how many rest on LogicMonitor
  evidence alone. `tools/falcon_group_sync.py`: with `Role-` in `tag_prefixes`, groups for the allow-listed roles
  are planned up front, spelt as the role is. AGENTS.md rule 4, readme, config example.
- **Verified:** e2e 329 checks pass (5 new). Identifier check clean.
- **Not verified:** live server_roles data quality per role; Falcon tag case sensitivity in group rules.

## 2026-12-22 — role_probe.py --candidates: find roles not defined yet

- **Why:** TK: detect things that might be a role, assess, then add from a short list.
- **Changed:** `tools/role_probe.py --candidates` (read-only, names and counts only): installed apps (Discover,
  grouped by product with version numbers dropped), process starts on servers over `--days` (NG-SIEM
  ProcessRollup2, searched in chunks of server aids), and LogicMonitor categories, each minus whatever a
  defined role already matches, anything on more than `max_share` / fewer than `min_servers` servers, and a
  generic noise list. Each row: servers, how many have no role yet, and the role they most often have (a
  component of a known role vs a gap). Config `role_probe.candidates`. Noise list kept generic (no
  hypervisor / product names); site-specific noise goes in `ignore`.
- **Verified:** e2e 331 pass (2 new): grouping across versions, role-matched / noise / rare / workstation-only
  left out, role processes left out, max_share. Identifier check clean.
- **Not verified:** live NG-SIEM query size with 200 aids per `in()`, and result volume; Discover record count
  on the live tenant (the probe stops at 500000).

## 2026-12-23 — ops guide: allowing a blocked USB device

TK tested Device Control: a CID-wide exception under Any class does not unblock a USB stick; under Mass storage with
the serial blank it does, and only in the CID where it is made (changes take a while to reach PCs). Ops guide gets a
short how-to: IDs from the block event (dashboard shows hex, Falcon wants decimal), class, format, save, re-plug.

## 2026-12-23 — Device Control reference + USB allow-request one-pager

- `knowledge-base/falcon-device-control.md`: our own summary of the vendor Device Control doc (policies, classes,
  exception precedence and formats, CID-wide scope, wildcards, data sources, limits, troubleshooting) plus tested
  findings (Any class does not unblock a stick; changes take a while). The vendor PDF stays out of the repo.
- `knowledge-base/usb-allow-requests.md`: one-pager for ICT staff. Owner decisions 2026-12-23: two routes only,
  device allow by VID + PID (preferred, e.g. medical devices, fleet-wide) or host bypass by grouping tag
  `DeviceControl-Bypass` -> dynamic group -> permissive policy; no user-based exceptions. Suggests the bypass
  policy be Monitor only so use stays visible. Ops guide section now points at both.
- e2e: 328 pass; the 3 known date-dependent failures (before ~11:00 AEDT) only. Docs-only change.

## 2026-12-23 — USB one-pager: the real AllowUSB tag and use cases

Owner: the host route is the existing grouping tag `AllowUSB` (FalconGroupingTags/AllowUSB) that puts the PC in a
dynamic group permitting USB, e.g. PCs ingesting radiology images from third parties on USB/DVD. Device route split:
broad (medical devices, known vendors: VID + PID or vendor only, no serial) and particular (organisation-issued
devices: Combined ID with serial, or a serial pattern). Placeholder tag name and setup steps removed. e2e: 328 pass,
the 3 known date-dependent failures only; docs-only.

## 2026-12-23 — USB one-pager: only mass storage is restricted

Owner: Device Control restricts mass storage only; other device types are allowed. One-pager says so up front,
always puts exceptions under Mass storage, and narrows the medical example to devices that present as storage.
Docs-only; e2e as before (328 pass, 3 known date-dependent failures).

## 2026-12-23 — USB one-pager made standalone for a work instruction

Owner will lift it into a work instruction / service desk solution: links to other docs and the SecOps dashboard
removed, Device Manager (hex IDs) given as the alternative source with the decimal conversion, and the owner-tested
delay (about 5 minutes or less) used in place of "a while" here and in the reference notes. Docs-only.

## 2026-12-23 — USB one-pager: Device Manager IDs come from the Parent property

Owner found VID/PID under the disk's Parent, not Hardware Ids. Correct: a stick's disk device sits on USBSTOR, whose
Hardware Ids carry vendor/product names; the numeric VID/PID and serial are on the parent USB device. One-pager now
says Parent, warns off the USBSTOR names, and notes a serial containing & is made up by Windows. Docs-only.

## 2026-12-23 — USB one-pager: who actions it, approval, risk-ranked routes

Owner: Cyber Security actions every request in Falcon, after sign-off from both approvers in the approval path
(role titles kept out of the public repo). Route table now ranked by risk (Low: one device / issued batch by serial;
Medium: one model by VID+PID, High if a common consumer model; High: whole vendor, AllowUSB host tag) with "pick the
lowest-risk route that meets the need". Docs-only.

## 2026-12-23 — USB one-pager: AllowUSB host tag is emergency only

Owner: route B is the nuclear option, emergency only. Table row now "Highest: emergency only" with an urgent-need
example; 2B requires a removal date in the ticket, removal when the emergency ends, moving ongoing needs to route A,
and a regular sweep for leftover tags. Docs-only.

## 2026-12-23 — USB one-pager: urgent requests and interim status

Owner: Cyber Security has standing approval to judge and act on clinically or business-urgent requests; routine
requests go through the approval path. Review periods are not set yet, so the page is marked interim and the
removal date says "shortest period that covers the need" until a standard is confirmed. Docs-only.

## 2026-12-23 — USB one-pager: AllowUSB has approved standing uses as well as emergencies

Owner: route B is not emergency only; media ingest workstations and technician laptops that deliver firmware are
genuine standing cases. Split into B1 (approved standing use, review date) and B2 (emergency, removal date), both
Highest risk; leftover-tag sweep checks for a B1 record or open B2 ticket. Docs-only.

## 2026-12-23 — Gradient cells stuck on one colour

Owner: the Patch Tuesday cohort percentages stayed red whatever the progress. Grafana scales a continuous colour
scheme to the min and max of every numeric field in the table, so the Findings count set the range and every
percentage sat at the bottom of it. `bg()` now takes `minmax` (cohort % columns pinned to 0-100) and otherwise sets
`fieldMinMax` so each column scales to itself; empty cells (cohort windows not yet elapsed) map to transparent.
Applies to every `bg()` column on all dashboards. Checked statically and by e2e; not yet viewed in live Grafana
(`fieldMinMax` needs Grafana 10.2 or later; older versions ignore it).

## 2026-12-23 — Cohort targets and stuck-after-60-days

Owner: gradient colours on the cohorts didn't say whether a figure was good enough; wanted fair targets (not praise
for 60% at 30 days, not red for missing 95%) and a view of the tail. `impact_spec.COHORT_TARGETS` holds per-window
amber/green bands (14 d 50/70, 30 d 75/90, 60 d 85/95; 7 d and "so far" uncoloured), used by the dashboard table and
the monthly impact report's shading. Kept in code, not config.yaml: dashboards are built in the repo, not on the
server. New `patch_cohort_stuck` table (impact.py cohorts, cohorts 60+ days old): per host, findings open at day 60
and still open now, expired left out so it reconciles to findings - expired - closed_60. New "Stuck after 60 days"
section on the impact dashboard: totals, hosts holding 80%, by check-in/type, by site (with the 60-day band), host
list. Adds one extra scan per 60-day-old cohort to the nightly impact run. e2e: seeded cohort, reconciliation,
bands, panel and report checks (339 passing). Not yet run against live data.

## 2026-12-23 — Stuck after 60 days: server team breakdown

Owner asked for the server team view. New "Stuck servers by team" panel and a Team column (servers only) on "Stuck
hosts". Teams come from LogicMonitor (lm_devices.team, matched by short hostname) directly rather than from
server_patch_compliance, whose seen-in-7-days filter would drop the silent servers that make up the tail. A server
in two teams counts in both. Dashboard-only; e2e 341 passing.
