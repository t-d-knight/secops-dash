#!/usr/bin/env python3
"""
Dashboard-as-code for the SecOps dashboards. Edit the panel
definitions here and re-run; the generated JSON is committed alongside so it
can be imported without running anything.

  python3 grafana/build_dashboards.py          # writes grafana/secops-*.json + vuln-dashboard.json

Every dashboard shares the `secops` tag (they link to each other, keeping
$site and the time range) and the same conventions:
severity is red -> orange -> amber -> yellow, never green; green only ever
means a genuinely good number (coverage, pass rate, things closed). One
exception, the owner's (2026-12-30): vulnerability age runs green (new, under
a week) to deep red (90+ days).

SQL notes: '${__from:date}' / '${__to:date}' bound date-based panels;
$site is the multi-select site variable (sourced from dim_site).
"""
import json
import os
import sys
from urllib.parse import quote

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import discovery_classes as dc
import sensor_health as sh
import impact_spec
import usb_categories as uc
import vuln_age
from email_types import BULK_EVENT_TYPES, THREAT_EVENT_TYPES, sql_in

DS = {"type": "postgres", "uid": "${DS_POSTGRESQL}"}
HERE = os.path.dirname(os.path.abspath(__file__))

SEV_COLORS = {"Critical": "red", "High": "orange", "Medium": "dark-yellow", "Low": "yellow",
              "critical": "red", "high": "orange", "medium": "dark-yellow", "low": "yellow", "info": "blue"}
# Whole days of the picked range, in the database's time zone. Grafana's ${__from:date} / ${__to:date} are UTC
# ISO strings ("...T13:00:00.000Z"): a plain ::date takes the UTC date, so on a database in a zone ahead of UTC
# everything after local midnight dropped off every chart until the UTC date caught up (11:00 in summer,
# found 2026-12-13 on the CVE watch progress chart). Casting to timestamptz first converts to local time.
IN_RANGE_TS = ("{col} >= date_trunc('day', '${{__from:date}}'::timestamptz) "
               "AND {col} < date_trunc('day', '${{__to:date}}'::timestamptz) + interval '1 day'")
IN_RANGE_D = ("{col} BETWEEN ('${{__from:date}}'::timestamptz)::date "
              "AND ('${{__to:date}}'::timestamptz)::date")


def rng_ts(col):
    return IN_RANGE_TS.format(col=col)


def rng_d(col):
    return IN_RANGE_D.format(col=col)


class Builder:
    def __init__(self):
        self.panels = []
        self.y = 0
        self.x = 0
        self.row_h = 0
        self.next_id = 1
        self.current_row = None

    def _id(self):
        self.next_id += 1
        return self.next_id

    def _place(self, w, h):
        if self.x + w > 24:
            self.y += self.row_h
            self.x = 0
            self.row_h = 0
        pos = {"x": self.x, "y": self.y, "w": w, "h": h}
        self.x += w
        self.row_h = max(self.row_h, h)
        return pos

    def newline(self):
        if self.x:
            self.y += self.row_h
            self.x = 0
            self.row_h = 0

    def add(self, p):
        if self.current_row is not None and self.current_row["collapsed"]:
            self.current_row["panels"].append(p)
        else:
            self.panels.append(p)
        return p

    def row(self, title, collapsed=False, note=None):
        """A section. `note`: one or two lines under the header saying what the section is
        and its main caveat (rows can't carry a description themselves); per-panel
        definitions go in the panel descriptions (the hover i)."""
        self.newline()
        r = {"id": self._id(), "type": "row", "title": title, "collapsed": collapsed,
             "gridPos": {"x": 0, "y": self.y, "w": 24, "h": 1}, "panels": []}
        self.panels.append(r)
        self.current_row = r
        self.y += 1
        if note:
            self.text(note, h=2)
        return r

    def text(self, content, w=24, h=5):
        return self.add({"id": self._id(), "type": "text", "title": "", "gridPos": self._place(w, h),
                         "options": {"mode": "markdown", "content": content}})

    def _panel(self, ptype, title, sql, w, h, fmt="table", defaults=None, overrides=None, options=None,
               description=None):
        p = {"id": self._id(), "type": ptype, "title": title, "gridPos": self._place(w, h), "datasource": DS,
             "fieldConfig": {"defaults": defaults or {}, "overrides": overrides or []},
             "options": options or {},
             "targets": [{"refId": "A", "format": fmt, "rawQuery": True, "editorMode": "code", "rawSql": " ".join(sql.split())}]}
        if description:
            p["description"] = description
        return self.add(p)

    def stat(self, title, sql, w=4, h=4, unit="short", thresholds=None, description=None, decimals=None,
             color=None):
        d = {"unit": unit}
        if decimals is not None:
            d["decimals"] = decimals
        if thresholds:
            d["thresholds"] = {"mode": "absolute", "steps": thresholds}
            d["color"] = {"mode": "thresholds"}
        elif color:
            d["color"] = {"mode": "fixed", "fixedColor": color}
        return self._panel("stat", title, sql, w, h, defaults=d, description=description,
                           options={"reduceOptions": {"calcs": ["lastNotNull"]},
                                    "colorMode": "value" if thresholds or color else "none", "graphMode": "none"})

    def delta(self, title, sql, w=6, h=4, suffix=None, decimals=0, description=None):
        """Change-over-time tile. Every one counts a bad thing, so any rise is red and any
        fall (or no change) green. suffix " pts" for differences between percentages."""
        return self.stat(title, sql, w=w, h=h, unit=f"suffix:{suffix}" if suffix else "short", decimals=decimals,
                         thresholds=[{"color": "green", "value": None}, {"color": "red", "value": 0.000001}],
                         description=description)

    def ts(self, title, sql, w=12, h=8, unit="short", colors=None, stack=False, bars=False, description=None,
           minmax=None):
        custom = {"fillOpacity": 15}
        if stack:
            custom["stacking"] = {"mode": "normal"}
        if bars:
            custom.update({"drawStyle": "bars", "fillOpacity": 80})
        ov = [{"matcher": {"id": "byName", "options": n},
               "properties": [{"id": "color", "value": {"mode": "fixed", "fixedColor": c}}]}
              for n, c in (colors or {}).items()]
        d = {"unit": unit, "custom": custom}
        if minmax:
            d["min"], d["max"] = minmax
        return self._panel("timeseries", title, sql, w, h, fmt="time_series",
                           defaults=d, overrides=ov, description=description,
                           options={"legend": {"displayMode": "list", "placement": "bottom"}})

    def table(self, title, sql, w=24, h=9, overrides=None, description=None, links=None):
        ov = list(overrides or [])
        for col, url in (links or {}).items():
            ov.append({"matcher": {"id": "byName", "options": col},
                       "properties": [{"id": "links", "value": [{"title": "Open", "url": url, "targetBlank": True}]}]})
        return self._panel("table", title, sql, w, h, overrides=ov, description=description,
                           options={"showHeader": True, "footer": {"show": False}})

    def donut(self, title, sql, colors, w=8, h=8, description=None):
        """Donut from a one-row query: each column is a slice, in column order, coloured by `colors`
        (column -> colour). Legend on the right with each slice's count and share."""
        ov = [{"matcher": {"id": "byName", "options": n},
               "properties": [{"id": "color", "value": {"mode": "fixed", "fixedColor": c}}]} for n, c in colors.items()]
        return self._panel("piechart", title, sql, w, h, defaults={"unit": "short"}, overrides=ov,
                           description=description,
                           options={"pieType": "donut", "displayLabels": ["percent"],
                                    "reduceOptions": {"values": False, "calcs": ["lastNotNull"], "fields": ""},
                                    "legend": {"displayMode": "table", "placement": "right", "showLegend": True,
                                               "values": ["value", "percent"]},
                                    "tooltip": {"mode": "single"}})

    def bars(self, title, sql, w=8, h=8, unit="short", thresholds=None, minmax=None, description=None):
        d = {"unit": unit}
        if minmax:
            d["min"], d["max"] = minmax
        if thresholds:
            d["thresholds"] = {"mode": "absolute", "steps": thresholds}
            d["color"] = {"mode": "thresholds"}
        return self._panel("bargauge", title, sql, w, h, defaults=d, description=description,
                           options={"displayMode": "gradient", "orientation": "horizontal", "showUnfilled": True,
                                    "reduceOptions": {"values": True, "calcs": [], "fields": ""}})


def bg(col, mode="continuous-GrYlRd", minmax=None):
    """Gradient cell colour. Grafana scales a continuous scheme to the min and max of every numeric field in the
    table unless told otherwise, so a big count column (findings, enabled accounts) squashes the gradient into one
    colour. Pin the range with minmax (e.g. (0, 100) for percentages), or else scale to this column alone.
    Empty cells stay uncoloured."""
    props = [{"id": "custom.cellOptions", "value": {"type": "color-background"}},
             {"id": "color", "value": {"mode": mode}},
             NULL_CLEAR]
    if minmax:
        props += [{"id": "min", "value": minmax[0]}, {"id": "max", "value": minmax[1]}]
    else:
        props.append({"id": "fieldMinMax", "value": True})
    return {"matcher": {"id": "byName", "options": col}, "properties": props}


NULL_CLEAR = {"id": "mappings", "value": [{"type": "special", "options": {
    "match": "null", "result": {"color": "transparent", "index": 0}}}]}


def thresh_bg(col, steps):
    return {"matcher": {"id": "byName", "options": col},
            "properties": [{"id": "custom.cellOptions", "value": {"type": "color-background"}},
                           {"id": "thresholds", "value": {"mode": "absolute", "steps": steps}},
                           {"id": "color", "value": {"mode": "thresholds"}}, NULL_CLEAR]}


def cohort_bg(col, key):
    """Red / amber / green against impact_spec.COHORT_TARGETS for that window."""
    amber, green = impact_spec.COHORT_TARGETS[key]
    return thresh_bg(col, [{"color": "red", "value": None}, {"color": "orange", "value": amber},
                           {"color": "green", "value": green}])


def sev_cell(col="Severity"):
    return {"matcher": {"id": "byName", "options": col},
            "properties": [{"id": "custom.cellOptions", "value": {"type": "color-text"}},
                           {"id": "mappings", "value": [{"type": "value", "options": {
                               k: {"color": v, "index": i} for i, (k, v) in enumerate(SEV_COLORS.items())}}]}]}


BAD_UP = [{"color": "green", "value": None}, {"color": "orange", "value": 1}, {"color": "red", "value": 10}]
GOOD_PCT = [{"color": "red", "value": None}, {"color": "orange", "value": 80}, {"color": "green", "value": 95}]
NEUTRAL = [{"color": "text", "value": None}]
# share of enabled accounts gone stale: some churn is normal, a quarter is a cleanup job
STALE_PCT = [{"color": "green", "value": None}, {"color": "orange", "value": 10}, {"color": "red", "value": 25}]


HOVER = "Hover the **i** on any panel for exactly what it counts."


# ---------------------------------------------------------------------
#  Drill-down: click a count, get the list behind it
# ---------------------------------------------------------------------
# A count cell links back to its own dashboard with hidden textbox variables set
# (`focus` = which count, plus a key such as the patch group, OS or CVE) and the
# drill panel opened full screen (`viewPanel`; Grafana 10.x takes the numeric id).
# The drill panel's WHERE is `focus_case()`: for each focus, the same condition the
# clicked column counts, so the list always matches the number.
# reporting.days_last_seen's default: the nightly product snapshot counts open findings seen this recently
DAYS_LAST_SEEN = 30
EXPORT_HINT = "Export: panel menu (⋮) → Inspect → Data → Download CSV."


def fld(name):
    """A data-link reference to the clicked row's value in column `name`, URL-encoded."""
    return '${__data.fields["%s"]:percentencode}' % name


def textbox_var(name, label, default=""):
    """Hidden variable a drill link sets (textbox, so any value from the URL is accepted)."""
    return {"name": name, "type": "textbox", "label": label, "hide": 2, "query": default,
            "current": {"text": default, "value": default}}


def focus_case(focus_map, key_var="dkey"):
    """SQL condition: the entry of `focus_map` named by $focus. `$KEY` in an entry is the
    quoted value of `key_var`. Values arrive via :sqlstring, so quotes are escaped."""
    whens = " ".join("WHEN '%s' THEN (%s)" % (k.replace("'", "''"), v.replace("$KEY", "${%s:sqlstring}" % key_var))
                     for k, v in focus_map.items())
    return "CASE ${focus:sqlstring} %s ELSE false END" % whens


def drill_links(panel, uid, drill_id, cols, set_vars, keep=("site",), noun="these"):
    """Make each column in `cols` (column -> focus) a link that opens the drill panel.
    `set_vars`: variable -> value expression (fld(...) or a literal) for the link to set.
    `keep`: multi-value variables carried over as they are."""
    for col, focus in cols.items():
        parts = ["${%s:queryparam}" % v for v in keep]
        parts += ["var-%s=%s" % (k, v) for k, v in set_vars.items()]
        parts += ["var-focus=" + quote(focus), "viewPanel=%d" % drill_id]
        panel["fieldConfig"]["overrides"].append({
            "matcher": {"id": "byName", "options": col},
            "properties": [{"id": "links", "value": [{"title": f"List {noun} ({focus.lower()})",
                                                      "url": f"/d/{uid}/?" + "&".join(parts)}]}]})


# ---------------------------------------------------------------------
#  Exposure filter (Vulnerability Management, Servers, Server patch compliance)
# ---------------------------------------------------------------------
# asset_exposure (collectors/asset_exposure.py, nightly) holds each managed host's tier by the CVE watch's rules;
# the rollup copies it onto dash_* as exp_tier / exp_published, with Hadrian's external risks as Public.
# Owner, 2026-12-18: filter vuln management to externally exposed / published servers.
EXPOSURE_OPTS = [("All", "all"), ("Public", "public"), ("Public or possibly public", "exposed"),
                 ("Published (firewall / load balancer)", "published")]
EXPOSURE_VAR = {"name": "exposure", "type": "custom", "label": "Exposure",
                "query": ",".join(f"{t} : {v}" for t, v in EXPOSURE_OPTS),
                "options": [{"text": t, "value": v, "selected": v == "all"} for t, v in EXPOSURE_OPTS],
                "current": {"text": "All", "value": "all"}, "multi": False, "includeAll": False}
EXP_ALL = "${exposure:sqlstring} = 'all'"
EXP_LABEL = ("coalesce(xe.tier, 'Internal') || CASE WHEN xe.published THEN ' (published' || "
             "CASE WHEN 'front end' = ANY(xe.published_via) THEN ', via load balancer' ELSE '' END || ')' ELSE '' END")
EXPOSURE_NOTE = ("The **Exposure** filter is per host, from last night's run: **Public** = a firewall or load balancer "
                 "publishes it, or its own public address is in the external scan; **possibly public** = weaker "
                 "evidence (strict source list, Falcon's internet-exposure flag, a DMZ rule, a name the external scan "
                 "lists resolving to it); **Published** = a firewall rule reaches it, directly or through a load "
                 "balancer, whatever the source list. Hadrian's external risks count as Public.")


def exp_cell(col="Exposure"):
    """Colour an exposure label by its tier (the label may carry "(published ...)" after it)."""
    return {"matcher": {"id": "byName", "options": col},
            "properties": [{"id": "custom.cellOptions", "value": {"type": "color-text"}},
                           {"id": "mappings", "value": [
                               {"type": "regex", "options": {"pattern": "^Public.*", "result": {"color": "red", "index": 0}}},
                               {"type": "regex", "options": {"pattern": "^Possibly public.*",
                                                             "result": {"color": "orange", "index": 1}}}]}]}


def exp_cols(tier="exp_tier", pub="exp_published"):
    """SQL condition: the row's exposure columns match $exposure (All: everything)."""
    return (f"CASE ${{exposure:sqlstring}} WHEN 'public' THEN {tier} = 'Public' "
            f"WHEN 'exposed' THEN {tier} IN ('Public', 'Possibly public') WHEN 'published' THEN {pub} ELSE TRUE END")


def exp_aid(aid):
    """SQL condition: the Falcon host `aid` matches $exposure (asset_exposure)."""
    return (f"({EXP_ALL} OR EXISTS (SELECT 1 FROM asset_exposure xf WHERE xf.aid = {aid} "
            f"AND {exp_cols('xf.tier', 'xf.published')}))")


def exp_finding(src, aid):
    """SQL condition for a vuln_findings row: Hadrian's are Public (never 'published'), the rest by host."""
    return (f"(CASE WHEN {src} = 'hadrian' THEN ${{exposure:sqlstring}} IN ('all', 'public', 'exposed') "
            f"ELSE {exp_aid(aid)} END)")


def site_links(panel, cols):
    """Overview-style links: column -> dashboard uid, opened filtered to the clicked row's site."""
    for col, uid in cols.items():
        panel["fieldConfig"]["overrides"].append({
            "matcher": {"id": "byName", "options": col},
            "properties": [{"id": "links", "value": [{"title": "Open for this site",
                                                      "url": f"/d/{uid}/?var-site={fld('Site')}&${{__url_time_range}}"}]}]})


def dashboard(uid, title, description, b: Builder, help=None, tags=(), time_from="now-30d", extra_vars=(),
              annotations=(), nav=True):
    """`help`: panel title -> description, for panels that don't set their own -- kept
    together per dashboard so the definitions read as one glossary. `nav=False` leaves out the "secops" tag,
    so the dashboard stays reachable by link but drops out of every dashboard's SecOps menu."""
    def walk(ps):
        for p in ps:
            yield p
            yield from walk(p.get("panels") or [])
    for p in walk(b.panels):
        if p["type"] not in ("row", "text") and not p.get("description") and (help or {}).get(p["title"]):
            p["description"] = help[p["title"]]
    return {
        "__inputs": [{"name": "DS_POSTGRESQL", "label": "PostgreSQL",
                      "description": "Postgres datasource pointing at the secops_dashboard database",
                      "type": "datasource", "pluginId": "postgres", "pluginName": "PostgreSQL"}],
        "__requires": [{"type": "grafana", "id": "grafana", "name": "Grafana", "version": "10.0.0"},
                       {"type": "datasource", "id": "postgres", "name": "PostgreSQL", "version": "1.0.0"}],
        "id": None, "uid": uid, "title": title, "description": description,
        "tags": ["secops", *tags] if nav else list(tags), "timezone": "browser", "schemaVersion": 39, "version": 1,
        "editable": True, "graphTooltip": 1, "refresh": "1h",
        "time": {"from": time_from, "to": "now"}, "timepicker": {},
        "annotations": {"list": list(annotations)},
        "links": [{"type": "dashboards", "tags": ["secops"], "asDropdown": False, "title": "SecOps",
                   "includeVars": True, "keepTime": True}],
        "templating": {"list": [{
            "name": "site", "type": "query", "label": "Site", "datasource": DS,
            "query": "SELECT site_label FROM dim_site ORDER BY site_label = 'Ungrouped', site_label",
            "definition": "SELECT site_label FROM dim_site", "refresh": 1, "sort": 0,
            "multi": True, "includeAll": True, "current": {"text": "All", "value": "$__all"}}, *extra_vars]},
        "panels": b.panels,
    }


# New vs backlog rows (Overview): the Area a cell's row names, as a vuln_findings condition
BL_AREA = ("(CASE $KEY WHEN 'Critical and high vulnerabilities' THEN f.severity IN ('critical','high') "
           "WHEN 'Internet-facing risks (Hadrian)' THEN f.source = 'hadrian' ELSE true END)")

BL_VERDICT_COLOURS = {"matcher": {"id": "byName", "options": "Backlog"},
                      "properties": [{"id": "custom.cellOptions", "value": {"type": "color-background"}},
                                     {"id": "mappings", "value": [{"type": "value", "options": {
                                         "Shrinking": {"color": "green", "index": 0},
                                         "Holding": {"color": "blue", "index": 1},
                                         "Growing": {"color": "red", "index": 2},
                                         "Not enough history yet": {"color": "transparent", "index": 3}}}]}]}

# Site scorecard: active managed devices (sensor seen in 7 days) with their nightly risk counts. The same set
# the impact scorecard uses for "devices with a known-exploited vulnerability".
SC_DEVICES = ("assets a LEFT JOIN dash_asset_risk r ON r.source = 'falcon_spotlight' "
              "AND r.source_asset_id = a.source_asset_id "
              "WHERE a.source = 'falcon' AND NOT a.retired AND a.last_seen > now() - interval '7 days'")

OVERVIEW_HELP = {
    "Critical and high alerts open": "Falcon security alerts rated critical or high that nobody has closed yet.",
    "Phishing and malware emails (range)": "Phishing and malware emails Check Point caught in the selected range "
                                           "(including suspected ones), by the site they were sent to.",
    "Mail in our name passing checks (range)": "Share of mail sent using our domain names that passed the receiving "
                                               "server's checks (DMARC) in the selected range. Low usually means one "
                                               "of our own senders is set up wrongly, not that we're being spoofed.",
    "New vs backlog (selected range)": "Is the old stuff getting fixed, or only the new? **Backlog** = open "
                                       "30+ days. Open counts are from the latest nightly snapshot; **Backlog at "
                                       "start** is the first snapshot in the range (counted from when this was "
                                       "added). **Fixed: new / backlog** splits the range's fixes by how old the "
                                       "finding was when fixed; **Fixes from backlog %** is the backlog's share. A "
                                       "backlog grows every night that new findings pass 30 days unfixed, so "
                                       "**Shrinking** needs backlog fixes to outpace that. Band as above: within "
                                       "5% (at least 1) = Holding. Click **New open** for the devices holding them; "
                                       "**Backlog open** or **Fixed: backlog** for the backlog by site.",
    "Backlog: open 30+ days": "Open findings 30+ days old, per nightly snapshot (from when this was added). Rising "
                              "= new findings are aging into the backlog faster than old ones are fixed.",
    "Fixed per week: new vs backlog": "Fixes per week, split by how old the finding was when fixed. Mostly blue = "
                                      "we're keeping up with new findings but not going back for old ones.",
    "Site scorecard": "Per site, sized to the site. Devices = managed devices whose sensor checked in within 7 days. "
                      "Crit/high vulns per device and Known exploited per device = their open critical and high, "
                      "and known-exploited, vulnerabilities divided by that count (colours compare sites). Devices "
                      "with known exploited % = share of those devices with at least one, on fixed bands: red from "
                      "50%, orange from 20%, green below (owner's bands). Fix deadlines aren't here: by "
                      "the documented deadlines nearly every device has something overdue, so it doesn't separate "
                      "sites (see Vulnerability Management). Internet-facing risks, critical and "
                      "high alerts, high-risk accounts and risky Entra users are counts: each one is a job. MFA set "
                      "up and mail checks passed are shares; phishing and malware emails is a count in range (it "
                      "says how much a site is targeted, not how well it does). Sensors not reporting % = of managed "
                      "devices; no security sensor % = of all devices seen. Other colours compare sites on each column.",
    "Open vulnerabilities: devices and internet-facing": "Open weaknesses per day, on our devices (Falcon) and on "
                                                         "our internet-facing systems (Hadrian), with the "
                                                         "known-exploited ones on top.",
    "New alerts per day by severity": "Falcon security alerts by the day they were raised.",
    "High-risk accounts over time": "High-risk accounts per day: Falcon Identity Protection and Entra ID.",
    "Email threats per day": "Check Point email security events per day, by type.",
    "Unmapped examples (add these to config.yaml)": "Hosts and accounts no site rule matched, with the attributes "
                                                     "a rule could use (domain, OU, groups, email domain).",
}

# =====================================================================
#  1. SecOps Overview
# =====================================================================
def overview():
    b = Builder()
    b.text("Where we stand, whether we're winning, and which sites need attention. Click any number for the list "
           "behind it, ready to hand to the team that fixes it. If a number looks too good, check **Data freshness** "
           f"first. {HOVER}", h=2)

    b.row("Where we stand", note="**Vulnerabilities** = weaknesses found on our devices (Falcon) and on our "
          "internet-facing systems (Hadrian), still open and seen in the last 30 days, as at last night. **Alerts** = "
          "Falcon security alerts not yet closed. The email tiles follow the time picker.")
    # dash_vuln_site_summary: pre-computed nightly by rollup_daily_metrics.py (the live
    # fact view took 1-2 minutes per panel at estate scale)
    tiles = {}   # focus -> stat panel, linked to "Behind a number" at the bottom
    tiles["Critical and high vulnerabilities"] = b.stat("Critical and high vulnerabilities",
           "SELECT COALESCE(sum(n), 0) FROM dash_vuln_site_summary WHERE site_label IN ($site) "
           "AND severity IN ('critical','high') AND seen_30d",
           thresholds=[{"color": "green", "value": None}, {"color": "orange", "value": 1}, {"color": "red", "value": 500}],
           description="Weaknesses rated critical or high, on our devices and internet-facing systems, still open "
                       "and seen in the last 30 days. As at last night.")
    tiles["Known-exploited vulnerabilities"] = b.stat("Known-exploited vulnerabilities",
           "SELECT COALESCE(sum(n), 0) FROM dash_vuln_site_summary WHERE site_label IN ($site) AND has_kev "
           "AND seen_30d", thresholds=BAD_UP,
           description="Weaknesses attackers are known to be using right now (CISA's Known Exploited "
                       "Vulnerabilities list, KEV). Fix these first. Seen in the last 30 days, as at last night.")
    tiles["Critical and high alerts open"] = b.stat("Critical and high alerts open",
           "SELECT count(*) FROM security_alerts WHERE site_label IN ($site) AND status <> 'closed' "
           "AND severity IN ('critical','high')", thresholds=BAD_UP)
    tiles["High-risk accounts"] = b.stat("High-risk accounts",
           "SELECT (SELECT count(*) FROM identity_entities WHERE site_label IN ($site) AND NOT retired "
           "AND risk_severity = 'high') + (SELECT count(*) FROM entra_risky_users WHERE site_label IN ($site) "
           "AND risk_level = 'high')", thresholds=BAD_UP,
           description="Accounts rated high risk: by Falcon Identity Protection (e.g. weak or exposed password, "
                       "too much access) plus users Entra ID flags at high risk (e.g. leaked credentials).")
    tiles["Phishing and malware emails"] = b.stat("Phishing and malware emails (range)",
           f"SELECT count(*) FROM email_events WHERE site_label IN ($site) AND {rng_ts('created_at')} "
           "AND event_type IN ('phishing','malware','suspicious_phishing','suspicious_malware')",
           thresholds=NEUTRAL)
    tiles["Mail in our name failing checks"] = b.stat("Mail in our name passing checks (range)",
           f"SELECT round(100.0 * sum(dmarc_pass) / NULLIF(sum(messages),0), 1) FROM dmarc_daily "
           f"WHERE site_label IN ($site) AND {rng_d('report_date')}",
           unit="percent", thresholds=GOOD_PCT, decimals=1)

    # Are we winning? Each area over the time picker's range: is the open count going down? Findings on devices
    # assessed for the first time are taken out first (more coverage isn't losing). New vs fixed show why.
    # Band: within 5% of the starting count (at least 1) = "keeping up". Policy: owner kept it, for now (2026-12-24).
    def verdict(start, now, coverage):
        adj, band = f"({now} - coalesce({coverage}, 0))", f"greatest({start} * 0.05, 1)"
        return (f"CASE WHEN {start} IS NULL OR {now} IS NULL THEN 'Not enough history yet' "
                f"WHEN {adj} < {start} - {band} THEN 'Winning' WHEN {adj} <= {start} + {band} THEN 'Keeping up' "
                f"ELSE 'Falling behind' END")
    sd = "snapshot_date"
    def ends(table, where=""):
        return (f"(SELECT min({sd}) AS a, max({sd}) AS z FROM {table} WHERE site_label IN ($site) {where} "
                f"AND {rng_d(sd)})")
    b.row("Are we winning?", note="Is each problem shrinking, holding or growing over the time picker's range? "
          "**New vs backlog** asks whether old findings (30+ days) get fixed or only new ones. The charts under "
          "**Trends** show the shape; **Change over time** on Vulnerability Management has 7-day figures.")
    winning = b.table("Are we winning? (selected range)", f"""
        WITH fl AS (
            SELECT sum(opened - opened_new_host) AS n_all, sum(fixed) AS f_all,
                   sum(opened - opened_new_host) FILTER (WHERE severity IN ('critical','high')) AS n_ch,
                   sum(fixed) FILTER (WHERE severity IN ('critical','high')) AS f_ch,
                   sum(opened - opened_new_host) FILTER (WHERE source = 'hadrian') AS n_ext,
                   sum(fixed) FILTER (WHERE source = 'hadrian') AS f_ext,
                   sum(opened_new_host) AS c_all,
                   sum(opened_new_host) FILTER (WHERE severity IN ('critical','high')) AS c_ch,
                   sum(opened_new_host) FILTER (WHERE source = 'hadrian') AS c_ext
            FROM daily_vuln_flow_metrics WHERE site_label IN ($site) AND {rng_d(sd)}),
        sv AS (
            SELECT sum(total) FILTER (WHERE {sd} = e.a) AS s_all, sum(total) FILTER (WHERE {sd} = e.z) AS z_all,
                   sum(crit + high) FILTER (WHERE {sd} = e.a) AS s_ch, sum(crit + high) FILTER (WHERE {sd} = e.z) AS z_ch,
                   sum(total) FILTER (WHERE {sd} = e.a AND source = 'hadrian') AS s_ext,
                   sum(total) FILTER (WHERE {sd} = e.z AND source = 'hadrian') AS z_ext
            FROM daily_source_metrics, {ends('daily_source_metrics')} e
            WHERE site_label IN ($site) AND {sd} IN (e.a, e.z) AND e.a < e.z),
        kv AS (
            SELECT sum(kev_open_total) FILTER (WHERE {sd} = e.a) AS s_k, sum(kev_open_total) FILTER (WHERE {sd} = e.z) AS z_k
            FROM daily_kev_metrics, {ends('daily_kev_metrics')} e
            WHERE site_label IN ($site) AND {sd} IN (e.a, e.z) AND e.a < e.z),
        av AS (
            SELECT sum(new_critical + new_high) AS n_al,
                   sum(open_crit_high) FILTER (WHERE {sd} = e.a AND e.a < e.z) AS s_al,
                   sum(open_crit_high) FILTER (WHERE {sd} = e.z AND e.a < e.z) AS z_al
            FROM daily_alert_metrics, {ends('daily_alert_metrics', 'AND open_crit_high IS NOT NULL')} e
            WHERE site_label IN ($site) AND {rng_d(sd)}),
        iv AS (
            SELECT sum(value) FILTER (WHERE {sd} = e.a) AS s_id, sum(value) FILTER (WHERE {sd} = e.z) AS z_id
            FROM daily_identity_metrics, {ends('daily_identity_metrics', "AND metric = 'risk:high'")} e
            WHERE site_label IN ($site) AND metric = 'risk:high' AND {sd} IN (e.a, e.z) AND e.a < e.z),
        r AS (
            SELECT 1 AS o, 'All vulnerabilities' AS area, s_all AS st, z_all AS nw, n_all AS nn, f_all AS ff,
                   c_all AS cv FROM fl, sv
            UNION ALL SELECT 2, 'Critical and high vulnerabilities', s_ch, z_ch, n_ch, f_ch, c_ch FROM fl, sv
            UNION ALL SELECT 3, 'Known-exploited vulnerabilities', s_k, z_k, NULL, NULL, NULL FROM kv
            UNION ALL SELECT 4, 'Internet-facing risks (Hadrian)', s_ext, z_ext, n_ext, f_ext, c_ext FROM fl, sv
            UNION ALL SELECT 5, 'Critical and high alerts', s_al, z_al, n_al, NULL, NULL FROM av
            UNION ALL SELECT 6, 'High-risk accounts', s_id, z_id, NULL, NULL, NULL FROM iv)
        SELECT area AS "Area", st AS "Open at start", nw AS "Open now", nw - st AS "Change",
               nn AS "New", ff AS "Fixed", cv AS "From newly checked devices",
               CASE WHEN ff IS NOT NULL THEN (nw - st) - (nn + coalesce(cv, 0) - ff) END AS "Came back or dropped off",
               {verdict('st', 'nw', 'cv')} AS "Verdict"
        FROM r ORDER BY o""", h=8, overrides=[
        {"matcher": {"id": "byName", "options": "Verdict"},
         "properties": [{"id": "custom.cellOptions", "value": {"type": "color-background"}},
                        {"id": "mappings", "value": [{"type": "value", "options": {
                            "Winning": {"color": "green", "index": 0}, "Keeping up": {"color": "blue", "index": 1},
                            "Falling behind": {"color": "red", "index": 2},
                            "Not enough history yet": {"color": "transparent", "index": 3}}}]}]},
        thresh_bg("Change", [{"color": "green", "value": None}, {"color": "transparent", "value": 0},
                             {"color": "red", "value": 1}])],
        description="Over the time picker's range. **Verdict** asks: is the open count lower than at the start? "
                    "Findings on devices checked for the first time (**From newly checked devices**) are taken out "
                    "first, because more coverage isn't losing ground. Winning = down by more than 5% (and at least 1), "
                    "Keeping up = within that, Falling behind = up by more. **New** (first found in the range) and "
                    "**Fixed** show why it moved. **Came back or dropped off** is the rest of the change: positive = "
                    "old findings that reopened, negative = findings that left without a fix (device retired, finding "
                    "expired). Alerts are critical and high only, like the tile; their closures aren't kept per day, "
                    "so only new is shown. Known-exploited and high-risk accounts only record the open count.")
    # New vs backlog: is the old stuff getting fixed, or only the new? Backlog = open 30+ days. Open counts are the
    # nightly snapshot (from when this was added); fixes are split by the finding's age when fixed.
    def bl_verdict(start, now):
        band = f"greatest({start} * 0.05, 1)"
        return (f"CASE WHEN {start} IS NULL OR {now} IS NULL THEN 'Not enough history yet' "
                f"WHEN {now} < {start} - {band} THEN 'Shrinking' WHEN {now} <= {start} + {band} THEN 'Holding' "
                f"ELSE 'Growing' END")
    backlog = b.table("New vs backlog (selected range)", f"""
        WITH e AS (SELECT min({sd}) AS a, max({sd}) AS z FROM daily_source_metrics
                   WHERE site_label IN ($site) AND backlog IS NOT NULL AND {rng_d(sd)}),
        sv AS (
            SELECT sum(total) FILTER (WHERE {sd} = e.z) AS t_all, sum(backlog) FILTER (WHERE {sd} = e.z) AS b_all,
                   sum(backlog) FILTER (WHERE {sd} = e.a AND e.a < e.z) AS s_all,
                   sum(crit + high) FILTER (WHERE {sd} = e.z) AS t_ch, sum(backlog_ch) FILTER (WHERE {sd} = e.z) AS b_ch,
                   sum(backlog_ch) FILTER (WHERE {sd} = e.a AND e.a < e.z) AS s_ch,
                   sum(total) FILTER (WHERE {sd} = e.z AND source = 'hadrian') AS t_ext,
                   sum(backlog) FILTER (WHERE {sd} = e.z AND source = 'hadrian') AS b_ext,
                   sum(backlog) FILTER (WHERE {sd} = e.a AND e.a < e.z AND source = 'hadrian') AS s_ext
            FROM daily_source_metrics, e WHERE site_label IN ($site) AND {sd} IN (e.a, e.z)),
        fl AS (
            SELECT sum(fixed - fixed_backlog) AS nf_all, sum(fixed_backlog) AS bf_all,
                   sum(fixed - fixed_backlog) FILTER (WHERE severity IN ('critical','high')) AS nf_ch,
                   sum(fixed_backlog) FILTER (WHERE severity IN ('critical','high')) AS bf_ch,
                   sum(fixed - fixed_backlog) FILTER (WHERE source = 'hadrian') AS nf_ext,
                   sum(fixed_backlog) FILTER (WHERE source = 'hadrian') AS bf_ext
            FROM daily_vuln_flow_metrics WHERE site_label IN ($site) AND fixed_backlog IS NOT NULL AND {rng_d(sd)}),
        r AS (
            SELECT 1 AS o, 'All vulnerabilities' AS area, t_all AS t, b_all AS bk, s_all AS st, nf_all AS nf,
                   bf_all AS bf FROM sv, fl
            UNION ALL SELECT 2, 'Critical and high vulnerabilities', t_ch, b_ch, s_ch, nf_ch, bf_ch FROM sv, fl
            UNION ALL SELECT 3, 'Internet-facing risks (Hadrian)', t_ext, b_ext, s_ext, nf_ext, bf_ext FROM sv, fl)
        SELECT area AS "Area", t - bk AS "New open (under 30 days)", bk AS "Backlog open (30+ days)",
               st AS "Backlog at start", bk - st AS "Backlog change", nf AS "Fixed: new", bf AS "Fixed: backlog",
               round(100.0 * bf / NULLIF(nf + bf, 0), 1) AS "Fixes from backlog %",
               {bl_verdict('st', 'bk')} AS "Backlog"
        FROM r ORDER BY o""", h=6, overrides=[
        BL_VERDICT_COLOURS,
        thresh_bg("Backlog change", [{"color": "green", "value": None}, {"color": "transparent", "value": 0},
                                     {"color": "red", "value": 1}])])
    b.row("Site scorecard", note="One row per site, sized to the site so a big site isn't marked down for being "
          "big: vulnerabilities and sensors are **per device** or **% of devices**. Alerts, accounts and "
          "internet-facing risks stay as counts, because each one is a job whatever the site's size. Most "
          "known-exploited vulnerabilities per device first. Click a figure for that site's list. Vulnerabilities are as at last night; "
          "email follows the time picker; the rest are live.")
    scorecard = b.table("Site scorecard", """
        WITH dv AS (
            SELECT a.site_label, count(*) AS devices,
                   sum(coalesce(r.open_critical, 0) + coalesce(r.open_high, 0)) AS ch,
                   sum(coalesce(r.open_kev_count, 0)) AS kev,
                   count(*) FILTER (WHERE r.open_kev_count > 0) AS kev_dev
            FROM """ + SC_DEVICES + """ GROUP BY 1),
        v AS (SELECT site_label, sum(n) FILTER (WHERE severity IN ('critical','high') AND source = 'hadrian') AS ext_ch
              FROM dash_vuln_site_summary WHERE seen_30d GROUP BY 1),
        a AS (SELECT site_label, count(*) FILTER (WHERE status <> 'closed' AND severity IN ('critical','high')) AS al
              FROM security_alerts GROUP BY 1),
        i AS (SELECT site_label, count(*) FILTER (WHERE risk_severity = 'high') AS hi
              FROM identity_entities WHERE NOT retired GROUP BY 1),
        r AS (SELECT site_label, count(*) AS ru FROM entra_risky_users GROUP BY 1),
        m AS (SELECT site_label, round(100.0 * count(*) FILTER (WHERE is_mfa_registered) / NULLIF(count(*),0), 1) AS mfa
              FROM entra_mfa_registration GROUP BY 1),
        e AS (SELECT site_label, count(*) AS em FROM email_events WHERE """ + rng_ts("created_at") + """
              AND event_type IN ('phishing','malware','suspicious_phishing','suspicious_malware') GROUP BY 1),
        d AS (SELECT site_label, round(100.0 * sum(dmarc_pass) / NULLIF(sum(messages),0), 1) AS dm
              FROM dmarc_daily WHERE """ + rng_d("report_date") + """ GROUP BY 1),
        h AS (SELECT site_label, count(*) FILTER (WHERE source = 'falcon') AS managed,
                     count(*) FILTER (WHERE source = 'falcon' AND """ + sh.not_reporting_sql("x") + """) AS stale,
                     count(*) FILTER (WHERE source = 'falcon_unmanaged') AS unm
              FROM assets x WHERE NOT retired GROUP BY 1)
        SELECT s.site_label AS "Site", COALESCE(dv.devices, 0) AS "Devices",
               round(dv.ch::numeric / NULLIF(dv.devices, 0), 1) AS "Crit/high vulns per device",
               round(dv.kev::numeric / NULLIF(dv.devices, 0), 1) AS "Known exploited per device",
               round(100.0 * dv.kev_dev / NULLIF(dv.devices, 0), 1) AS "Devices with known exploited %",
               COALESCE(v.ext_ch,0) AS "Internet-facing (crit/high)",
               COALESCE(a.al,0) AS "Alerts open (crit/high)", COALESCE(i.hi,0) AS "High-risk accounts (Falcon)",
               COALESCE(r.ru,0) AS "Risky users (Entra)", m.mfa AS "MFA set up %",
               COALESCE(e.em,0) AS "Phishing and malware emails", d.dm AS "Mail checks passed %",
               round(100.0 * h.stale / NULLIF(h.managed, 0), 1) AS "Sensors not reporting %",
               round(100.0 * h.unm / NULLIF(h.managed + h.unm, 0), 1) AS "No security sensor %"
        FROM sites s
        LEFT JOIN dv ON dv.site_label = s.site_label LEFT JOIN v ON v.site_label = s.site_label
        LEFT JOIN a ON a.site_label = s.site_label
        LEFT JOIN i ON i.site_label = s.site_label LEFT JOIN r ON r.site_label = s.site_label
        LEFT JOIN m ON m.site_label = s.site_label LEFT JOIN e ON e.site_label = s.site_label
        LEFT JOIN d ON d.site_label = s.site_label LEFT JOIN h ON h.site_label = s.site_label
        WHERE s.site_label IN ($site)
        ORDER BY s.site_label = 'Ungrouped', 4 DESC NULLS LAST, 3 DESC NULLS LAST, 5 DESC NULLS LAST
    """, h=10, overrides=[
        thresh_bg("Alerts open (crit/high)", BAD_UP), thresh_bg("High-risk accounts (Falcon)", BAD_UP),
        thresh_bg("Risky users (Entra)", BAD_UP), thresh_bg("MFA set up %", GOOD_PCT),
        thresh_bg("Mail checks passed %", GOOD_PCT), bg("Internet-facing (crit/high)"),
        bg("Crit/high vulns per device"), bg("Known exploited per device"),
        # owner's bands (2026-12-25), fixed, not site against site: at 80%+ every site is red, which is the honest picture
        thresh_bg("Devices with known exploited %", [{"color": "green", "value": None}, {"color": "orange", "value": 20},
                                                     {"color": "red", "value": 50}]),
        bg("Sensors not reporting %"), bg("No security sensor %")])

    b.row("Trends", note="From the nightly snapshots. A step change usually means coverage changed (more hosts "
          "assessed, a feed added) rather than risk -- check before reading it as a trend.")
    b.ts("Open vulnerabilities: devices and internet-facing", f"""
        SELECT snapshot_date::timestamp AS time,
               sum(total) FILTER (WHERE source = 'falcon_spotlight') AS "Devices (Falcon)",
               sum(total) FILTER (WHERE source = 'hadrian') AS "Internet-facing (Hadrian)",
               sum(kev) AS "Known exploited"
        FROM daily_source_metrics WHERE site_label IN ($site) AND {rng_d('snapshot_date')}
        GROUP BY 1 ORDER BY 1""", colors={"Known exploited": "red"})
    b.ts("Backlog: open 30+ days", f"""
        SELECT snapshot_date::timestamp AS time, sum(backlog) AS "All", sum(backlog_ch) AS "Critical and high",
               sum(backlog) FILTER (WHERE source = 'hadrian') AS "Internet-facing (Hadrian)"
        FROM daily_source_metrics WHERE site_label IN ($site) AND backlog IS NOT NULL AND {rng_d('snapshot_date')}
        GROUP BY 1 ORDER BY 1""", colors={"Critical and high": "orange"})
    b.ts("Fixed per week: new vs backlog", f"""
        SELECT date_trunc('week', snapshot_date)::timestamp AS time, sum(fixed - fixed_backlog) AS "New (under 30 days)",
               sum(fixed_backlog) AS "Backlog (30+ days)"
        FROM daily_vuln_flow_metrics WHERE site_label IN ($site) AND fixed_backlog IS NOT NULL
          AND {rng_d('snapshot_date')}
        GROUP BY 1 ORDER BY 1""", bars=True, stack=True,
         colors={"New (under 30 days)": "blue", "Backlog (30+ days)": "green"})
    b.ts("New alerts per day by severity", f"""
        SELECT snapshot_date::timestamp AS time, sum(new_critical) AS "Critical", sum(new_high) AS "High",
               sum(new_medium) AS "Medium", sum(new_low) AS "Low"
        FROM daily_alert_metrics WHERE site_label IN ($site) AND {rng_d('snapshot_date')}
        GROUP BY 1 ORDER BY 1""", colors=SEV_COLORS, stack=True, bars=True)
    b.ts("High-risk accounts over time", f"""
        SELECT snapshot_date::timestamp AS time,
               sum(value) FILTER (WHERE metric = 'risk:high') AS "Falcon high-risk",
               sum(value) FILTER (WHERE metric = 'risk:medium') AS "Falcon medium-risk",
               sum(value) FILTER (WHERE metric LIKE 'entra_risky:%') AS "Risky users (Entra)"
        FROM daily_identity_metrics WHERE site_label IN ($site) AND {rng_d('snapshot_date')}
        GROUP BY 1 ORDER BY 1""", colors={"Falcon high-risk": "red", "Falcon medium-risk": "dark-yellow"})
    b.ts("Email threats per day", f"""
        SELECT snapshot_date::timestamp AS time,
               sum(events) FILTER (WHERE event_type LIKE '%phishing%') AS "Phishing",
               sum(events) FILTER (WHERE event_type LIKE '%malware%') AS "Malware",
               sum(events) FILTER (WHERE event_type NOT LIKE '%phishing%' AND event_type NOT LIKE '%malware%') AS "Other"
        FROM daily_email_metrics WHERE site_label IN ($site) AND {rng_d('snapshot_date')}
        GROUP BY 1 ORDER BY 1""", stack=True, bars=True)

    b.row("Data freshness", note="If a feed's last success is old, every panel built on it is stale.")
    b.table("Data freshness (latest run per feed)", """
        SELECT collector AS "Feed", status AS "Last run status",
               round(EXTRACT(EPOCH FROM now() - last_success) / 3600.0, 1) AS "Hours since last success",
               last_run AS "Last run", left(error, 200) AS "Error"
        FROM collector_freshness ORDER BY collector""", w=12, h=9, overrides=[
        thresh_bg("Hours since last success", [{"color": "green", "value": None}, {"color": "orange", "value": 26},
                                               {"color": "red", "value": 50}]),
        {"matcher": {"id": "byName", "options": "Last run status"},
         "properties": [{"id": "custom.cellOptions", "value": {"type": "color-text"}},
                        {"id": "mappings", "value": [{"type": "value", "options": {
                            "ok": {"color": "green", "index": 0}, "partial": {"color": "orange", "index": 1},
                            "error": {"color": "red", "index": 2}, "running": {"color": "blue", "index": 3}}}]}]}],
        description="A feed that hasn't succeeded in 26h+ is stale -- its numbers on every dashboard are old.")
    b.row("Site mapping (config work)", collapsed=True, note="Anything that landed in **Ungrouped** needs a site "
          "rule in config.yaml.")
    b.table("Site mapping gaps (what landed in Ungrouped)", """
        SELECT * FROM (
            SELECT 'Managed hosts' AS "Data", count(*) AS "Ungrouped",
                   round(100.0 * count(*) / NULLIF((SELECT count(*) FROM assets WHERE source='falcon' AND NOT retired),0),1) AS "% of total"
            FROM assets WHERE source = 'falcon' AND NOT retired AND site_matched_by = 'none'
          UNION ALL
            SELECT 'Unmanaged assets', count(*),
                   round(100.0 * count(*) / NULLIF((SELECT count(*) FROM assets WHERE source='falcon_unmanaged' AND NOT retired),0),1)
            FROM assets WHERE source = 'falcon_unmanaged' AND NOT retired AND site_matched_by = 'none'
          UNION ALL
            SELECT 'Identities', count(*),
                   round(100.0 * count(*) / NULLIF((SELECT count(*) FROM identity_entities WHERE NOT retired),0),1)
            FROM identity_entities WHERE NOT retired AND site_matched_by = 'none'
          UNION ALL
            SELECT 'External assets', count(*),
                   round(100.0 * count(*) / NULLIF((SELECT count(*) FROM external_assets WHERE NOT retired),0),1)
            FROM external_assets WHERE NOT retired AND site_matched_by = 'none'
          UNION ALL
            SELECT 'Email events (30d)', count(*),
                   round(100.0 * count(*) / NULLIF((SELECT count(*) FROM email_events WHERE created_at > now() - interval '30 days'),0),1)
            FROM email_events WHERE created_at > now() - interval '30 days' AND site_matched_by = 'none'
          UNION ALL
            SELECT 'DMARC domains', count(DISTINCT header_from),
                   round(100.0 * count(DISTINCT header_from) / NULLIF((SELECT count(DISTINCT header_from) FROM dmarc_daily),0),1)
            FROM dmarc_daily WHERE site_matched_by = 'none'
        ) x ORDER BY "Ungrouped" DESC""", w=12, h=9, overrides=[bg("% of total")],
        description="Rows here need a matcher in config.yaml sites:. The next table shows examples to map.")
    b.table("Unmapped examples (add these to config.yaml)", """
        SELECT * FROM (
            (SELECT 'host' AS "Kind", hostname AS "Name",
                    concat_ws(' | ', 'domain=' || domain, 'ad_site=' || ad_site,
                              'groups=' || array_to_string(groups, ','), 'tags=' || array_to_string(tags, ',')) AS "Signals available"
             FROM assets WHERE source = 'falcon' AND NOT retired AND site_matched_by = 'none' LIMIT 25)
          UNION ALL
            (SELECT 'identity', coalesce(upn, sam_account_name, display_name), concat_ws(' | ', 'domain=' || domain, 'ou=' || ou)
             FROM identity_entities WHERE NOT retired AND site_matched_by = 'none' LIMIT 25)
          UNION ALL
            (SELECT 'dmarc domain', header_from, 'email_domains' FROM dmarc_daily WHERE site_matched_by = 'none'
             GROUP BY header_from LIMIT 25)
          UNION ALL
            (SELECT 'external asset', name, 'ips=' || array_to_string(ips, ',')
             FROM external_assets WHERE NOT retired AND site_matched_by = 'none' LIMIT 25)
        ) x""", h=9)

    b.row("Behind a number", collapsed=True,
          note="Click a tile's number, or a count in the **Site scorecard** (for that site), to "
          "list what it counts here, full screen. A backlog figure in **New vs backlog** opens **Backlog by site** "
          "first. Esc goes back. Scorecard cells also offer the detailed "
          "dashboard for the site. " + EXPORT_HINT)
    sev_rank = "CASE {0} WHEN 'critical' THEN 1 WHEN 'high' THEN 2 WHEN 'medium' THEN 3 WHEN 'low' THEN 4 ELSE 5 END"
    vuln_focus = {"Critical and high vulnerabilities": "f.severity IN ('critical','high')",
                  "Critical and high vulnerabilities on devices": "f.severity IN ('critical','high') AND f.source <> 'hadrian'",
                  "Critical and high internet-facing risks": "f.severity IN ('critical','high') AND f.source = 'hadrian'",
                  "Known-exploited vulnerabilities": "EXISTS (SELECT 1 FROM vuln_finding_cves fc JOIN cisa_kev k ON k.cve_id = fc.cve "
                                       "WHERE fc.finding_id = f.id)",
                  "Vulnerabilities past their fix deadline": "now() - f.first_found > make_interval(days => COALESCE(sp.threshold_days, 60))",
                  # New vs backlog cells: $KEY is the row's Area
                  "New (under 30 days)": f"f.first_found >= now() - interval '30 days' AND {BL_AREA}",
                  "Backlog (30+ days)": f"f.first_found < now() - interval '30 days' AND {BL_AREA}"}
    # Backlog by site: a New vs backlog backlog figure, split by site ($KEY = the row's Area). Same snapshots and
    # fix days as that table, so the sites add up to it; each site's backlog opens its devices in the list below.
    ext = "${dkey:sqlstring} = 'Internet-facing risks (Hadrian)'"
    chk = "${dkey:sqlstring} = 'Critical and high vulnerabilities'"
    bl_site = b.table("Backlog by site", f"""
        WITH e AS (SELECT min({sd}) AS a, max({sd}) AS z FROM daily_source_metrics
                   WHERE site_label IN ($site) AND backlog IS NOT NULL AND {rng_d(sd)}),
        s AS (
            SELECT site_label,
                   sum(CASE WHEN {chk} THEN backlog_ch ELSE backlog END) FILTER (WHERE {sd} = e.z) AS bk,
                   sum(CASE WHEN {chk} THEN crit + high ELSE total END) FILTER (WHERE {sd} = e.z) AS t,
                   sum(CASE WHEN {chk} THEN backlog_ch ELSE backlog END)
                       FILTER (WHERE {sd} = e.z AND source <> 'hadrian') AS bk_dev,
                   sum(CASE WHEN {chk} THEN backlog_ch ELSE backlog END) FILTER (WHERE {sd} = e.a AND e.a < e.z) AS st
            FROM daily_source_metrics, e
            WHERE site_label IN ($site) AND {sd} IN (e.a, e.z) AND (NOT {ext} OR source = 'hadrian')
            GROUP BY site_label),
        fl AS (
            SELECT site_label, sum(fixed - fixed_backlog) AS nf, sum(fixed_backlog) AS bf
            FROM daily_vuln_flow_metrics f
            WHERE site_label IN ($site) AND fixed_backlog IS NOT NULL AND {rng_d(sd)} AND {BL_AREA.replace("$KEY", "${dkey:sqlstring}")}
            GROUP BY site_label),
        dv AS (SELECT a.site_label, count(*) AS devices FROM {SC_DEVICES} AND a.site_label IN ($site) GROUP BY 1)
        SELECT coalesce(s.site_label, fl.site_label) AS "Site", dv.devices AS "Devices",
               s.bk AS "Backlog open (30+ days)",
               CASE WHEN NOT {ext} THEN round(s.bk_dev::numeric / NULLIF(dv.devices, 0), 1) END AS "Backlog per device",
               round(100.0 * s.bk / NULLIF(s.t, 0), 1) AS "Backlog share of open %",
               s.st AS "Backlog at start", s.bk - s.st AS "Backlog change", fl.bf AS "Fixed: backlog",
               round(100.0 * fl.bf / NULLIF(fl.nf + fl.bf, 0), 1) AS "Fixes from backlog %",
               {bl_verdict('s.st', 's.bk')} AS "Backlog"
        FROM s FULL JOIN fl ON fl.site_label = s.site_label
        LEFT JOIN dv ON dv.site_label = coalesce(s.site_label, fl.site_label)
        ORDER BY coalesce(s.site_label, fl.site_label) = 'Ungrouped', 4 DESC NULLS LAST, 3 DESC NULLS LAST""",
        h=12, overrides=[bg("Backlog per device"), bg("Backlog share of open %", minmax=(0, 100)),
                         thresh_bg("Backlog change", [{"color": "green", "value": None},
                                                      {"color": "transparent", "value": 0}, {"color": "red", "value": 1}]),
                         BL_VERDICT_COLOURS])
    bl_site["title"] = "Backlog by site: ${dkey}"
    bl_site["description"] = (
        "The backlog (findings open 30+ days) you clicked, per site, with the same snapshots and fixes as **New vs "
        "backlog**, so the sites add up to it. **Backlog per device** = the site's device backlog divided by its "
        "managed devices (sensor seen in 7 days), so a big site isn't marked down for size; most per device first "
        "(internet-facing risks: most backlog first). **Backlog share of open %** = how much of what the site has "
        "open is old. **Fixes from backlog %** = the share of the site's fixes in range that were old. Click a "
        "site's backlog for the devices holding it. Opened directly it shows all vulnerabilities.")
    drill = b.table("Behind a number", f"""
        SELECT "What", "Item", "Site", "Severity", "Count", "Detail", "Since" FROM (
          SELECT CASE f.source WHEN 'hadrian' THEN 'External asset' ELSE 'Host' END AS "What",
                 coalesce(max(f.hostname), f.source_asset_id) AS "Item", f.site_label AS "Site",
                 CASE WHEN bool_or(f.severity = 'critical') THEN 'critical' WHEN bool_or(f.severity = 'high')
                      THEN 'high' WHEN bool_or(f.severity = 'medium') THEN 'medium' ELSE 'low' END AS "Severity",
                 count(*) AS "Count",
                 concat_ws(', ', nullif(count(*) FILTER (WHERE f.severity = 'critical'), 0) || ' critical',
                           nullif(count(*) FILTER (WHERE f.severity = 'high'), 0) || ' high',
                           nullif(count(*) FILTER (WHERE f.severity IN ('medium', 'low')), 0) || ' medium/low')
                   AS "Detail",
                 min(f.first_found) AS "Since"
          FROM vuln_findings f LEFT JOIN sla_policy sp ON sp.severity = f.severity
          WHERE ({focus_case(vuln_focus)}) AND f.state IN ('OPEN','REOPENED')
            AND f.last_found >= now() - interval '30 days' AND f.site_label IN ($site)
          GROUP BY f.source, f.source_asset_id, f.site_label
          UNION ALL
          SELECT 'Device', coalesce(a.hostname, a.source_asset_id), a.site_label,
                 CASE WHEN r.open_critical > 0 THEN 'critical' WHEN r.open_high > 0 THEN 'high' END,
                 CASE ${{focus:sqlstring}}
                      WHEN 'Critical and high vulnerabilities per device' THEN coalesce(r.open_critical, 0) + coalesce(r.open_high, 0)
                      WHEN 'Known-exploited vulnerabilities per device' THEN coalesce(r.open_kev_count, 0) ELSE 1 END,
                 concat_ws(', ', nullif(r.open_critical, 0) || ' critical', nullif(r.open_high, 0) || ' high',
                           nullif(r.open_kev_count, 0) || ' known exploited',
                           nullif(r.open_sla_breaches, 0) || ' past fix deadline'), a.last_seen
          FROM {SC_DEVICES} AND a.site_label IN ($site) AND CASE ${{focus:sqlstring}}
              WHEN 'Critical and high vulnerabilities per device' THEN coalesce(r.open_critical, 0) + coalesce(r.open_high, 0) > 0
              WHEN 'Known-exploited vulnerabilities per device' THEN r.open_kev_count > 0
              WHEN 'Devices with known-exploited vulnerabilities' THEN r.open_kev_count > 0 ELSE false END
          UNION ALL
          SELECT 'Alert', coalesce(hostname, user_name, alert_id), site_label, severity, 1,
                 concat_ws(' · ', name, tactic, status, user_name), created_at
          FROM security_alerts
          WHERE ${{focus:sqlstring}} = 'Critical and high alerts open' AND site_label IN ($site) AND status <> 'closed'
            AND severity IN ('critical','high')
          UNION ALL
          SELECT 'Account (Falcon Identity)', coalesce(upn, sam_account_name, display_name), site_label, risk_severity,
                 1, concat_ws(' · ', 'risk score ' || risk_score, CASE WHEN enabled THEN 'enabled' ELSE 'disabled' END,
                              domain), NULL
          FROM identity_entities
          WHERE ${{focus:sqlstring}} IN ('High-risk accounts', 'High-risk accounts (Falcon)')
            AND site_label IN ($site) AND NOT retired AND risk_severity = 'high'
          UNION ALL
          SELECT 'User (Entra ID Protection)', coalesce(upn, display_name), site_label, risk_level, 1,
                 concat_ws(' · ', risk_state, risk_detail), risk_last_updated
          FROM entra_risky_users
          WHERE ((${{focus:sqlstring}} = 'High-risk accounts' AND risk_level = 'high')
                 OR ${{focus:sqlstring}} = 'Risky users (Entra)') AND site_label IN ($site)
          UNION ALL
          SELECT 'User without MFA', upn, site_label, CASE WHEN is_admin THEN 'high' END, 1,
                 concat_ws(' · ', CASE WHEN is_admin THEN 'holds an admin role' END,
                           CASE WHEN is_mfa_capable THEN 'MFA capable' END), NULL
          FROM entra_mfa_registration
          WHERE ${{focus:sqlstring}} = 'Users without MFA registered' AND site_label IN ($site)
            AND is_mfa_registered IS NOT TRUE
          UNION ALL
          SELECT 'Email', sender, site_label, severity, 1,
                 concat_ws(' · ', event_type, 'to ' || recipient_domain, action_taken), created_at
          FROM email_events
          WHERE ${{focus:sqlstring}} = 'Phishing and malware emails' AND site_label IN ($site) AND {rng_ts('created_at')}
            AND event_type IN ('phishing','malware','suspicious_phishing','suspicious_malware')
          UNION ALL
          SELECT 'Mail failing DMARC', header_from, site_label, NULL, sum(messages - dmarc_pass),
                 concat_ws(' · ', 'from ' || coalesce(source_name, source_base_domain, source_ip), source_ip,
                           source_country), min(report_date)::timestamptz
          FROM dmarc_daily
          WHERE ${{focus:sqlstring}} = 'Mail in our name failing checks' AND site_label IN ($site) AND {rng_d('report_date')}
          GROUP BY header_from, site_label, source_ip, source_name, source_base_domain, source_country
          HAVING sum(messages - dmarc_pass) > 0
          UNION ALL
          SELECT 'Sensor not reporting', x.hostname, x.site_label, NULL, 1,
                 concat_ws(' · ', x.product_type, x.os_version, x.rfm), x.last_seen
          FROM assets x
          WHERE ${{focus:sqlstring}} = 'Sensors not reporting' AND x.site_label IN ($site) AND x.source = 'falcon'
            AND NOT x.retired AND {sh.not_reporting_sql("x")}
          UNION ALL
          SELECT 'Unmanaged device', coalesce(hostname, source_asset_id), site_label, NULL, 1,
                 concat_ws(' · ', platform, discovery_class), last_seen
          FROM assets
          WHERE ${{focus:sqlstring}} = 'Devices with no security sensor' AND site_label IN ($site) AND source = 'falcon_unmanaged'
            AND NOT retired
        ) d
        ORDER BY {sev_rank.format('"Severity"')}, "Count" DESC, "Since" NULLS LAST LIMIT 5000""", h=12,
        overrides=[sev_cell()])
    drill["title"] = "Behind a number: ${focus}"
    drill["description"] = (
        "What the number you clicked counts. Vulnerabilities are one row per host with how many of the number sit "
        "on it; they are listed live, so they can differ slightly from the tiles' nightly count. Email and DMARC "
        "follow the time picker. Opened directly it's empty. " + EXPORT_HINT)
    for focus, panel in tiles.items():
        stat_link(panel, "secops-overview", drill["id"], focus, noun="what this counts", keep_time=True)
    col_links(backlog, "secops-overview", drill["id"], {"New open (under 30 days)": "New (under 30 days)"}, "Area",
              noun="the devices holding them", keep_time=True)
    col_links(backlog, "secops-overview", bl_site["id"], {"Backlog open (30+ days)": "Backlog by site",
                                                           "Fixed: backlog": "Backlog by site"}, "Area",
              noun="the backlog by site", keep_time=True)
    # a site's backlog: its devices, in the list below (the Area carries over)
    bl_site["fieldConfig"]["overrides"].append({
        "matcher": {"id": "byName", "options": "Backlog open (30+ days)"},
        "properties": [{"id": "links", "value": [{"title": "List the devices holding it", "url":
            "/d/secops-overview/?var-site=" + fld("Site") + "&${__url_time_range}&var-focus="
            + quote("Backlog (30+ days)") + "&${dkey:queryparam}" + f"&viewPanel={drill['id']}"}]}]})
    # scorecard: each count lists its rows for that site, and still offers the detailed dashboard
    for col, (focus, uid) in {
            "Site": (None, "secops-overview"),
            "Crit/high vulns per device": ("Critical and high vulnerabilities per device", "vuln-mgmt-core"),
            "Known exploited per device": ("Known-exploited vulnerabilities per device", "vuln-mgmt-core"),
            "Devices with known exploited %": ("Devices with known-exploited vulnerabilities", "vuln-mgmt-core"),
            "Internet-facing (crit/high)": ("Critical and high internet-facing risks", "vuln-mgmt-core"),
            "Alerts open (crit/high)": ("Critical and high alerts open", "secops-endpoint"),
            "High-risk accounts (Falcon)": ("High-risk accounts (Falcon)", "secops-identity"),
            "Risky users (Entra)": ("Risky users (Entra)", "secops-identity"),
            "MFA set up %": ("Users without MFA registered", "secops-identity"),
            "Phishing and malware emails": ("Phishing and malware emails", "secops-email"),
            "Mail checks passed %": ("Mail in our name failing checks", "secops-email"),
            "Sensors not reporting %": ("Sensors not reporting", "secops-worklist"),
            "No security sensor %": ("Devices with no security sensor", "secops-worklist")}.items():
        here = f"var-site={fld('Site')}&${{__url_time_range}}"
        links = [{"title": f"List them for this site ({focus.lower()})",
                  "url": f"/d/secops-overview/?{here}&var-focus={quote(focus)}&var-dkey=&viewPanel={drill['id']}"}] \
            if focus else []
        links.append({"title": "Open the dashboard for this site", "url": f"/d/{uid}/?{here}"})
        scorecard["fieldConfig"]["overrides"].append(
            {"matcher": {"id": "byName", "options": col}, "properties": [{"id": "links", "value": links}]})
    return dashboard("secops-overview", "SecOps Overview",
                     "Cross-feed security posture per site: vulns, detections, identity, email, DMARC, coverage.", b,
                     help=OVERVIEW_HELP, extra_vars=[textbox_var("dkey", "Key"), textbox_var("focus", "Showing", "All")])


# =====================================================================
#  2. Endpoint, Identity
# =====================================================================
ENDPOINT_IDENTITY_HELP = {
    "Managed hosts": "Devices with a Falcon sensor (not retired), whatever their last check-in.",
    "Sensors not reporting": "Managed hosts whose sensor is silent past its type's limit (" + sh.describe() + ").",
    "Hosts isolated from the network": "Hosts currently network-contained from the Falcon console.",
    "Coverage trend": "Managed, unmanaged and stale-sensor counts per day from the nightly snapshot.",
    "Not reporting / degraded sensors": "Hosts whose sensor has gone quiet past its limit, or is running with "
                                        "reduced protection (RFM), longest-silent first.",
    "PCs with a blocked device": "Distinct PCs with a blocked or policy-violation USB event in the range.",
    "Blocked USB attempts per day": "Blocked plug-ins and policy violations per day, by site.",
    "Blocked devices by make": "Which makes of USB device are being blocked most (the vendor ID if the make is "
                               "unknown).",
    "Blocked USB devices": "Each user, PC and device that was blocked or broke a policy in the range: who to "
                           "talk to, and what to allow or replace.",
    "Unmanaged assets": "Devices Falcon saw on the network or in AD that have no sensor, most recently seen first.",
    "Open alerts": "Falcon detections not yet closed (any severity, including informational).",
    "Open Critical": "Critical-severity Falcon detections not yet closed.",
    "New in range": "Falcon detections raised in the selected range.",
    "Median time to close (range)": "Median hours from raised to closed, for detections closed in the range.",
    "Unassigned > 24h": "Detections still 'new' (not picked up) a day after being raised.",
    "New alerts per day": "Falcon detections per day, stacked by severity.",
    "Alerts by attack stage (range)": "MITRE ATT&CK tactic of the detections raised in the range.",
    "High-risk accounts": "Accounts Falcon Identity Protection currently rates high risk.",
    "Medium-risk accounts": "Accounts Falcon Identity Protection currently rates medium risk.",
    "Enabled, password > 1 year": "Enabled accounts whose password was last changed over a year ago.",
    "Accounts by risk factor": "Accounts carrying each Falcon Identity risk factor right now (one account can have "
                               "several).",
    "Risk factor trend": "Accounts per risk factor per day, from the nightly snapshot.",
    "Users at risk": "Users Entra ID Protection currently flags at risk.",
    "Confirmed compromised": "Users an admin marked confirmed compromised in Entra ID Protection.",
    "Risk detections (range)": "Entra ID Protection risk detections (unfamiliar sign-in, leaked credentials, ...) "
                               "in the range.",
    "MFA registered": "Share of member users with an MFA method registered (guests excluded).",
    "Admins without MFA": "Users holding an admin role with no MFA method registered. Should be zero.",
    "MFA registration by site": "Share of member users with MFA registered, per site.",
    "Risky users": "Entra ID Protection's current risky-user list.",
    "Recent risk detections": "Entra ID Protection risk detections in the range, newest first.",
    "Files to removable media": "Files written to USB / removable drives in the range, all kinds.",
    "Business-data files": "Files written to removable drives that are business data: documents, spreadsheets & "
                           "data, email, medical images and archives (contents unknown, so counted as data).",
    "Email & medical images": "Outlook messages / mailbox exports and DICOM images written to removable drives "
                              "-- the most sensitive categories.",
    "Data to removable media": "Total size of the files written to removable drives in the range.",
    "People writing to USB": "Distinct users who wrote any file to a removable drive (system writes excluded).",
    "Drives used": "Distinct removable drives (by serial) written to. Drives Falcon couldn't name aren't counted.",
    "Files written per day by category": "Files written to removable drives per day, stacked by what kind of file.",
    "Business-data files by site": "Business-data files written to removable drives in the range, per site.",
    "Top removable-media writers": "People who wrote the most business-data files to removable drives in the range. "
                                   "Volume alone isn't wrongdoing -- check against role (imaging, records, IT).",
    "Email & medical image writes": "Every PC x user x drive x folder group in the range that wrote Outlook mail, "
                                    "mailbox exports or DICOM images, largest first. Sample files are the "
                                    "largest names in the group.",
    "USB scans (range)": "On-demand scans Falcon ran when a drive was plugged in.",
    "Incomplete scans": "USB scans that didn't finish -- usually the drive was removed mid-scan.",
    "Scans finding malware": "USB scans that found at least one malicious file.",
    "Detections from USB scans": "Falcon detections raised by a USB scan in the range.",
    "Recent USB scans": "USB insertion scans in the range, ones that found malware first.",
    "Sign-ins: success vs failure": "Entra sign-ins per day from Log Analytics.",
    "MFA denied": "Sign-ins where the user denied or failed the MFA prompt, per day.",
    "Old sign-in methods that skip MFA": "Sign-ins using legacy protocols (IMAP, POP, SMTP auth, ...) that can't do "
                                       "MFA, per day.",
    "Risky sign-ins": "Sign-ins Entra rated risky, per day by risk level.",
    "Sign-ins blocked by access policy": "Sign-ins blocked by a Conditional Access policy, per day.",
}

def endpoint():
    b = Builder()
    b.text("Falcon sensor coverage, detections and removable media: the endpoint team's page. Accounts and sign-ins "
           f"are on **Identity**. {HOVER}", h=2)
    b.row("Endpoint coverage (Falcon)", note="A sensor is **not reporting** when it's silent past its type's limit "
          "(" + sh.describe() + "). A machine still in use with a silent sensor is unprotected; the rest are "
          "usually switched off, or retired but not removed from Falcon.")
    b.stat("Managed hosts", "SELECT count(*) FROM assets WHERE source = 'falcon' AND NOT retired AND site_label IN ($site)",
           thresholds=NEUTRAL)
    b.stat("Sensors not reporting", "SELECT count(*) FROM assets x WHERE x.source = 'falcon' AND NOT x.retired "
           "AND x.site_label IN ($site) AND " + sh.not_reporting_sql("x"), thresholds=BAD_UP)
    b.stat("Sensors with reduced protection", "SELECT count(*) FROM assets WHERE source = 'falcon' AND NOT retired "
           "AND site_label IN ($site) AND lower(rfm) = 'yes'", thresholds=BAD_UP,
           description="Sensors in RFM -- usually an unsupported kernel/OS build. Protection is degraded.")
    b.stat("Unmanaged assets seen", "SELECT count(*) FROM assets WHERE source = 'falcon_unmanaged' AND NOT retired "
           "AND site_label IN ($site)", thresholds=BAD_UP,
           description="Devices Falcon sensors saw on the network that have no sensor themselves.")
    b.stat("Sensor coverage", "SELECT round(100.0 * count(*) FILTER (WHERE managed) / NULLIF(count(*),0), 1) "
           "FROM assets WHERE NOT retired AND site_label IN ($site)", unit="percent", thresholds=GOOD_PCT, decimals=1,
           description="Managed / (managed + unmanaged-but-seen). Only as complete as Discover's visibility.")
    b.stat("Hosts isolated from the network", "SELECT count(*) FROM assets WHERE source = 'falcon' AND NOT retired "
           "AND site_label IN ($site) AND containment ILIKE 'contain%'", thresholds=BAD_UP)
    b.ts("Coverage trend", f"""
        SELECT snapshot_date::timestamp AS time, sum(managed_hosts) AS "Managed", sum(unmanaged_assets) AS "Unmanaged",
               sum(silent_sensors) AS "Sensors not reporting"
        FROM daily_asset_metrics WHERE site_label IN ($site) AND {rng_d('snapshot_date')} GROUP BY 1 ORDER BY 1""",
         colors={"Managed": "green", "Unmanaged": "orange", "Sensors not reporting": "red"})
    b.row("Coverage lists", collapsed=True, note="Every silent or degraded sensor and every unmanaged device. The "
          "**Worklist** has the same machines sorted for action; click a tile above for exactly what it counts.")
    b.table("Not reporting / degraded sensors", """
        SELECT x.hostname AS "Host", x.site_label AS "Site", x.product_type AS "Type", x.os_version AS "OS",
               x.sensor_version AS "Sensor", x.rfm AS "Reduced protection", x.last_seen AS "Last seen",
               round(EXTRACT(EPOCH FROM now() - x.last_seen) / 86400.0, 1) AS "Days silent"
        FROM assets x WHERE x.source = 'falcon' AND NOT x.retired AND x.site_label IN ($site)
          AND (""" + sh.not_reporting_sql("x") + """ OR lower(x.rfm) = 'yes')
        ORDER BY x.last_seen LIMIT 200""", w=12, h=8, overrides=[bg("Days silent")])
    b.table("Unmanaged assets", """
        SELECT coalesce(hostname, array_to_string(ips, ', ')) AS "Asset", site_label AS "Site", platform AS "Platform",
               os_version AS "OS", last_seen AS "Last seen", site_matched_by AS "Site matched by"
        FROM assets WHERE source = 'falcon_unmanaged' AND NOT retired AND site_label IN ($site)
        ORDER BY last_seen DESC LIMIT 200""", w=24, h=8)

    b.row("Detections (Falcon alerts)", note="Falcon endpoint and identity detections. Informational-severity "
          "alerts are counted here but excluded from the exec reports.")
    b.stat("Open alerts", "SELECT count(*) FROM security_alerts WHERE status <> 'closed' AND site_label IN ($site)",
           thresholds=BAD_UP)
    b.stat("Open Critical", "SELECT count(*) FROM security_alerts WHERE status <> 'closed' AND severity = 'critical' "
           "AND site_label IN ($site)", thresholds=BAD_UP)
    b.stat("New in range", f"SELECT count(*) FROM security_alerts WHERE site_label IN ($site) AND {rng_ts('created_at')}",
           thresholds=NEUTRAL)
    b.stat("Median time to close (range)", f"""
        SELECT round((percentile_cont(0.5) WITHIN GROUP (ORDER BY EXTRACT(EPOCH FROM closed_at - created_at) / 3600.0))::numeric, 1)
        FROM security_alerts WHERE closed_at IS NOT NULL AND site_label IN ($site) AND {rng_ts('closed_at')}""",
           unit="h", thresholds=[{"color": "green", "value": None}, {"color": "orange", "value": 24}, {"color": "red", "value": 72}])
    b.stat("Unassigned > 24h", "SELECT count(*) FROM security_alerts WHERE status = 'new' "
           "AND created_at < now() - interval '24 hours' AND site_label IN ($site)", thresholds=BAD_UP, w=8)
    b.ts("New alerts per day", f"""
        SELECT date_trunc('day', created_at) AS time,
               count(*) FILTER (WHERE severity = 'critical') AS "Critical", count(*) FILTER (WHERE severity = 'high') AS "High",
               count(*) FILTER (WHERE severity = 'medium') AS "Medium", count(*) FILTER (WHERE severity = 'low') AS "Low"
        FROM security_alerts WHERE site_label IN ($site) AND {rng_ts('created_at')} GROUP BY 1 ORDER BY 1""",
         colors=SEV_COLORS, stack=True, bars=True, w=16)
    tactics = b.table("Alerts by attack stage (range)", f"""
        SELECT coalesce(tactic, '(none)') AS "Attack stage", count(*) AS "Alerts",
               count(*) FILTER (WHERE severity IN ('critical','high')) AS "Crit/High"
        FROM security_alerts WHERE site_label IN ($site) AND {rng_ts('created_at')}
        GROUP BY 1 ORDER BY 2 DESC LIMIT 12""", w=8, h=8)
    b.table("Open alerts", """
        SELECT created_at AS "Created", severity AS "Severity", status AS "Status", name AS "Alert",
               coalesce(hostname, user_name) AS "Host / user", site_label AS "Site", tactic AS "Attack stage",
               product AS "Product", link AS "Link"
        FROM security_alerts WHERE status <> 'closed' AND site_label IN ($site)
        ORDER BY CASE severity WHEN 'critical' THEN 1 WHEN 'high' THEN 2 WHEN 'medium' THEN 3 ELSE 4 END, created_at
        LIMIT 200""", h=9, overrides=[sev_cell()], links={"Link": "${__value.raw}"})

    usb_biz = f"category IN {uc.sql_in(uc.BUSINESS)}"
    usb_label = "CASE category " + " ".join(f"WHEN '{k}' THEN '{v}'" for k, v in uc.LABEL.items()) + \
        " ELSE category END"
    usb_where = f"site_label IN ($site) AND {rng_d('day')}"
    as_bytes = lambda col: {"matcher": {"id": "byName", "options": col}, "properties": [{"id": "unit", "value": "bytes"}]}
    b.row("Removable media (Falcon)", note="Files written to USB and other removable drives, and the scan Falcon "
          "runs when a drive is plugged in. **File-write history starts 5 Oct 2026** (Falcon keeps raw events "
          "about 7 days), so ranges reaching further back undercount; scan history goes back to 5 Sep. "
          "**Blocked devices** are Device Control's own events: *blocked* where the policy enforces, *policy "
          "violation* where it only monitors. One plug-in can raise several events, so attempts count distinct "
          "minutes per PC and device; history starts the day the blocks feed was deployed.")
    b.stat("Files to removable media", f"SELECT COALESCE(sum(files), 0) FROM usb_file_writes_daily WHERE {usb_where}",
           thresholds=NEUTRAL)
    b.stat("Business-data files", f"SELECT COALESCE(sum(files) FILTER (WHERE {usb_biz}), 0) FROM usb_file_writes_daily "
           f"WHERE {usb_where}", thresholds=NEUTRAL)
    b.stat("Email & medical images", "SELECT COALESCE(sum(files), 0) FROM usb_file_writes_daily "
           f"WHERE category IN ('email', 'clinical') AND {usb_where}", thresholds=NEUTRAL)
    b.stat("Data to removable media", f"SELECT COALESCE(sum(bytes), 0) FROM usb_file_writes_daily WHERE {usb_where}",
           unit="bytes", thresholds=NEUTRAL)
    b.stat("People writing to USB", "SELECT count(DISTINCT user_key) FILTER (WHERE user_key <> '') "
           f"FROM usb_file_writes_daily WHERE {usb_where}", thresholds=NEUTRAL)
    b.stat("Drives used", "SELECT count(DISTINCT device_serial) FILTER (WHERE device_serial <> '') "
           f"FROM usb_file_writes_daily WHERE {usb_where}", thresholds=NEUTRAL)
    blk_where = f"site_label IN ($site) AND {rng_d('day')}"
    blk_outcome = "CASE outcome WHEN 'blocked' THEN 'Blocked' WHEN 'violation' THEN 'Policy violation' ELSE outcome END"
    b.stat("Blocked USB attempts", "SELECT COALESCE(sum(attempts), 0) FROM usb_blocks_daily "
           f"WHERE outcome = 'blocked' AND {blk_where}", w=6, thresholds=NEUTRAL,
           description="Plug-ins of a USB device that Device Control blocked (distinct minutes per PC and device).")
    b.stat("Policy violations (monitor only)", "SELECT COALESCE(sum(attempts), 0) FROM usb_blocks_daily "
           f"WHERE outcome = 'violation' AND {blk_where}", w=6, thresholds=NEUTRAL,
           description="Devices that broke a Device Control policy that only monitors: these would be blocked "
                       "if the policy enforced.")
    b.stat("PCs with a blocked device", f"SELECT count(DISTINCT aid) FROM usb_blocks_daily WHERE {blk_where}",
           w=6, thresholds=NEUTRAL)
    b.stat("People blocked", "SELECT count(DISTINCT user_key) FILTER (WHERE user_key <> '') "
           f"FROM usb_blocks_daily WHERE {blk_where}", w=6, thresholds=NEUTRAL,
           description="Distinct users on the blocked or violation events. Events without a user aren't counted.")
    b.stat("USB scans (range)", f"SELECT count(*) FROM usb_scans WHERE site_label IN ($site) AND {rng_ts('created_on')}",
           w=6, thresholds=NEUTRAL)
    b.stat("Incomplete scans", "SELECT count(*) FROM usb_scans WHERE status IS DISTINCT FROM 'completed' "
           f"AND site_label IN ($site) AND {rng_ts('created_on')}", w=6, thresholds=NEUTRAL)
    b.stat("Scans finding malware", "SELECT count(*) FROM usb_scans WHERE files_malicious > 0 "
           f"AND site_label IN ($site) AND {rng_ts('created_on')}", w=6, thresholds=BAD_UP)
    b.stat("Detections from USB scans", "SELECT count(*) FROM security_alerts a JOIN usb_scans s ON s.scan_id = a.scan_id "
           f"WHERE a.site_label IN ($site) AND {rng_ts('a.created_at')}", w=6, thresholds=BAD_UP)
    b.row("Removable media: files written", collapsed=True, note="Per day by category, by site, the top "
          "writers, and every email or medical-image write.")
    b.ts("Files written per day by category", f"""
        SELECT day::timestamp AS time, {usb_label} AS metric, sum(files) AS value
        FROM usb_file_writes_daily WHERE {usb_where} GROUP BY 1, 2 ORDER BY 1""",
         w=16, stack=True, bars=True, colors={uc.LABEL[k]: uc.COLOR[k] for k in uc.ORDER})
    b.bars("Business-data files by site", f"""
        SELECT site_label AS "Site", sum(files) AS "Files"
        FROM usb_file_writes_daily WHERE {usb_biz} AND {usb_where} GROUP BY 1 ORDER BY 2 DESC""",
           w=8, h=8, thresholds=[{"color": "blue", "value": None}])
    b.table("Top removable-media writers", f"""
        SELECT max(display_name) AS "Name", max(user_name) AS "Account", max(department) AS "Department",
               max(title) AS "Title", string_agg(DISTINCT site_label, ', ') AS "Site",
               count(DISTINCT aid) AS "PCs", count(DISTINCT device_serial) FILTER (WHERE device_serial <> '') AS "Drives",
               COALESCE(sum(files) FILTER (WHERE {usb_biz}), 0) AS "Business files",
               COALESCE(sum(files) FILTER (WHERE category IN ('email', 'clinical')), 0) AS "Email / medical",
               sum(files) AS "All files", sum(bytes) AS "Data",
               string_agg(DISTINCT {usb_label}, ', ') AS "Categories", max(last_write) AS "Last write"
        FROM usb_file_writes_daily WHERE user_key <> '' AND {usb_where}
        GROUP BY user_key ORDER BY 8 DESC, 10 DESC LIMIT 100""", h=9,
            overrides=[as_bytes("Data"), bg("Business files"), bg("Email / medical")])
    b.table("Email & medical image writes", f"""
        SELECT day AS "Day", COALESCE(NULLIF(display_name, ''), NULLIF(user_name, ''), '(system)') AS "User",
               department AS "Department", hostname AS "PC", site_label AS "Site", {usb_label} AS "Category",
               files AS "Files", bytes AS "Data", concat_ws(' ', device_make, device_model) AS "Drive",
               folder AS "Folder", array_to_string(sample_files, ', ') AS "Sample files"
        FROM usb_file_writes_daily WHERE category IN ('email', 'clinical') AND {usb_where}
        ORDER BY files DESC, bytes DESC LIMIT 200""", h=8, overrides=[as_bytes("Data")])
    b.row("Removable media: blocked devices", collapsed=True, note="Device Control blocks and policy "
          "violations: per day, by make, and each user, PC and device.")
    b.ts("Blocked USB attempts per day", f"""
        SELECT day::timestamp AS time, {blk_outcome} || ' -- ' || site_label AS metric, sum(attempts) AS value
        FROM usb_blocks_daily WHERE {blk_where} GROUP BY 1, 2 ORDER BY 1""", w=16, stack=True, bars=True)
    b.bars("Blocked devices by make", f"""
        SELECT COALESCE(device_make, CASE WHEN vendor_id IS NOT NULL THEN 'VID ' || vendor_id END, '(unknown)')
               AS "Make", sum(attempts) AS "Attempts"
        FROM usb_blocks_daily WHERE {blk_where} GROUP BY 1 ORDER BY 2 DESC LIMIT 15""",
           w=8, h=8, thresholds=[{"color": "blue", "value": None}])
    b.table("Blocked USB devices", f"""
        SELECT COALESCE(NULLIF(max(display_name), ''), NULLIF(max(user_name), ''), '(no user on event)') AS "User",
               max(department) AS "Department", max(hostname) AS "PC", max(site_label) AS "Site",
               {blk_outcome} AS "Outcome",
               COALESCE(NULLIF(concat_ws(' ', max(device_make), max(device_model)), ''),
                        CASE WHEN max(vendor_id) IS NOT NULL THEN 'VID ' || max(vendor_id) || ' PID ' || max(product_id) END)
                   AS "Device",
               max(device_serial) AS "Serial", sum(attempts) AS "Attempts", count(DISTINCT day) AS "Days",
               min(first_seen) AS "First", max(last_seen) AS "Last"
        FROM usb_blocks_daily WHERE {blk_where}
        GROUP BY user_key, aid, device_id, outcome ORDER BY 8 DESC, 11 DESC LIMIT 200""", h=9,
            overrides=[bg("Attempts")])

    b.row("Removable media: drive scans", collapsed=True, note="The scan Falcon runs when a drive is "
          "plugged in, ones that found malware first.")
    b.table("Recent USB scans", f"""
        SELECT created_on AS "Started", hostname AS "PC", site_label AS "Site", status AS "Status",
               array_to_string(drives, ', ') AS "Drives", files_traversed AS "Files seen",
               files_scanned AS "Scanned", files_malicious AS "Malicious", files_quarantined AS "Quarantined",
               round(EXTRACT(EPOCH FROM completed_on - created_on) / 60.0, 1) AS "Minutes"
        FROM usb_scans WHERE site_label IN ($site) AND {rng_ts('created_on')}
        ORDER BY files_malicious DESC NULLS LAST, created_on DESC LIMIT 200""", h=8,
            overrides=[thresh_bg("Malicious", [{"color": "transparent", "value": None}, {"color": "red", "value": 1}])])

    b.row("Behind a number", collapsed=True, note="Click a tile's number or a count in **Alerts by attack stage** to list "
          "what it counts here, full screen. Esc goes back. " + EXPORT_HINT)
    nr = sh.not_reporting_sql("x")
    host_focus = {"Managed hosts": "x.source = 'falcon'", "Sensors not reporting": f"x.source = 'falcon' AND {nr}",
                  "Sensors with reduced protection": "x.source = 'falcon' AND lower(x.rfm) = 'yes'",
                  "Hosts isolated from the network": "x.source = 'falcon' AND x.containment ILIKE 'contain%'",
                  "Unmanaged assets": "x.source = 'falcon_unmanaged'", "Without a sensor": "NOT x.managed"}
    alert_focus = {"Open alerts": "a.status <> 'closed'",
                   "Open critical": "a.status <> 'closed' AND a.severity = 'critical'",
                   "New in range": rng_ts("a.created_at"),
                   "Closed in range": "a.closed_at IS NOT NULL AND " + rng_ts("a.closed_at"),
                   "Unassigned > 24h": "a.status = 'new' AND a.created_at < now() - interval '24 hours'",
                   "Tactic (range)": f"{rng_ts('a.created_at')} AND coalesce(a.tactic, '(none)') = $KEY",
                   "Tactic, critical/high (range)": f"{rng_ts('a.created_at')} AND coalesce(a.tactic, '(none)') = $KEY "
                                                    "AND a.severity IN ('critical','high')",
                   "Detections from USB scans": f"{rng_ts('a.created_at')} AND EXISTS (SELECT 1 FROM usb_scans s "
                                                "WHERE s.scan_id = a.scan_id)"}
    write_focus = {"Files to removable media": "true", "Business-data files": usb_biz,
                   "Email & medical images": "category IN ('email', 'clinical')"}
    scan_focus = {"USB scans (range)": "true", "Incomplete scans": "status IS DISTINCT FROM 'completed'",
                  "Scans finding malware": "files_malicious > 0"}
    usb_user = "COALESCE(NULLIF(max(display_name), ''), NULLIF(max(user_name), ''), '(no user)')"
    F = "${focus:sqlstring}"
    drill = items_drill(b, [
        item_cols("CASE x.source WHEN 'falcon' THEN 'Host' ELSE 'Unmanaged device' END",
                  "coalesce(x.hostname, array_to_string(x.ips, ', '))", "x.site_label",
                  f"CASE WHEN x.source = 'falcon' AND {nr} AND {sh.in_use_sql('x')} THEN 'high' END", 1,
                  f"concat_ws(' · ', CASE WHEN x.source = 'falcon' AND {nr} AND {sh.in_use_sql('x')} THEN "
                  "'sensor silent, machine still in use' END, x.product_type, x.os_version, 'sensor ' || "
                  "x.sensor_version, CASE WHEN lower(x.rfm) = 'yes' THEN 'reduced protection (RFM)' END, x.containment)", "x.last_seen")
        + f" FROM assets x WHERE ({focus_case(host_focus)}) AND NOT x.retired AND x.site_label IN ($site)",
        item_cols("'Alert'", "coalesce(a.hostname, a.user_name, a.alert_id)", "a.site_label", "a.severity", 1,
                  "concat_ws(' · ', a.name, a.tactic, a.status, a.user_name, CASE WHEN a.closed_at IS NOT NULL THEN "
                  "'closed after ' || round((EXTRACT(EPOCH FROM a.closed_at - a.created_at) / 3600.0)::numeric, 1) "
                  "|| ' h' END)", "a.created_at")
        + f" FROM security_alerts a WHERE ({focus_case(alert_focus)}) AND a.site_label IN ($site)",
        item_cols("'Files to removable media'", usb_user, "string_agg(DISTINCT site_label, ', ')", "NULL",
                  "sum(files)", f"concat_ws(' · ', 'PC ' || max(hostname), string_agg(DISTINCT {usb_label}, ', '), "
                  "pg_size_pretty(sum(bytes)::bigint))", "max(last_write)")
        + f" FROM usb_file_writes_daily WHERE ({focus_case(write_focus)}) AND {usb_where} GROUP BY user_key, aid",
        item_cols("'Person writing to USB'", usb_user, "string_agg(DISTINCT site_label, ', ')", "NULL", "sum(files)",
                  f"concat_ws(' · ', count(DISTINCT aid) || ' PC(s)', string_agg(DISTINCT {usb_label}, ', '), "
                  "pg_size_pretty(sum(bytes)::bigint))", "max(last_write)")
        + f" FROM usb_file_writes_daily WHERE {F} = 'People writing to USB' AND user_key <> '' AND {usb_where} "
          "GROUP BY user_key",
        item_cols("'Removable drive'", "coalesce(nullif(concat_ws(' ', max(device_make), max(device_model)), ''), "
                  "'(unnamed drive)')", "string_agg(DISTINCT site_label, ', ')", "NULL", "sum(files)",
                  f"concat_ws(' · ', 'serial ' || device_serial, count(DISTINCT user_key) || ' user(s)', "
                  "count(DISTINCT aid) || ' PC(s)')", "max(last_write)")
        + f" FROM usb_file_writes_daily WHERE {F} = 'Drives used' AND device_serial <> '' AND {usb_where} "
          "GROUP BY device_serial",
        item_cols("'USB scan'", "hostname", "site_label", "CASE WHEN files_malicious > 0 THEN 'high' END", 1,
                  "concat_ws(' · ', status, array_to_string(drives, ', '), files_malicious || ' malicious')",
                  "created_on")
        + f" FROM usb_scans WHERE ({focus_case(scan_focus)}) AND site_label IN ($site) AND {rng_ts('created_on')}",
        item_cols(f"CASE WHEN {F} IN ('PCs with a blocked device') THEN 'PC' WHEN {F} = 'People blocked' "
                  "THEN 'Person' ELSE 'Blocked device' END",
                  f"CASE WHEN {F} = 'PCs with a blocked device' THEN max(hostname) ELSE {usb_user} END",
                  "string_agg(DISTINCT site_label, ', ')", "NULL", "sum(attempts)",
                  f"concat_ws(' · ', string_agg(DISTINCT {blk_outcome}, ', '), CASE WHEN {F} <> 'People blocked' "
                  "THEN 'user ' || " + usb_user + " END, CASE WHEN {F} <> 'PCs with a blocked device' THEN 'PC ' || "
                  "string_agg(DISTINCT hostname, ', ') END, string_agg(DISTINCT coalesce(nullif(concat_ws(' ', "
                  "device_make, device_model), ''), 'VID ' || vendor_id), ', '))".replace("{F}", F), "max(last_seen)")
        + f" FROM usb_blocks_daily WHERE {F} IN ('Blocked USB attempts', 'Policy violations', "
          f"'PCs with a blocked device', 'People blocked') AND (outcome = 'blocked' OR {F} <> 'Blocked USB attempts') "
          f"AND (outcome = 'violation' OR {F} <> 'Policy violations') "
          f"AND (user_key <> '' OR {F} <> 'People blocked') AND {blk_where} "
          f"GROUP BY CASE WHEN {F} = 'PCs with a blocked device' THEN aid WHEN {F} = 'People blocked' THEN user_key "
          "ELSE concat_ws('|', user_key, aid, device_id, outcome) END",
    ], "What the number you clicked counts. Ranges follow the time picker.")
    link_tiles(b, "secops-endpoint", drill["id"], {
        "Managed hosts": "Managed hosts", "Sensors not reporting": "Sensors not reporting",
        "Sensors with reduced protection": "Sensors with reduced protection", "Unmanaged assets seen": "Unmanaged assets",
        "Sensor coverage": "Without a sensor", "Hosts isolated from the network": "Hosts isolated from the network", "Open alerts": "Open alerts",
        "Open Critical": "Open critical", "New in range": "New in range",
        "Median time to close (range)": "Closed in range", "Unassigned > 24h": "Unassigned > 24h",
        "Files to removable media": "Files to removable media", "Business-data files": "Business-data files",
        "Email & medical images": "Email & medical images", "Data to removable media": "Files to removable media",
        "People writing to USB": "People writing to USB", "Drives used": "Drives used",
        "USB scans (range)": "USB scans (range)", "Incomplete scans": "Incomplete scans",
        "Scans finding malware": "Scans finding malware", "Detections from USB scans": "Detections from USB scans",
        "Blocked USB attempts": "Blocked USB attempts", "Policy violations (monitor only)": "Policy violations",
        "PCs with a blocked device": "PCs with a blocked device", "People blocked": "People blocked"}, keep_time=True)
    cell_links(tactics, "secops-endpoint", drill["id"],
               {"Alerts": "Tactic (range)", "Crit/High": "Tactic, critical/high (range)"}, dkey_col="Attack stage",
               keep_time=True, noun="the alerts")
    return dashboard("secops-endpoint", "Endpoint",
                     "Falcon sensor coverage and detections, removable media (USB writes, scans and blocks).", b,
                     help=ENDPOINT_IDENTITY_HELP, tags=("endpoint",),
                     extra_vars=[textbox_var("dkey", "Key"), textbox_var("focus", "Showing", "All")])


def identity():
    b = Builder()
    b.text("Account risk from Falcon Identity Protection and Entra ID, MFA and sign-ins: the identity owners' page. "
           f"Devices are on **Endpoint**. {HOVER}", h=2)
    b.row("Identity risk (Falcon Identity Protection)", note="Current state from the latest Identity "
          "Protection pull; trends from the nightly snapshot. **Enabled** includes accounts whose status is unknown.")
    b.stat("High-risk accounts", "SELECT count(*) FROM identity_entities WHERE NOT retired AND risk_severity = 'high' "
           "AND site_label IN ($site)", thresholds=BAD_UP)
    b.stat("Medium-risk accounts", "SELECT count(*) FROM identity_entities WHERE NOT retired AND risk_severity = 'medium' "
           "AND site_label IN ($site)", thresholds=NEUTRAL)
    b.stat("Enabled, password > 1 year", "SELECT count(*) FROM identity_entities WHERE NOT retired AND enabled "
           "AND password_last_change < now() - interval '365 days' AND site_label IN ($site)", thresholds=BAD_UP)
    # Same population as the exec report's identity page (identity_categories: enabled or
    # unknown status, out-of-scope services excluded); "people" = human accounts minus
    # the shared-domain VPN / remote-app second accounts.
    enabled = ("FROM identity_entities e WHERE NOT e.retired AND e.enabled IS NOT FALSE "
               "AND COALESCE(e.account_kind, 'human') <> 'out_of_scope' AND e.site_label IN ($site)")
    stale = ("EXISTS (SELECT 1 FROM identity_risk_factors f WHERE f.source = e.source "
             "AND f.entity_id = e.entity_id AND f.factor_type = 'STALE_ACCOUNT')")
    people = "COALESCE(e.account_kind, 'human') = 'human' AND e.access_account IS NULL"
    b.stat("Enabled accounts", f"SELECT count(*) {enabled}", thresholds=NEUTRAL,
           description="Enabled (or unknown-status) accounts, all kinds: people, service, mailbox, generic, "
                       "VPN / remote-app. The denominator for the stale percentages.")
    b.stat("Unused accounts, % of enabled", f"SELECT round(100.0 * count(*) FILTER (WHERE {stale}) / NULLIF(count(*), 0), 1) "
           f"{enabled}", unit="percent", decimals=1, thresholds=STALE_PCT,
           description="Enabled accounts Falcon Identity flags STALE_ACCOUNT (no recent activity). "
                       "Disable or confirm still needed.")
    b.stat("Unused staff accounts, %", f"SELECT round(100.0 * count(*) FILTER (WHERE {stale}) / "
           f"NULLIF(count(*), 0), 1) {enabled} AND {people}", unit="percent", decimals=1, thresholds=STALE_PCT,
           description="As left, for human accounts only, excluding service / mailbox / generic accounts and "
                       "shared-domain VPN / remote-app second accounts: roughly, staff who've left or moved on.")
    factors = b.bars("Accounts by risk factor", """
        SELECT f.factor_type AS "Factor", count(DISTINCT f.entity_id) AS "Accounts"
        FROM identity_risk_factors f JOIN identity_entities e ON e.source = f.source AND e.entity_id = f.entity_id
        WHERE NOT e.retired AND e.site_label IN ($site) GROUP BY 1 ORDER BY 2 DESC LIMIT 15""", w=12, h=8,
           thresholds=[{"color": "orange", "value": None}])
    b.ts("Risk factor trend", f"""
        SELECT snapshot_date::timestamp AS time, replace(metric, 'factor:', '') AS metric, sum(value) AS value
        FROM daily_identity_metrics WHERE metric LIKE 'factor:%' AND site_label IN ($site) AND {rng_d('snapshot_date')}
        GROUP BY 1, 2 ORDER BY 1""", w=12)
    b.ts("Stale accounts, % of enabled", f"""
        SELECT snapshot_date::timestamp AS time,
               round(100.0 * sum(value) FILTER (WHERE metric = 'cat:stale_accounts')
                     / NULLIF(sum(value) FILTER (WHERE metric = 'total:enabled_accounts'), 0), 1) AS "All enabled accounts",
               round(100.0 * sum(value) FILTER (WHERE metric = 'total:stale_people')
                     / NULLIF(sum(value) FILTER (WHERE metric = 'total:enabled_people'), 0), 1) AS "People's main accounts"
        FROM daily_identity_metrics
        WHERE metric IN ('cat:stale_accounts', 'total:enabled_accounts', 'total:stale_people', 'total:enabled_people')
          AND site_label IN ($site) AND {rng_d('snapshot_date')}
        GROUP BY 1 HAVING sum(value) FILTER (WHERE metric = 'total:enabled_accounts') > 0 ORDER BY 1""",
         w=24, h=7, unit="percent", colors={"All enabled accounts": "orange", "People's main accounts": "red"},
         description="From the nightly identity snapshot (history from 14 Oct 2026, when the enabled-account "
                     "totals started being recorded).")
    b.table("Identity remediation list", """
        SELECT coalesce(e.upn, e.display_name) AS "Account", e.sam_account_name AS "Logon name", e.domain AS "Domain",
               e.site_label AS "Site", e.risk_severity AS "Severity", round(e.risk_score::numeric, 2) AS "Risk score",
               string_agg(f.factor_type, ', ' ORDER BY f.factor_type) AS "Risk factors",
               e.enabled AS "Enabled",
               round(EXTRACT(EPOCH FROM now() - e.password_last_change) / 86400.0) AS "Password age (days)",
               e.ou AS "AD location (OU)"
        FROM identity_entities e
        LEFT JOIN identity_risk_factors f ON f.source = e.source AND f.entity_id = e.entity_id
        WHERE NOT e.retired AND e.site_label IN ($site) AND e.risk_severity IN ('high','medium')
        GROUP BY e.source, e.entity_id, e.upn, e.display_name, e.sam_account_name, e.domain, e.site_label,
                 e.risk_severity, e.risk_score, e.enabled, e.password_last_change, e.ou
        ORDER BY e.risk_score DESC NULLS LAST LIMIT 500""", h=10, overrides=[sev_cell(), bg("Password age (days)")],
        description="Work list for the service desk (users) and cyber/systems (privileged/service accounts).")

    b.row("Entra ID", note="Entra ID Protection risk and MFA registration (needs the Entra app registration; "
          "empty until the **entra** collector is enabled).")
    b.stat("Users at risk", "SELECT count(*) FROM entra_risky_users WHERE site_label IN ($site)", thresholds=BAD_UP)
    b.stat("Confirmed compromised", "SELECT count(*) FROM entra_risky_users WHERE risk_state = 'confirmedCompromised' "
           "AND site_label IN ($site)", thresholds=BAD_UP)
    b.stat("Risk detections (range)", f"SELECT count(*) FROM entra_risk_detections WHERE site_label IN ($site) "
           f"AND {rng_ts('detected_at')}", thresholds=NEUTRAL)
    b.stat("MFA registered", "SELECT round(100.0 * count(*) FILTER (WHERE is_mfa_registered) / NULLIF(count(*),0), 1) "
           "FROM entra_mfa_registration WHERE site_label IN ($site)", unit="percent", thresholds=GOOD_PCT, decimals=1)
    b.stat("Admins without MFA", "SELECT count(*) FROM entra_mfa_registration WHERE is_admin AND NOT is_mfa_registered "
           "AND site_label IN ($site)", thresholds=[{"color": "green", "value": None}, {"color": "red", "value": 1}], w=8)
    b.bars("MFA registration by site", """
        SELECT site_label AS "Site", round(100.0 * count(*) FILTER (WHERE is_mfa_registered) / NULLIF(count(*),0), 1) AS "MFA %"
        FROM entra_mfa_registration WHERE site_label IN ($site) GROUP BY 1 ORDER BY 2""", w=8, h=8, unit="percent",
           minmax=(0, 100), thresholds=GOOD_PCT)
    b.table("Risky users", """
        SELECT upn AS "User", site_label AS "Site", risk_level AS "Risk", risk_state AS "State",
               risk_detail AS "Detail", risk_last_updated AS "Updated", tenant AS "Tenant"
        FROM entra_risky_users WHERE site_label IN ($site)
        ORDER BY CASE risk_level WHEN 'high' THEN 1 WHEN 'medium' THEN 2 ELSE 3 END, risk_last_updated DESC""",
            w=16, h=8, overrides=[sev_cell("Risk")])
    b.table("Recent risk detections", f"""
        SELECT detected_at AS "Detected", upn AS "User", site_label AS "Site", risk_event_type AS "Type",
               risk_level AS "Risk", risk_state AS "State", ip_address AS "IP", concat_ws(', ', city, country) AS "Location"
        FROM entra_risk_detections WHERE site_label IN ($site) AND {rng_ts('detected_at')}
        ORDER BY detected_at DESC LIMIT 200""", h=8, overrides=[sev_cell("Risk")])

    b.row("Sign-in activity", collapsed=True)
    for q, title, dims in (("signins", "Sign-ins: success vs failure", None),
                           ("mfa_failures", "MFA denied", None),
                           ("legacy_auth", "Old sign-in methods that skip MFA", None),
                           ("risky_signins", "Risky sign-ins", None),
                           ("ca_failures", "Sign-ins blocked by access policy", None)):
        b.ts(title, f"""
            SELECT snapshot_date::timestamp AS time, dimension AS metric, sum(value) AS value
            FROM azure_log_metrics WHERE query_name = '{q}' AND site_label IN ($site) AND {rng_d('snapshot_date')}
            GROUP BY 1, 2 ORDER BY 1""", colors={"failure": "red", "success": "green", "high": "red", "medium": "dark-yellow"})
    b.row("Behind a number", collapsed=True, note="Click a tile's number or a bar in **Accounts by risk factor** "
          "to list what it counts here, full screen. Esc goes back. " + EXPORT_HINT)
    id_enabled = "e.enabled IS NOT FALSE AND COALESCE(e.account_kind, 'human') <> 'out_of_scope'"
    id_focus = {"High-risk accounts": "e.risk_severity = 'high'", "Medium-risk accounts": "e.risk_severity = 'medium'",
                "Enabled, password > 1 year": "e.enabled AND e.password_last_change < now() - interval '365 days'",
                "Enabled accounts": id_enabled, "Stale enabled accounts": f"{id_enabled} AND {stale}",
                "Stale people's main accounts": f"{id_enabled} AND {stale} AND {people}",
                "With this risk factor": "EXISTS (SELECT 1 FROM identity_risk_factors f WHERE f.source = e.source "
                                         "AND f.entity_id = e.entity_id AND f.factor_type = $KEY)"}
    F = "${focus:sqlstring}"
    drill = items_drill(b, [
        item_cols("'Account (Falcon Identity)'", "coalesce(e.upn, e.sam_account_name, e.display_name)", "e.site_label",
                  "e.risk_severity", 1,
                  "concat_ws(' · ', (SELECT string_agg(f.factor_type, ', ' ORDER BY f.factor_type) FROM "
                  "identity_risk_factors f WHERE f.source = e.source AND f.entity_id = e.entity_id), 'password ' || "
                  "floor(EXTRACT(EPOCH FROM now() - e.password_last_change) / 86400) || ' days old', "
                  "CASE WHEN e.enabled IS FALSE THEN 'disabled' END, e.account_kind)", "NULL")
        + f" FROM identity_entities e WHERE ({focus_case(id_focus)}) AND NOT e.retired AND e.site_label IN ($site)",
        item_cols("'User (Entra ID Protection)'", "coalesce(upn, display_name)", "site_label", "risk_level", 1,
                  "concat_ws(' · ', risk_state, risk_detail)", "risk_last_updated")
        + f" FROM entra_risky_users WHERE ({F} = 'Users at risk' OR ({F} = 'Confirmed compromised' "
          "AND risk_state = 'confirmedCompromised')) AND site_label IN ($site)",
        item_cols("'Entra risk detection'", "upn", "site_label", "risk_level", 1,
                  "concat_ws(' · ', risk_event_type, risk_state, ip_address, concat_ws(', ', city, country))",
                  "detected_at")
        + f" FROM entra_risk_detections WHERE {F} = 'Risk detections (range)' AND site_label IN ($site) "
          f"AND {rng_ts('detected_at')}",
        item_cols("'User without MFA'", "upn", "site_label", "CASE WHEN is_admin THEN 'high' END", 1,
                  "concat_ws(' · ', CASE WHEN is_admin THEN 'holds an admin role' END, "
                  "CASE WHEN is_mfa_capable THEN 'MFA capable' END)", "NULL")
        + f" FROM entra_mfa_registration WHERE (({F} = 'Without MFA registered' AND is_mfa_registered IS NOT TRUE) "
          f"OR ({F} = 'Admins without MFA' AND is_admin AND NOT is_mfa_registered)) AND site_label IN ($site)",
    ], "What the number you clicked counts. Ranges follow the time picker.")
    link_tiles(b, "secops-identity", drill["id"], {
        "High-risk accounts": "High-risk accounts", "Medium-risk accounts": "Medium-risk accounts",
        "Enabled, password > 1 year": "Enabled, password > 1 year", "Enabled accounts": "Enabled accounts",
        "Unused accounts, % of enabled": "Stale enabled accounts",
        "Unused staff accounts, %": "Stale people's main accounts", "Users at risk": "Users at risk",
        "Confirmed compromised": "Confirmed compromised", "Risk detections (range)": "Risk detections (range)",
        "MFA registered": "Without MFA registered", "Admins without MFA": "Admins without MFA"}, keep_time=True)
    cell_links(factors, "secops-identity", drill["id"], {"Accounts": "With this risk factor"},
               dkey_col="Factor", keep_time=True, noun="the accounts")
    return dashboard("secops-identity", "Identity",
                     "Falcon Identity Protection account risk, Entra ID risk and MFA, and sign-in activity.", b,
                     help=ENDPOINT_IDENTITY_HELP, tags=("identity",),
                     extra_vars=[textbox_var("dkey", "Key"), textbox_var("focus", "Showing", "All")])


# =====================================================================
#  3. Email, External exposure
# =====================================================================
# Published services (collectors/published_services.py), matched to servers by internal address at read time
PUB_BASE = """published_exposure p
    LEFT JOIN LATERAL (SELECT a.hostname, a.source_asset_id AS aid FROM assets a
                       WHERE a.source = 'falcon' AND NOT a.retired AND p.int_ip = ANY(a.ips)
                       ORDER BY a.last_seen DESC NULLS LAST LIMIT 1) fa ON TRUE
    LEFT JOIN LATERAL (SELECT l.display_name AS name FROM lm_devices l
                       WHERE NOT l.retired AND p.int_ip = ANY(l.ips) LIMIT 1) lm ON TRUE"""
PUB_WHERE = "NOT p.retired AND p.site_label IN ($site)"
# scope among internet-facing services; 'wan' = published from a WAN interface only and not seen by the external
# scan (view published_exposure; owner, 2026-12-12: WAN available, not internet-facing)
PUB_SCOPE = "CASE WHEN p.exposure_reach = 'wan' THEN 'wan' ELSE p.scope END"
PUB_SCOPE_LABEL = (f"CASE {PUB_SCOPE} WHEN 'unrestricted' THEN 'Unrestricted' WHEN 'geo' THEN 'Geo-restricted' "
                   "WHEN 'broad' THEN 'Broad' WHEN 'wan' THEN 'WAN only' ELSE 'Strict' END")
PUB_RANK = f"array_position(ARRAY['unrestricted', 'geo', 'broad', 'strict', 'wan'], {PUB_SCOPE})"
NAT_VERDICT_COLORS = {"Target retired": "red", "Conflicting NAT": "orange", "Target stale": "orange",
                      "Port not seen": "orange", "Port not on front end": "red", "Front end down": "red",
                      "No live backend": "red", "All ports": "dark-yellow", "Target unknown": "dark-yellow",
                      "OK": "green"}
FE_STATE_COLORS = {"UP": "green", "DOWN": "red", "OUT OF SERVICE": "orange"}
PORT_STATE_COLORS = {"Listening": "green", "Partly seen": "dark-yellow", "Not seen": "orange", "No sensor": "text",
                     "All ports": "dark-yellow", "Unknown ports": "text", "Front end": "blue"}
PUB_SCOPE_COLORS = {"Unrestricted": "red", "Geo-restricted": "orange", "Broad": "dark-yellow", "Strict": "text",
                    "WAN only": "blue"}

EMAIL_EXTERNAL_HELP = {
    "Phishing (range)": "Check Point phishing events (including suspected) in the range.",
    "Malware (range)": "Check Point malware events (including suspected) in the range.",
    "Suspicious (range)": "Events Check Point marked suspicious rather than confirmed, in the range.",
    "Sensitive data sent (range)": "Outgoing mail that matched a data-loss-prevention (DLP) rule in the range.",
    "Unusual activity (range)": "Check Point anomaly events (unusual sending behaviour) in the range.",
    "Critical or high (range)": "Email events Check Point rated high or critical, in the range.",
    "Top sending domains (threats)": "Sender domains behind the most threat events, and how many sites they hit.",
    "Recent critical or high emails": "High and critical email events in the range, newest first.",
    "Messages reported (range)": "Messages covered by DMARC aggregate reports in the range.",
    "DMARC pass": "Share of reported messages that passed DMARC.",
    "SPF aligned": "Share of reported messages whose SPF result aligned with the From domain.",
    "DKIM aligned": "Share of reported messages with an aligned DKIM signature.",
    "Rejected / quarantined": "Messages receivers rejected or quarantined because of our DMARC policy.",
    "Failed DMARC per day (top 5 domains)": "Messages that failed DMARC per day, for the five From domains with "
                                            "the most failures in the range; every other domain is summed as Other.",
    "Domains": "Per From domain: volume, pass rates and what receivers did with failures.",
    "External assets": "Internet-facing assets Hadrian monitors (domains, IPs, services), excluding archived ones.",
    "Open external risks": "Risks Hadrian currently has open against our assets. **Leads to** = what the "
                           "asset's address reaches on premises (Our public addresses below: the servers at the end "
                           "of the firewall and load balancer path), or for a name with no address, the server our "
                           "internal DNS ties it to, through a load balancer if it resolves to one (\"(by name)\").",
    "Critical + High": "Open external risks rated critical or high.",
    "Known exploited, on the internet": "Open external risks with a CVE on CISA's Known Exploited list.",
    "Past fix deadline": "Open external risks older than the time allowed to fix their severity (the SLA).",
    "Fixed (range)": "External risks Hadrian closed in the range (fixed, or no longer found).",
    "Reopened (range)": "External risks that came back in the range after being closed (Hadrian marks them "
                        "Reopened), whatever their state now. Many of these means Hadrian is closing risks when a "
                        "scan simply misses them, so some of Fixed isn't really fixed. Counted from the deploy on; "
                        "risks already Reopened before then count once, with no date.",
    "External risks trend": "Open external risks per day by severity, from the nightly snapshot.",
    "External asset inventory": "Every monitored internet-facing asset with its IPs, ports and technologies.",
    "Published, not in Hadrian": "Internet-facing addresses the firewall publishes that no current Hadrian asset "
                                 "has (or only an archived one): Hadrian isn't scanning them, so their risks are "
                                 "missing from this page.",
    "Seen from outside, path not traced": "Addresses in our own public ranges that Hadrian sees, where we can't "
                                          "trace a current firewall rule or load balancer to something live "
                                          "(outbound-only addresses left out). "
                                          "Something answers there: find out what.",
    "Our addresses Hadrian sees": "Addresses in our own public ranges that Hadrian has a current asset for.",
    "Our public addresses": "Every address in our public ranges that Hadrian has (or had), a firewall rule "
        "publishes (or did), or the NetScaler serves directly. **Leads to** = firewall object:port → server or load "
        "balancer:port (with its backends up, where the NetScaler is read), and any NetScaler virtual server on the "
        "address itself. **Traced** = a current rule or virtual server reaches something live. **Nothing live behind "
        "it** = current rules, but every target is retired, stale, unknown or down. **Rule removed** = only rules "
        "since removed published it (**Removed rule went to** says where). **Outbound only** = nothing publishes it, "
        "but managed hosts send from it (Falcon's external IP): an outbound / NAT address the scan finds, not a way "
        "in; **Outbound for** names them. **No rule found** = nothing we collect publishes it and no host sends from "
        "it: another firewall, a direct route, or a rule we don't read. **Ends at (servers)** follows the "
        "load balancers to the servers at the end (external ADC → internal ADC → servers, up to 4 hops; \"(down)\" = "
        "the load balancer's health check fails, \"(load balancer down)\" = a load balancer on the way is down), and **Traced** through a load balancer needs one of those UP. "
        "Hadrian-seen addresses first.",
    "WAN rules, not in Hadrian": "Addresses published by a rule from a WAN interface that Hadrian has no asset for. "
                                 "A WAN rule may not reach the internet, but if it does, nothing outside is checking "
                                 "it. Worth a look: confirm each one, then add it to Hadrian or leave it.",
    "Port not seen by Hadrian": "Published on an address Hadrian has, but Hadrian hasn't recorded the published "
                                "port: either Hadrian isn't checking it, or the port doesn't answer from outside.",
    "Published but not covered by Hadrian": "One row per published external address and port that Hadrian doesn't "
        "cover. **Not in Hadrian** = no current Hadrian asset has the address: add it (or the name it's published "
        "as) to Hadrian's scope. **Archived in Hadrian** = only an archived or removed Hadrian asset had it: "
        "unarchive it if it's still published, or remove the firewall rule. **WAN rule, not in Hadrian** = the "
        "same, for a rule from a WAN interface: maybe not internet-facing, but nothing outside checks it. **Port not "
        "seen** = Hadrian has the address but not this port. Private addresses are left out. Matched on address only: a service sharing an address Hadrian already sees (several names behind one "
        "load balancer address) isn't flagged here even if Hadrian doesn't know its name.",
}

def email():
    b = Builder()
    # event_type is split into genuine threats vs bulk mail classification
    # (see email_types.py) -- on real data, graymail+spam alone was ~97% of
    # all HEC events, which was swamping "Top sending domains (threats)"
    # with legitimate bulk senders (LinkedIn, Zoom, Canva notification
    # traffic) instead of actual phishing/malware senders.
    b.text(f"Check Point HEC email threats and DMARC alignment: the messaging team's page. Internet-facing assets "
           f"are on **External exposure**. {HOVER}", h=2)
    b.row("Email threats (Check Point HEC)", note="Security events Check Point raised on mail in the selected "
          "range: one email can raise more than one. Site = the recipient's domain.")
    for t, title in (("phishing", "Phishing"), ("malware", "Malware"), ("suspicious", "Suspicious"),
                      ("dlp", "Sensitive data sent"), ("anomaly", "Unusual activity")):
        b.stat(f"{title} (range)", f"SELECT count(*) FROM email_events WHERE site_label IN ($site) "
               f"AND event_type LIKE '%{t}%' AND {rng_ts('created_at')}", thresholds=NEUTRAL)
    b.stat("Critical or high (range)", f"SELECT count(*) FROM email_events WHERE site_label IN ($site) "
           f"AND severity IN ('critical','high') AND {rng_ts('created_at')}", thresholds=BAD_UP)
    b.stat("Not remediated", f"SELECT count(*) FROM email_events WHERE site_label IN ($site) "
           f"AND state IN ('new','detected','pending') AND event_type IN {sql_in(THREAT_EVENT_TYPES)} "
           f"AND {rng_ts('created_at')}", h=8, thresholds=BAD_UP,
           description="Threat events (not bulk/graymail) still in a detected/pending state -- not quarantined "
                        "or otherwise actioned.")
    # Widths below are picked to tile the 24-unit grid exactly (4+20=24,
    # 12+12=24) -- rebalance together if you add/remove a panel in this row.
    b.ts("Email events per day by type", f"""
        SELECT snapshot_date::timestamp AS time, event_type AS metric, sum(events) AS value
        FROM daily_email_metrics WHERE site_label IN ($site) AND {rng_d('snapshot_date')}
        GROUP BY 1, 2 ORDER BY 1""", w=20, h=8, stack=True, bars=True,
        description="Every HEC event type, including bulk mail classification (graymail/spam) -- see the "
                     "Top sending domains panels below for threats and bulk mail split apart.")
    threat_domains = b.table("Top sending domains (threats)", f"""
        SELECT sender_domain AS "Sender domain", count(*) AS "Events", count(DISTINCT site_label) AS "Sites hit"
        FROM email_events WHERE site_label IN ($site) AND {rng_ts('created_at')} AND sender_domain IS NOT NULL
        AND event_type IN {sql_in(THREAT_EVENT_TYPES)}
        GROUP BY 1 ORDER BY 2 DESC LIMIT 15""", w=12, h=8)
    bulk_domains = b.table("Top sending domains (bulk / graymail)", f"""
        SELECT sender_domain AS "Sender domain", count(*) AS "Events", count(DISTINCT site_label) AS "Sites hit"
        FROM email_events WHERE site_label IN ($site) AND {rng_ts('created_at')} AND sender_domain IS NOT NULL
        AND event_type IN {sql_in(BULK_EVENT_TYPES)}
        GROUP BY 1 ORDER BY 2 DESC LIMIT 15""", w=12, h=8,
        description="Bulk mail classification and SaaS-usage visibility (graymail/spam/shadow IT) -- real "
                     "volume, not inherently malicious. Kept visible so it isn't just dropped from the data.")
    b.table("Recent critical or high emails", f"""
        SELECT created_at AS "Time", event_type AS "Type", severity AS "Severity", state AS "State",
               site_label AS "Site", sender AS "Sender", recipient_domain AS "Recipient domain",
               action_taken AS "Action", link AS "Link"
        FROM email_events WHERE site_label IN ($site) AND severity IN ('critical','high') AND {rng_ts('created_at')}
        ORDER BY created_at DESC LIMIT 200""", h=9, overrides=[sev_cell()], links={"Link": "${__value.raw}"})

    b.row("Mail sent in our name (DMARC)", note="Aggregate reports from receiving mail servers about mail claiming to be "
          "from our domains. Low pass rates are usually a misconfigured legitimate sender, not spoofing.")
    b.stat("Messages reported (range)", f"SELECT sum(messages) FROM dmarc_daily WHERE site_label IN ($site) "
           f"AND {rng_d('report_date')}", thresholds=NEUTRAL)
    b.stat("DMARC pass", f"SELECT round(100.0 * sum(dmarc_pass) / NULLIF(sum(messages),0), 1) FROM dmarc_daily "
           f"WHERE site_label IN ($site) AND {rng_d('report_date')}", unit="percent", thresholds=GOOD_PCT, decimals=1)
    b.stat("SPF aligned", f"SELECT round(100.0 * sum(spf_aligned) / NULLIF(sum(messages),0), 1) FROM dmarc_daily "
           f"WHERE site_label IN ($site) AND {rng_d('report_date')}", unit="percent", thresholds=GOOD_PCT, decimals=1)
    b.stat("DKIM aligned", f"SELECT round(100.0 * sum(dkim_aligned) / NULLIF(sum(messages),0), 1) FROM dmarc_daily "
           f"WHERE site_label IN ($site) AND {rng_d('report_date')}", unit="percent", thresholds=GOOD_PCT, decimals=1)
    b.stat("Failed DMARC (range)", f"SELECT sum(messages - dmarc_pass) FROM dmarc_daily WHERE site_label IN ($site) "
           f"AND {rng_d('report_date')}", thresholds=NEUTRAL,
           description="Spoofing attempts AND your own misconfigured senders -- the source table below separates them.")
    b.stat("Rejected / quarantined", f"SELECT sum(rejected + quarantined) FROM dmarc_daily WHERE site_label IN ($site) "
           f"AND {rng_d('report_date')}", thresholds=NEUTRAL)
    # Failed volume, not pass rate: a per-domain rate line for every subdomain
    # was unreadable, and low-volume ones swing 0-100% on a handful of messages.
    # Full width throughout -- at half width the tables cut off domains and senders.
    b.ts("Failed DMARC per day (top 5 domains)", f"""
        WITH top AS (SELECT header_from FROM dmarc_daily WHERE site_label IN ($site) AND {rng_d('report_date')}
                     GROUP BY 1 ORDER BY sum(messages - dmarc_pass) DESC LIMIT 5)
        SELECT report_date::timestamp AS time,
               CASE WHEN header_from IN (SELECT header_from FROM top) THEN header_from ELSE 'Other' END AS metric,
               sum(messages - dmarc_pass) AS value
        FROM dmarc_daily WHERE site_label IN ($site) AND {rng_d('report_date')}
        GROUP BY 1, 2 ORDER BY 1""", w=24, stack=True, bars=True)
    domains = b.table("Domains", f"""
        SELECT header_from AS "Domain", site_label AS "Site", sum(messages) AS "Messages",
               round(100.0 * sum(dmarc_pass) / NULLIF(sum(messages),0), 1) AS "DMARC %",
               round(100.0 * sum(spf_aligned) / NULLIF(sum(messages),0), 1) AS "SPF %",
               round(100.0 * sum(dkim_aligned) / NULLIF(sum(messages),0), 1) AS "DKIM %",
               sum(rejected) AS "Rejected", sum(quarantined) AS "Quarantined", count(DISTINCT source_ip) AS "Sources"
        FROM dmarc_daily WHERE site_label IN ($site) AND {rng_d('report_date')}
        GROUP BY 1, 2 ORDER BY 3 DESC""", h=8,
            overrides=[thresh_bg("DMARC %", GOOD_PCT), thresh_bg("SPF %", GOOD_PCT), thresh_bg("DKIM %", GOOD_PCT)])
    sources = b.table("Top failing sources", f"""
        SELECT source_ip AS "Source IP", coalesce(source_name, source_base_domain) AS "Sender",
               source_country AS "Country", string_agg(DISTINCT header_from, ', ') AS "Claimed domains",
               sum(messages - dmarc_pass) AS "Failed msgs", sum(messages) AS "Total msgs",
               bool_or(spf_aligned > 0 OR dkim_aligned > 0) AS "Partly aligned"
        FROM dmarc_daily WHERE site_label IN ($site) AND {rng_d('report_date')} AND messages > dmarc_pass
        GROUP BY 1, 2, 3 ORDER BY 5 DESC LIMIT 50""", h=8,
            description="'Partly aligned' sources are usually legitimate senders missing SPF/DKIM setup, not spoofers.")

    b.row("Behind a number", collapsed=True, note="Click a tile's number, or a count in the domain or source "
          "tables, to list what it counts here, full screen. Esc goes back. " + EXPORT_HINT)
    F = "${focus:sqlstring}"
    mail_focus = {t: f"event_type LIKE '%{k}%'" for k, t in (("phishing", "Phishing"), ("malware", "Malware"),
                  ("suspicious", "Suspicious"), ("dlp", "Sensitive data sent"), ("anomaly", "Unusual activity"))}
    mail_focus.update({
        "High+ severity": "severity IN ('critical','high')",
        "Not remediated": f"state IN ('new','detected','pending') AND event_type IN {sql_in(THREAT_EVENT_TYPES)}",
        "Threats from this domain": f"event_type IN {sql_in(THREAT_EVENT_TYPES)} AND sender_domain = $KEY",
        "Bulk mail from this domain": f"event_type IN {sql_in(BULK_EVENT_TYPES)} AND sender_domain = $KEY"})
    dmarc_n = {"Messages reported": "messages", "DMARC failures": "messages - dmarc_pass",
               "Not SPF aligned": "messages - spf_aligned", "Not DKIM aligned": "messages - dkim_aligned",
               "Rejected or quarantined": "rejected + quarantined", "Mail for this domain": "messages",
               "Failing mail from this source": "messages - dmarc_pass"}
    dmarc_sum = "CASE %s %s END" % (F, " ".join(f"WHEN '{k}' THEN sum({v})" for k, v in dmarc_n.items()))
    dmarc_filter = {k: "true" for k in dmarc_n}
    dmarc_filter.update({"Mail for this domain": "header_from = $KEY", "Failing mail from this source": "source_ip = $KEY"})
    drill = items_drill(b, [
        item_cols("'Email'", "coalesce(sender, sender_domain)", "site_label", "severity", 1,
                  "concat_ws(' · ', event_type, 'to ' || recipient_domain, state, action_taken)", "created_at")
        + f" FROM email_events WHERE ({focus_case(mail_focus)}) AND site_label IN ($site) AND {rng_ts('created_at')}",
        item_cols("'Mail claiming ' || header_from", "coalesce(source_name, source_base_domain, source_ip)",
                  "site_label", "NULL", dmarc_sum,
                  "concat_ws(' · ', source_ip, source_country, sum(messages) || ' messages', round(100.0 * "
                  "sum(dmarc_pass) / NULLIF(sum(messages), 0)) || '% passed DMARC')", "max(report_date)")
        + f" FROM dmarc_daily WHERE ({focus_case(dmarc_filter)}) AND site_label IN ($site) AND {rng_d('report_date')} "
          f"GROUP BY header_from, site_label, source_ip, source_name, source_base_domain, source_country "
          f"HAVING {dmarc_sum} > 0",
    ], "What the number you clicked counts. Email and DMARC follow the time picker; DMARC rows are one per "
       "claimed domain and sending server.")
    link_tiles(b, "secops-email", drill["id"], {
        **{f"{t} (range)": t for t in ("Phishing", "Malware", "Suspicious", "Sensitive data sent", "Unusual activity")},
        "Critical or high (range)": "High+ severity", "Not remediated": "Not remediated",
        "Messages reported (range)": "Messages reported", "DMARC pass": "DMARC failures",
        "SPF aligned": "Not SPF aligned", "DKIM aligned": "Not DKIM aligned", "Failed DMARC (range)": "DMARC failures",
        "Rejected / quarantined": "Rejected or quarantined"}, keep_time=True)
    cell_links(threat_domains, "secops-email", drill["id"], {"Events": "Threats from this domain"},
               dkey_col="Sender domain", keep_time=True, noun="the emails")
    cell_links(bulk_domains, "secops-email", drill["id"], {"Events": "Bulk mail from this domain"},
               dkey_col="Sender domain", keep_time=True, noun="the emails")
    cell_links(domains, "secops-email", drill["id"], {"Messages": "Mail for this domain"},
               dkey_col="Domain", site_col="Site", keep_time=True, noun="the sending servers")
    cell_links(sources, "secops-email", drill["id"], {"Failed msgs": "Failing mail from this source"},
               dkey_col="Source IP", keep_time=True, noun="the claimed domains")
    return dashboard("secops-email", "Email", "Check Point HEC email threats and DMARC alignment from parsedmarc.", b,
                     help=EMAIL_EXTERNAL_HELP, tags=("email",),
                     extra_vars=[textbox_var("dkey", "Key"), textbox_var("focus", "Showing", "All")])


# Published on a public external address (published_checks), not covered by Hadrian: status Not in Hadrian (an
# internet rule, and no current Hadrian asset has the address) | WAN rule, not in Hadrian (the same, from a WAN
# interface: maybe not internet-facing, but nothing outside checks) | Archived in Hadrian (only archived / removed
# ones had it) | Port not seen (Hadrian has the single address, a single published port isn't among its ports).
# Ranges count as covered when any address in them is seen (seen_externally) and aren't port-checked.
HADRIAN_GAPS = r"""
    SELECT c.*, hp.ports AS hadrian_ports, hr.gone_seen,
           CASE WHEN NOT c.seen_externally AND hr.gone THEN 'Archived in Hadrian'
                WHEN NOT c.seen_externally AND c.fw_reach = 'internet' THEN 'Not in Hadrian'
                WHEN NOT c.seen_externally THEN 'WAN rule, not in Hadrian'
                WHEN c.ext_port ~ '^\d+$' AND hp.ports IS NOT NULL AND NOT c.ext_port = ANY (hp.ports)
                    THEN 'Port not seen' END AS status
    FROM published_checks c
    LEFT JOIN LATERAL (SELECT array_agg(DISTINCT pt ORDER BY pt) AS ports
                       FROM external_assets e CROSS JOIN LATERAL unnest(e.ips) x(ip)
                       CROSS JOIN LATERAL unnest(coalesce(e.ports, '{}')) pt
                       WHERE e.source = 'hadrian' AND NOT e.retired AND x.ip = c.ext_ip) hp ON TRUE
    LEFT JOIN LATERAL (SELECT count(*) > 0 AS gone, max(e.last_seen) AS gone_seen
                       FROM external_assets e CROSS JOIN LATERAL unnest(e.ips) x(ip)
                       WHERE e.source = 'hadrian' AND e.retired AND x.ip = c.ext_ip) hr ON TRUE
    WHERE NOT c.retired AND coalesce(c.ext_ip, '') <> ''
      AND c.site_label IN ($site)
      AND NOT CASE WHEN c.ext_ip ~ '^\d{1,3}(\.\d{1,3}){3}$'
                   THEN c.ext_ip::inet << ANY ('{10.0.0.0/8,172.16.0.0/12,192.168.0.0/16,100.64.0.0/10}'::inet[])
                   ELSE FALSE END
"""
HADRIAN_GAPS = f"SELECT * FROM ({HADRIAN_GAPS}) h WHERE status IS NOT NULL"


def external():
    b = Builder()
    b.text("What Hadrian sees from the internet: external assets and the risks on them. How it moves over time "
           "is on **Attack surface**; what the firewall publishes on **Published Services & NAT**; Hadrian "
           f"triage and tagging on the **Worklist**. {HOVER}", h=2)
    b.row("External attack surface (Hadrian)", note="What Hadrian sees from the internet. **Confirmed** = "
          "verified, unpatched-technology or infected-device risks; the rest are unverified detections.")
    b.stat("External assets", "SELECT count(*) FROM external_assets WHERE NOT retired AND site_label IN ($site)",
           thresholds=NEUTRAL, w=3)
    b.stat("Open external risks", "SELECT count(*) FROM fact_vuln_findings_current WHERE source = 'hadrian' "
           "AND site_label IN ($site)", thresholds=NEUTRAL, w=3)
    b.stat("Critical + High", "SELECT count(*) FROM fact_vuln_findings_current WHERE source = 'hadrian' "
           "AND severity IN ('critical','high') AND site_label IN ($site)", thresholds=BAD_UP, w=3)
    b.stat("Known exploited, on the internet", "SELECT count(*) FROM fact_vuln_findings_current WHERE source = 'hadrian' "
           "AND has_kev AND site_label IN ($site)", thresholds=[{"color": "green", "value": None}, {"color": "red", "value": 1}])
    b.stat("Past fix deadline", "SELECT count(*) FROM fact_vuln_findings_current WHERE source = 'hadrian' "
           "AND sla_breach AND site_label IN ($site)", thresholds=BAD_UP, w=3)
    b.stat("Fixed (range)", f"SELECT count(*) FROM vuln_findings WHERE source = 'hadrian' AND state = 'FIXED' "
           f"AND site_label IN ($site) AND {rng_ts('last_fixed')}",
           thresholds=[{"color": "green", "value": None}], w=4)
    b.stat("Reopened (range)", f"SELECT count(*) FROM vuln_findings WHERE source = 'hadrian' "
           f"AND site_label IN ($site) AND {rng_ts('last_reopened')}", thresholds=ORANGE_AT_1, w=4)
    b.ts("External risks trend", f"""
        SELECT snapshot_date::timestamp AS time, sum(crit) AS "Critical", sum(high) AS "High",
               sum(medium) AS "Medium", sum(low) AS "Low"
        FROM daily_source_metrics WHERE source = 'hadrian' AND site_label IN ($site) AND {rng_d('snapshot_date')}
        GROUP BY 1 ORDER BY 1""", colors=SEV_COLORS, stack=True)
    b.table("Open external risks", """
        WITH pp AS MATERIALIZED (SELECT host(ip) AS ip,
                                        coalesce(ends_at, path, 'no path: ' || lower(path_state)) AS leads
                                 FROM public_address_paths)
        SELECT f.severity AS "Severity", f.title AS "Risk", f.hostname AS "Asset", f.site_label AS "Site",
               (SELECT string_agg(DISTINCT z.l, '; ') FROM (
                    SELECT pp.leads AS l FROM external_assets e JOIN pp ON pp.ip = ANY (e.ips)
                    WHERE e.source = 'hadrian' AND e.asset_id = f.source_asset_id
                    UNION
                    SELECT x.hostname || ' (by name)' FROM external_assets e
                    JOIN asset_exposure x ON lower(e.name) = ANY (SELECT lower(n) FROM unnest(x.external_names) n)
                    WHERE e.source = 'hadrian' AND e.asset_id = f.source_asset_id) z) AS "Leads to",
               f.plugin_family AS "Category", CASE WHEN f.has_kev THEN 'Yes' END AS "Known exploited",
               round(f.age_days::numeric, 0) AS "Age (days)",
               CASE WHEN f.sla_breach THEN 'Yes' END AS "Past fix deadline",
               nullif(f.times_reopened, 0) AS "Times reopened", f.solution AS "Fix"
        FROM fact_vuln_findings_current f WHERE f.source = 'hadrian' AND f.site_label IN ($site)
        ORDER BY CASE f.severity WHEN 'critical' THEN 1 WHEN 'high' THEN 2 WHEN 'medium' THEN 3 ELSE 4 END,
                 f.age_days DESC
        LIMIT 300""", w=12, h=8, overrides=[sev_cell(), bg("Age (days)"), bg("Times reopened")])
    inventory = b.table("External asset inventory", """
        SELECT name AS "Asset", site_label AS "Site", asset_type AS "Type", array_to_string(ips, ', ') AS "IPs",
               array_to_string(ports, ', ') AS "Ports", array_to_string(technologies, ', ') AS "Technologies",
               last_seen AS "Last seen",
               (SELECT count(*) FROM fact_vuln_findings_current f WHERE f.source = 'hadrian'
                  AND f.source_asset_id = external_assets.asset_id) AS "Open risks"
        FROM external_assets WHERE NOT retired AND site_label IN ($site)
        ORDER BY "Open risks" DESC, name LIMIT 500""", h=9, overrides=[bg("Open risks")])
    # Coverage: what the firewall publishes to the internet that Hadrian doesn't scan. Matched on the external
    # address (as published_exposure.seen_externally), and on the port where both sides give one.
    b.row("Is Hadrian seeing everything we publish?", note="Public addresses the firewall publishes, checked "
          "against Hadrian's assets. Anything listed isn't being scanned from outside, so its risks can't show on this "
          "page. Matched on address and port, not name.")
    b.stat("Published, not in Hadrian", f"SELECT count(DISTINCT (ext_ip, ext_port)) FROM ({HADRIAN_GAPS}) g "
           "WHERE status IN ('Not in Hadrian', 'Archived in Hadrian')", thresholds=ORANGE_AT_1, w=8)
    b.stat("WAN rules, not in Hadrian", f"SELECT count(DISTINCT (ext_ip, ext_port)) FROM ({HADRIAN_GAPS}) g "
           "WHERE status = 'WAN rule, not in Hadrian'", thresholds=ORANGE_AT_1, w=8)
    b.stat("Port not seen by Hadrian", f"SELECT count(DISTINCT (ext_ip, ext_port)) FROM ({HADRIAN_GAPS}) g "
           "WHERE status = 'Port not seen'", thresholds=ORANGE_AT_1, w=8)
    b.table("Published but not covered by Hadrian", f"""
        SELECT status AS "Hadrian", ext_ip AS "External address", coalesce(nullif(ext_port, ''), 'all') AS "Port",
               string_agg(DISTINCT coalesce(object_name, rule_name), ', ') AS "Published as",
               string_agg(DISTINCT coalesce(target_name, int_ip), ', ') AS "Points at",
               string_agg(DISTINCT site_label, ', ') AS "Site",
               string_agg(DISTINCT scope, ', ') AS "Who can reach it",
               array_to_string(max(hadrian_ports), ', ') AS "Ports Hadrian sees",
               max(gone_seen) AS "Hadrian last saw it", min(first_seen) AS "Published since"
        FROM ({HADRIAN_GAPS}) g
        GROUP BY status, ext_ip, ext_port
        ORDER BY CASE status WHEN 'Not in Hadrian' THEN 1 WHEN 'Archived in Hadrian' THEN 2
                             WHEN 'WAN rule, not in Hadrian' THEN 3 ELSE 4 END,
                 bool_or(scope = 'unrestricted') DESC, ext_ip, ext_port""", h=9, overrides=[
        {"matcher": {"id": "byName", "options": "Hadrian"},
         "properties": [{"id": "custom.cellOptions", "value": {"type": "color-background"}},
                        {"id": "mappings", "value": [{"type": "value", "options": {
                            "Not in Hadrian": {"color": "red", "index": 0},
                            "Archived in Hadrian": {"color": "orange", "index": 1},
                            "WAN rule, not in Hadrian": {"color": "blue", "index": 2},
                            "Port not seen": {"color": "yellow", "index": 3}}}]}]}])
    # Our public ranges (config public_ranges): every address there leads, or led, to something on premises
    b.row("Our public addresses: where each one leads", note="Every address in our own public ranges that Hadrian "
          "sees, a firewall rule publishes, or the NetScaler serves, traced through the firewall rule to the server or "
          "load balancer behind it. **No rule found** and **Rule removed** on an address Hadrian still sees are the "
          "ones to chase: something answers there and we can't say what. Every site; ranges are set in config "
          "(collectors.published_services.public_ranges).")
    b.stat("Seen from outside, path not traced", "SELECT count(*) FROM public_address_paths "
           "WHERE hadrian_sees = 'Yes' AND path_state NOT IN ('Traced', 'Outbound only')", thresholds=ORANGE_AT_1, w=6)
    b.stat("Our addresses Hadrian sees", "SELECT count(*) FROM public_address_paths WHERE hadrian_sees = 'Yes'",
           thresholds=NEUTRAL, w=6)
    b.table("Our public addresses", """
        SELECT host(ip) AS "Address", range_name AS "Range", path_state AS "Path", hadrian_sees AS "Hadrian sees it",
               coalesce(hadrian_assets, hadrian_archived) AS "Hadrian names",
               array_to_string(hadrian_ports, ', ') AS "Ports Hadrian sees", path AS "Leads to",
               ends_at AS "Ends at (servers)", hops AS "Load balancer hops",
               issues AS "Rule issues", removed_paths AS "Removed rule went to", removed_at AS "Rule last seen",
               egress_names AS "Outbound for (Falcon hosts)", sites AS "Site"
        FROM public_address_paths
        ORDER BY hadrian_sees = 'Yes' DESC,
                 CASE path_state WHEN 'No rule found' THEN 1 WHEN 'Rule removed' THEN 2
                                 WHEN 'Nothing live behind it' THEN 3 WHEN 'Outbound only' THEN 5 ELSE 4 END,
                 ip""", h=10, overrides=[
        {"matcher": {"id": "byName", "options": "Path"},
         "properties": [{"id": "custom.cellOptions", "value": {"type": "color-background"}},
                        {"id": "mappings", "value": [{"type": "value", "options": {
                            "No rule found": {"color": "red", "index": 0},
                            "Rule removed": {"color": "orange", "index": 1},
                            "Nothing live behind it": {"color": "yellow", "index": 2},
                            "Traced": {"color": "green", "index": 3},
                            "Outbound only": {"color": "blue", "index": 4}}}]}]}])
    b.row("Behind a number", collapsed=True, note="Click a tile's number, or **Open risks** in the asset "
          "inventory, to list what it counts here, full screen. Esc goes back. " + EXPORT_HINT)
    F = "${focus:sqlstring}"
    ext_focus = {"Open external risks": "true", "External critical/high": "f.severity IN ('critical','high')",
                 "Known exploited, on the internet": "f.has_kev", "External SLA breaches": "f.sla_breach",
                 "Risks on this asset": "f.source_asset_id IN (SELECT asset_id FROM external_assets "
                                        "WHERE NOT retired AND name = $KEY)"}
    ext_detail = ("concat_ws(' · ', f.title, f.risk_type, CASE WHEN f.has_kev THEN 'KEV' END, "
                  "'reopened ' || nullif(f.times_reopened, 0) || 'x', f.solution)")
    drill = items_drill(b, [
        item_cols("'External risk'", "coalesce(f.hostname, f.source_asset_id)", "f.site_label", "f.severity", 1,
                  ext_detail, "f.first_found")
        + f" FROM fact_vuln_findings_current f WHERE ({focus_case(ext_focus)}) AND f.source = 'hadrian' "
          "AND f.site_label IN ($site)",
        item_cols("'External risk fixed'", "coalesce(f.hostname, f.source_asset_id)", "f.site_label", "f.severity", 1,
                  "concat_ws(' · ', f.title, f.risk_type, f.solution)", "f.last_fixed")
        + f" FROM vuln_findings f WHERE {F} = 'External risks fixed' AND f.source = 'hadrian' AND f.state = 'FIXED' "
          f"AND f.site_label IN ($site) AND {rng_ts('f.last_fixed')}",
        item_cols("'External risk reopened'", "coalesce(f.hostname, f.source_asset_id)", "f.site_label", "f.severity",
                  1, "concat_ws(' · ', f.title, 'now ' || lower(f.state), 'reopened ' || f.times_reopened || 'x', "
                  "f.risk_type)", "f.last_reopened")
        + f" FROM vuln_findings f WHERE {F} = 'External risks reopened' AND f.source = 'hadrian' "
          f"AND f.site_label IN ($site) AND {rng_ts('f.last_reopened')}",
        item_cols("'External asset'", "name", "site_label", "NULL", 1,
                  "concat_ws(' · ', asset_type, array_to_string(ips, ', '), 'ports ' || array_to_string(ports, ', '))",
                  "last_seen")
        + f" FROM external_assets WHERE {F} = 'External assets' AND NOT retired AND site_label IN ($site)",
    ], "What the number you clicked counts. Fixed and reopened risks follow the time picker.")
    link_tiles(b, "secops-external", drill["id"], {
        "External assets": "External assets", "Open external risks": "Open external risks",
        "Critical + High": "External critical/high", "Known exploited, on the internet": "Known exploited, on the internet",
        "Past fix deadline": "External SLA breaches", "Fixed (range)": "External risks fixed",
        "Reopened (range)": "External risks reopened"}, keep_time=True)
    cell_links(inventory, "secops-external", drill["id"], {"Open risks": "Risks on this asset"},
               dkey_col="Asset", site_col="Site", noun="the risks")
    return dashboard("secops-external", "External exposure", "Hadrian's external attack surface: internet-facing "
                     "assets and the risks on them.", b, help=EMAIL_EXTERNAL_HELP, tags=("exposure",),
                     extra_vars=[textbox_var("dkey", "Key"), textbox_var("focus", "Showing", "All")])


# =====================================================================
#  3b. Published Services & NAT (for the network team)
# =====================================================================
# Reworked 2026-12-23 (owner: the old page, 34 panels of per-rule tiles and wide tables, was unusable). Now: what
# needs doing, with the action spelled out; what we publish, one row per server; load balancers; and one detail
# panel with every column, opened by clicking any count. Same data (published_checks, published_unused).
NAT_UID = "secops-published-nat"


def team_of(name_expr, alias="tm"):
    """LATERAL join: a server's teams from LogicMonitor, by short hostname (as STUCK_TEAMS), as one string."""
    return (f"LEFT JOIN LATERAL (SELECT string_agg(DISTINCT trim(tv), ', ') AS teams FROM lm_devices l "
            f"CROSS JOIN LATERAL unnest(string_to_array(l.team, ',')) tv WHERE NOT l.retired AND trim(tv) <> '' "
            f"AND l.host_key = lower(split_part({name_expr}, '.', 1))) {alias} ON TRUE")


def stat_link(panel, uid, drill_id, focus, dkey="", noun="these", keep_time=False, keep=("site",)):
    """Clicking a stat's number opens the dashboard's drill panel listing what it counts.
    `keep`: variables carried over as they are (site, plus any filter the drill also applies)."""
    parts = ["${%s:queryparam}" % v for v in keep]
    parts += ["var-focus=" + quote(focus), "var-dkey=" + quote(dkey), f"viewPanel={drill_id}"]
    if keep_time:
        parts.insert(1, "${__url_time_range}")
    panel["fieldConfig"]["defaults"]["links"] = [{"title": f"List {noun}", "url": f"/d/{uid}/?" + "&".join(parts)}]


def col_links(panel, uid, drill_id, cols, dkey_col, noun="these", keep_time=False, keep=("site",)):
    """Table columns (column -> focus) link to the drill panel with dkey = the clicked row's `dkey_col`."""
    for col, focus in cols.items():
        parts = ["${%s:queryparam}" % v for v in keep]
        parts += ["var-focus=" + quote(focus), "var-dkey=" + fld(dkey_col), f"viewPanel={drill_id}"]
        if keep_time:
            parts.insert(1, "${__url_time_range}")
        panel["fieldConfig"]["overrides"].append({
            "matcher": {"id": "byName", "options": col},
            "properties": [{"id": "links", "value": [{"title": f"List {noun}", "url": f"/d/{uid}/?" + "&".join(parts)}]}]})


# One "Behind a number" list per dashboard: every branch returns the same seven columns, so one table can list
# hosts, alerts, accounts, emails or mail sources. A branch runs only when $focus names one of its counts.
# "Count" is how much of the clicked number each row carries, so the column adds up to it.
def item_cols(what, item, site, sev, count, detail, when):
    return (f'SELECT ({what})::text AS "What", ({item})::text AS "Item", ({site})::text AS "Site", '
            f'({sev})::text AS "Severity", ({count})::bigint AS "Count", ({detail})::text AS "Detail", '
            f'({when})::timestamptz AS "When"')


def items_drill(b, branches, description, title="Behind a number", h=12):
    sql = ("SELECT * FROM (\n          " + "\n          UNION ALL\n          ".join(branches) + "\n        ) d "
           "ORDER BY CASE lower(\"Severity\") WHEN 'critical' THEN 1 WHEN 'high' THEN 2 WHEN 'medium' THEN 3 "
           "WHEN 'low' THEN 4 ELSE 5 END, \"Count\" DESC, \"When\" DESC NULLS LAST LIMIT 5000")
    p = b.table(title, sql, h=h, overrides=[sev_cell()])
    p["title"] = title + ": ${focus} ${dkey}"
    p["description"] = (f"{description} **Count** is how much of the clicked number each row carries, so the "
                        f"column adds up to it. Opened directly it's empty. {EXPORT_HINT}")
    return p


def walk_panels(ps):
    for p in ps:
        yield p
        yield from walk_panels(p.get("panels") or [])


def link_tiles(b, uid, drill_id, title_focus, keep_time=False, keep=("site",)):
    """Stat tiles by title -> focus: clicking the number opens the drill panel."""
    found = {p["title"]: p for p in walk_panels(b.panels) if p["type"] == "stat" and p["title"] in title_focus}
    missing = set(title_focus) - set(found)
    assert not missing, f"no stat titled {missing}"
    for title, focus in title_focus.items():
        stat_link(found[title], uid, drill_id, focus, noun="what this counts", keep_time=keep_time, keep=keep)


def cell_links(panel, uid, drill_id, cols, dkey_col=None, site_col=None, keep_time=False, noun="these"):
    """Table cells (column -> focus) open the drill panel: dkey = the row's `dkey_col`, and the Site filter set to
    the row's `site_col` (else carried over). A bar gauge takes one entry, linked on every bar."""
    for col, focus in cols.items():
        parts = [f"var-site={fld(site_col)}" if site_col else "${site:queryparam}"]
        if keep_time:
            parts.append("${__url_time_range}")
        parts += ["var-focus=" + quote(focus), "var-dkey=" + (fld(dkey_col) if dkey_col else ""),
                  f"viewPanel={drill_id}"]
        link = [{"title": f"List {noun}" + (" for this site" if site_col else ""), "url": f"/d/{uid}/?" + "&".join(parts)}]
        if panel["type"] == "bargauge":
            panel["fieldConfig"]["defaults"]["links"] = link
        else:
            panel["fieldConfig"]["overrides"].append(
                {"matcher": {"id": "byName", "options": col}, "properties": [{"id": "links", "value": link}]})


C_SCOPE = PUB_SCOPE.replace("p.", "c.")
C_SCOPE_LABEL = PUB_SCOPE_LABEL.replace("p.", "c.")
C_RANK = PUB_RANK.replace("p.", "c.")
# What to do about a published service, first match wins (most certain and most urgent first). The checks behind
# each are published_checks' issues (db_schema.py); "Review" is every remaining rule open to any internet source.
NAT_ACTIONS = [
    ("Remove: the server behind it is retired", "'Target retired' = ANY(c.issues)"),
    ("Fix or remove: nothing on the load balancer serves it",
     "c.issues && ARRAY['Port not on front end', 'Front end down', 'No live backend']"),
    ("Fix: another VIP maps the same external address and port", "'Conflicting NAT' = ANY(c.issues)"),
    ("Identify: nothing we know holds the internal address", "'Target unknown' = ANY(c.issues)"),
    ("Check: the server has not been seen in 7 days", "'Target stale' = ANY(c.issues)"),
    ("Check: the server never listens on the published port", "'Port not seen' = ANY(c.issues)"),
    ("Narrow: the whole host is published (all ports)", "'All ports' = ANY(c.issues)"),
    ("Protect: open to anyone, no Falcon sensor", f"{C_SCOPE} = 'unrestricted' AND c.port_state = 'No sensor'"),
    ("Review: open to anyone", f"{C_SCOPE} = 'unrestricted'"),
]
NAT_UNUSED_ACTION = "Delete: no enabled rule uses this VIP"
NAT_ACTION_LABELS = [a for a, _ in NAT_ACTIONS] + [NAT_UNUSED_ACTION]
NAT_ACTION_RANK = "array_position(ARRAY[%s], t.action)" % ", ".join(f"'{a}'" for a in NAT_ACTION_LABELS)
NAT_ACTION_COLORS = {a: ("red" if a.startswith(("Remove", "Fix", "Protect")) else
                         "orange" if a.startswith(("Identify", "Check", "Narrow", "Delete")) else "text")
                     for a in NAT_ACTION_LABELS}
NAT_ACTION_CASE = "CASE " + " ".join(f"WHEN {cond} THEN '{a}'" for a, cond in NAT_ACTIONS) + " END"
NAT_TEAM = team_of("t.target")
# One row per published service (kind 'rule') or unused VIP (kind 'unused'), with the action to take (NULL = none).
NAT_ROWS = f"""(
    SELECT 'rule' AS kind, {NAT_ACTION_CASE} AS action,
           array_to_string(c.issues, ', ') AS issues, c.target_name AS target, c.target_state, c.target_seen,
           c.port_state, {C_SCOPE_LABEL} AS scope, {C_RANK} AS scope_rank, coalesce(c.src_detail, '') AS sources,
           coalesce(c.ext_ip, '') || coalesce(':' || c.ext_port, '') AS ext, c.int_ip,
           coalesce(nullif(array_to_string(c.ports, ', '), ''), c.int_port, '') AS ports,
           CASE WHEN cardinality(c.services) > 0 THEN c.services ELSE ARRAY['(not read)'] END AS services,
           c.rule_id || coalesce(' ' || c.rule_name, '') AS rule, c.object_name AS object, c.container,
           array_to_string(c.device_scope, ', ') AS devices, c.site_label, c.first_seen,
           c.fe_ends AS ends, c.fe_hops AS hops
    FROM published_checks c WHERE NOT c.retired
    UNION ALL
    SELECT 'unused', '{NAT_UNUSED_ACTION}', initcap(u.reason), NULL, NULL, NULL, NULL, 'Unused', 9, '',
           coalesce(u.ext_ip, '') || coalesce(':' || u.ext_port, ''), coalesce(u.int_addr, ''), '', ARRAY[]::text[],
           '(no rule)', u.object_name, u.container, array_to_string(u.device_scope, ', '), u.site_label, u.first_seen,
           NULL, NULL
    FROM published_unused u WHERE NOT u.retired
) t {NAT_TEAM}"""
NAT_WHERE = "t.site_label IN ($site)"
NAT_FOCUS = {
    "All": "true",
    "Needs action": "t.action IS NOT NULL",
    "Action": "t.action = $KEY",
    "Action, open to anyone": "t.action = $KEY AND t.scope = 'Unrestricted'",
    "Internet-facing": "t.kind = 'rule' AND t.scope <> 'WAN only'",
    "Scope": "t.kind = 'rule' AND t.scope = $KEY",
    "No sensor": "t.kind = 'rule' AND t.port_state = 'No sensor'",
    "Internal address": "t.int_ip = $KEY",
    "Rule": "t.rule = $KEY",
    "Service": "t.kind = 'rule' AND $KEY = ANY(t.services)",
    "Service, internet-facing": "t.kind = 'rule' AND $KEY = ANY(t.services) AND t.scope <> 'WAN only'",
    "Service, open to anyone": "t.kind = 'rule' AND $KEY = ANY(t.services) AND t.scope = 'Unrestricted'",
    "Service, WAN only": "t.kind = 'rule' AND $KEY = ANY(t.services) AND t.scope = 'WAN only'",
}
NAT_SCOPE_COLORS = dict(PUB_SCOPE_COLORS, Unused="dark-yellow")

NAT_HELP = {
    "What needs doing": "Each action, how many published services need it, how many internal addresses, how many of "
                        "those are open to any internet source, and the oldest. Click a number for the list.",
    "To do": "Every published service with an action, most urgent action first, then broadest scope. Click a "
             "server to see everything published to it, or a rule to see everything the rule publishes. **Behind the load "
             "balancer** = for a rule into the NetScaler, the servers at the end, followed through every load balancer "
             "on the way (external → internal ADC, up to 4 hops): \"(down)\" = its health check fails, \"(load "
             "balancer down)\" = a virtual server on the way isn't UP; \"Gateway <name>\" = a NetScaler Gateway, which "
             "ends the connection itself and serves the rule while it's UP. **Nothing on the load balancer serves it** "
             "means no virtual server on the port, one that's down, or no server UP at the end of the chain. GSLB "
             "virtual servers aren't read, so a rule into one reads as nothing serving it.",
    "Internet-facing services": "Published services the internet can reach: from an internet interface, or from a "
                                "WAN interface on an address the external scan sees.",
    "Open to anyone": "Internet-facing services whose rule admits any source (all / any, or a negated blocklist).",
    "Geo-restricted": "Admits a country or region (geography objects): anyone there, attackers included.",
    "Broad": "Admits cloud / SaaS ranges, ranges wider than strict_max_addresses, or sources the collector couldn't "
             "classify (counted broad to be safe).",
    "Strict": "Admits only named hosts, FQDNs or small subnets (partners, vendors).",
    "WAN only": "From a WAN interface only, and the external scan doesn't see the external address: reachable across "
                "the WAN, not counted as internet-facing.",
    "Internal addresses": "Distinct internal addresses something is published to.",
    "No security sensor": "Published internal addresses with no Falcon host seen in 7 days on them (load balancers "
                        "excluded): appliances, Linux, or retired servers whose VIP outlived them.",
    "Published servers": "One row per internal address something is published to: what holds it, the broadest "
                         "scope that reaches it, every external address and port, what needs doing, and for a "
                         "load balancer the servers at the end of the chain. Click Services for each rule in full.",
    "Published by service": "Published services per firewall service object (HTTPS, RDP, ALL...): RDP, SMB or ALL "
                            "open to anyone are the first to question. Click a count for the rules.",
    "Load balancer virtual servers": "Each virtual server on the load balancers the collector reads (NetScaler): "
                                     "its state, its own backends up out of bound (a backend can be the next load "
                                     "balancer's virtual server, listed as its own row), the servers behind it and the firewall "
                                     "rules publishing it. Click the address for those rules.",
    "Servers behind the load balancers": "Every virtual server x backend pair, with the backend's state and whether Falcon saw "
                              "the backend server listening on that port in 35 days.",
}


def published_nat():
    b = Builder()
    b.text("What the firewalls publish (FortiManager policies and VIPs, read nightly), what each rule points at, and "
           "what to do about the ones with a problem. **Start with What needs doing.** Every number opens the list "
           "behind it, with every detail (rule, object, firewall, sources, team) to export and hand on. "
           "Changes over time are on the **Attack surface** dashboard. " + HOVER, h=3)

    links = []   # (panel, focus, dkey): stat links, set once the drill panel exists
    b.row("What needs doing", note="One action per published service, the first that applies: a rule pointing at "
          "nothing alive comes before a scope to review. **Review: open to anyone** isn't a fault: confirm each "
          "still needs any source, and narrow it if not.")
    summary = b.table("What needs doing", f"""
        SELECT t.action AS "Action", count(*) AS "Services", count(DISTINCT t.int_ip) AS "Internal addresses",
               count(*) FILTER (WHERE t.scope = 'Unrestricted') AS "Open to anyone",
               min(t.first_seen)::date AS "Oldest (first seen)"
        FROM {NAT_ROWS} WHERE {NAT_WHERE} AND t.action IS NOT NULL
        GROUP BY t.action ORDER BY {NAT_ACTION_RANK}""", w=24, h=8,
                      overrides=[map_cell("Action", NAT_ACTION_COLORS)])
    todo = b.table("To do", f"""
        SELECT t.action AS "Action", coalesce(t.target, '(unknown)') AS "Server", t.ends AS "Behind the load balancer",
               t.scope AS "Who can reach it",
               t.ext AS "External", t.int_ip AS "Internal", t.ports AS "Ports", t.rule AS "Rule",
               t.object AS "Object", t.issues AS "All issues", tm.teams AS "Team", t.site_label AS "Site",
               t.first_seen::date AS "First seen"
        FROM {NAT_ROWS} WHERE {NAT_WHERE} AND t.action IS NOT NULL
        ORDER BY {NAT_ACTION_RANK}, t.scope_rank, t.first_seen LIMIT 2000""", h=12,
                   overrides=[map_cell("Action", NAT_ACTION_COLORS), map_cell("Who can reach it", NAT_SCOPE_COLORS)])

    b.row("What we publish", note="Who can reach it: **Open to anyone**, **Geo-restricted** (country objects), "
          "**Broad** (cloud / SaaS or large ranges), **Strict** (named sources). **WAN only**: from a WAN interface, "
          "and the external scan doesn't see it, so not counted as internet-facing.")
    rules = f"SELECT count(*) FROM {NAT_ROWS} WHERE {NAT_WHERE} AND t.kind = 'rule'"
    for label, cond, focus, dkey, th, w in (
            ("Internet-facing services", "t.scope <> 'WAN only'", "Internet-facing", "", NEUTRAL, 4),
            ("Open to anyone", "t.scope = 'Unrestricted'", "Scope", "Unrestricted", RED_AT_1, 3),
            ("Geo-restricted", "t.scope = 'Geo-restricted'", "Scope", "Geo-restricted", ORANGE_AT_1, 3),
            ("Broad", "t.scope = 'Broad'", "Scope", "Broad", ORANGE_AT_1, 3),
            ("Strict", "t.scope = 'Strict'", "Scope", "Strict", NEUTRAL, 3),
            ("WAN only", "t.scope = 'WAN only'", "Scope", "WAN only", NEUTRAL, 2)):
        links.append((b.stat(label, f"{rules} AND {cond}", thresholds=th, w=w), focus, dkey))
    links.append((b.stat("Internal addresses", f"SELECT count(DISTINCT t.int_ip) FROM {NAT_ROWS} WHERE {NAT_WHERE} "
                         "AND t.kind = 'rule'", thresholds=NEUTRAL, w=3), "All", ""))
    links.append((b.stat("No security sensor", f"SELECT count(DISTINCT t.int_ip) FROM {NAT_ROWS} WHERE {NAT_WHERE} "
                         "AND t.kind = 'rule' AND t.port_state = 'No sensor'", thresholds=ORANGE_AT_1, w=3),
                  "No sensor", ""))
    needs = "coalesce(string_agg(DISTINCT t.action, '; ') FILTER (WHERE t.action NOT LIKE 'Review:%'), '')"
    servers = b.table("Published servers", f"""
        SELECT coalesce(t.target, '(unknown)') AS "Server", t.int_ip AS "Internal", t.target_state AS "State",
               (array_agg(t.scope ORDER BY t.scope_rank))[1] AS "Widest reach", count(*) AS "Services",
               string_agg(DISTINCT nullif(t.ext, ''), ', ') AS "External",
               string_agg(DISTINCT nullif(t.ports, ''), ', ') AS "Ports",
               {needs} AS "Needs", string_agg(DISTINCT t.ends, '; ') AS "Behind the load balancer",
               max(tm.teams) AS "Team", max(t.site_label) AS "Site"
        FROM {NAT_ROWS} WHERE {NAT_WHERE} AND t.kind = 'rule'
        GROUP BY t.int_ip, t.target, t.target_state
        ORDER BY min(t.scope_rank), {needs} = '', 1 LIMIT 2000""", w=15, h=12,
                      overrides=[map_cell("Widest reach", NAT_SCOPE_COLORS),
                                 map_cell("State", {"Live": "green", "Stale": "orange", "Retired": "red",
                                                    "Unknown": "dark-yellow", "Front end": "blue"})])
    by_svc = b.table("Published by service", f"""
        SELECT s AS "Service", count(*) FILTER (WHERE t.scope <> 'WAN only') AS "Internet-facing",
               count(*) FILTER (WHERE t.scope = 'Unrestricted') AS "Open to anyone",
               count(*) FILTER (WHERE t.scope = 'WAN only') AS "WAN only",
               count(DISTINCT t.int_ip) AS "Internal addresses"
        FROM {NAT_ROWS} CROSS JOIN LATERAL unnest(t.services) s WHERE {NAT_WHERE} AND t.kind = 'rule'
        GROUP BY 1 ORDER BY 3 DESC, 2 DESC, 1 LIMIT 500""", w=9, h=12,
                     overrides=[thresh_bg("Open to anyone", [{"color": "transparent", "value": None},
                                                             {"color": "red", "value": 1}])])

    b.row("Load balancers", note="Rules into a load balancer the collector reads (NetScaler), followed to the "
          "servers behind it. State as the appliance reports it.")
    lbs = b.table("Load balancer virtual servers", """
        SELECT s.source_name AS "Load balancer", s.vserver_type || ' ' || s.vserver AS "Virtual server",
               s.vip AS "Address", coalesce(s.vport, 'any') AS "Port", s.protocol AS "Type", s.vserver_state AS "State",
               count(DISTINCT (s.backend_ip, s.backend_port)) FILTER (WHERE upper(coalesce(s.backend_state, '')) = 'UP')
                   || ' of ' || count(DISTINCT (s.backend_ip, s.backend_port)) FILTER (WHERE s.backend_ip IS NOT NULL)
                   AS "Servers up",
               string_agg(DISTINCT coalesce(fa.hostname, lm.display_name, s.backend_ip), ', ') AS "Servers behind it",
               coalesce(max(r.rules), '(not published)') AS "Published by"
        FROM front_end_services s
        LEFT JOIN LATERAL (SELECT string_agg(DISTINCT p.rule_id || coalesce(' ' || p.rule_name, ''), ', ') AS rules
                           FROM published_services p WHERE NOT p.retired AND p.int_ip = s.vip) r ON TRUE
        LEFT JOIN LATERAL (SELECT a.hostname FROM assets a
                           WHERE a.source = 'falcon' AND NOT a.retired AND s.backend_ip = ANY(a.ips)
                           ORDER BY a.last_seen DESC NULLS LAST LIMIT 1) fa ON TRUE
        LEFT JOIN LATERAL (SELECT l.display_name FROM lm_devices l
                           WHERE NOT l.retired AND s.backend_ip = ANY(l.ips) LIMIT 1) lm ON TRUE
        WHERE NOT s.retired
        GROUP BY 1, 2, 3, 4, 5, 6
        ORDER BY max(r.rules) IS NULL, upper(coalesce(s.vserver_state, '')) = 'UP',
                 count(*) FILTER (WHERE upper(coalesce(s.backend_state, '')) = 'UP') > 0, 1, 2
        LIMIT 1000""", h=10, overrides=[map_cell("State", FE_STATE_COLORS)])
    b.row("Servers behind the load balancers", collapsed=True)
    b.table("Servers behind the load balancers", """
        SELECT s.source_name AS "Load balancer", s.vserver_type || ' ' || s.vserver AS "Virtual server",
               s.vip || coalesce(':' || s.vport, '') AS "Address", s.vserver_state AS "State",
               coalesce(s.backend_ip || coalesce(':' || s.backend_port, ''), '(none bound)') AS "Server address",
               s.backend_state AS "Server state", coalesce(fa.hostname, lm.display_name) AS "Server",
               CASE WHEN fa.aid IS NULL THEN 'No sensor'
                    WHEN EXISTS (SELECT 1 FROM server_listen_ports lp WHERE lp.aid = fa.aid
                                 AND lp.port::text = s.backend_port AND lp.last_seen > now() - interval '35 days')
                    THEN 'Yes' ELSE 'Not seen' END AS "Falcon saw",
               s.via AS "Via"
        FROM front_end_services s
        LEFT JOIN LATERAL (SELECT a.hostname, a.source_asset_id AS aid FROM assets a
                           WHERE a.source = 'falcon' AND NOT a.retired AND s.backend_ip = ANY(a.ips)
                           ORDER BY a.last_seen DESC NULLS LAST LIMIT 1) fa ON TRUE
        LEFT JOIN LATERAL (SELECT l.display_name FROM lm_devices l
                           WHERE NOT l.retired AND s.backend_ip = ANY(l.ips) LIMIT 1) lm ON TRUE
        WHERE NOT s.retired
        ORDER BY s.source_name, s.vserver, s.backend_ip LIMIT 3000""", h=10,
            overrides=[map_cell("State", FE_STATE_COLORS), map_cell("Server state", FE_STATE_COLORS),
                       map_cell("Falcon saw", {"Yes": "green", "Not seen": "orange"})])

    b.row("Published services behind a number", collapsed=True,
          note="Click any number above to list what it counts here, full "
          "screen, with every detail. Esc goes back. " + EXPORT_HINT)
    drill = b.table("Published services behind a number", f"""
        SELECT coalesce(t.action, 'None') AS "Action", t.issues AS "Issues", t.target AS "Server",
               t.ends AS "Behind the load balancer", t.hops AS "Load balancer hops",
               t.target_state AS "Target", t.target_seen::date AS "Last seen", t.port_state AS "Port check",
               t.scope AS "Who can reach it", t.sources AS "Sources", t.ext AS "External", t.int_ip AS "Internal",
               t.ports AS "Ports", array_to_string(t.services, ', ') AS "Services", t.rule AS "Rule",
               t.object AS "Object", t.container AS "Where", t.devices AS "Firewalls", tm.teams AS "Team",
               t.site_label AS "Site", t.first_seen::date AS "First seen"
        FROM {NAT_ROWS} WHERE {NAT_WHERE} AND {focus_case(NAT_FOCUS)}
        ORDER BY {NAT_ACTION_RANK} NULLS LAST, t.scope_rank, t.int_ip, t.rule LIMIT 3000""", h=14,
                    overrides=[map_cell("Action", NAT_ACTION_COLORS), map_cell("Who can reach it", NAT_SCOPE_COLORS)])
    drill["title"] = "Published services behind a number: ${focus} ${dkey}"
    drill["description"] = ("What the number you clicked counts, one row per published service. Opened directly "
                            "it's empty: click a number above. " + EXPORT_HINT)
    did = drill["id"]
    for panel, focus, dkey in links:
        stat_link(panel, NAT_UID, did, focus, dkey, noun="these services")
    col_links(summary, NAT_UID, did, {"Services": "Action", "Internal addresses": "Action",
                                      "Open to anyone": "Action, open to anyone"}, "Action", noun="these services")
    col_links(todo, NAT_UID, did, {"Server": "Internal address", "Internal": "Internal address"}, "Internal",
              noun="everything published to this address")
    col_links(todo, NAT_UID, did, {"Rule": "Rule"}, "Rule", noun="everything this rule publishes")
    col_links(servers, NAT_UID, did, {"Services": "Internal address", "Server": "Internal address"}, "Internal",
              noun="these services")
    col_links(by_svc, NAT_UID, did, {"Internet-facing": "Service, internet-facing",
                                     "Open to anyone": "Service, open to anyone", "WAN only": "Service, WAN only",
                                     "Internal addresses": "Service"}, "Service", noun="these services")
    col_links(lbs, NAT_UID, did, {"Address": "Internal address", "Published by": "Internal address"}, "Address",
              noun="the rules publishing this address")
    return dashboard(NAT_UID, "Published Services & NAT",
                     "What the firewalls publish to the internet and the WAN, what needs doing about each published "
                     "service (dead targets, conflicting or whole-host NAT, scopes to review, unused VIPs), and "
                     "what sits behind the load balancers.", b, help=NAT_HELP, tags=("network",),
                     extra_vars=(textbox_var("focus", "Focus"), textbox_var("dkey", "Key")))


# =====================================================================
#  3c. Attack surface: how it's moving, what changed, exposed hosts
# =====================================================================
# Owner, 2026-12-23: an actionable attack surface page -- what was reduced in the last 7-30 days, what grew,
# where it's slipping -- with every number drillable to the items, to hand to the teams doing the work.
# Built on view attack_surface_items (db_schema.py): past counts are rebuilt from when each item was first seen
# and when it went, so they need no snapshot table, but use each item's current scope.
AS_UID = "secops-attack-surface"
AS_MEASURES = impact_spec.ATTACK_SURFACE_MEASURES   # shared with the nightly impact counts
AS_KEY = "(CASE ${dkey:sqlstring} %s END)" % " ".join(f"WHEN '{l}' THEN '{k}'" for k, l in AS_MEASURES)
AS_MK = f"{AS_KEY} = ANY(i.measures)"


def as_added(days):
    """Live now, not live `days` ago: what raised the count since then."""
    return f"(i.live AND i.opened::date > current_date - {days})"


def as_removed(days):
    """Live `days` ago, gone now: what lowered it."""
    return f"(NOT i.live AND i.closed::date >= current_date - {days} AND i.opened::date <= current_date - {days})"


AS_IN_ADDED = f"({rng_ts('i.opened')} AND i.opened::date > i.history_from)"
AS_IN_REMOVED = f"({rng_ts('i.closed')})"
AS_GONE = ("CASE i.kind WHEN 'External risk' THEN 'Fixed' WHEN 'External asset' THEN 'Gone or archived' "
           "ELSE 'Removed' END")
AS_NEW = "CASE i.kind WHEN 'External risk' THEN 'Opened' WHEN 'External asset' THEN 'Appeared' ELSE 'Added' END"
AS_FOCUS = {
    "Now": f"{AS_MK} AND i.live",
    "Changed in 7 days": f"{AS_MK} AND ({as_added(7)} OR {as_removed(7)})",
    "Changed in 30 days": f"{AS_MK} AND ({as_added(30)} OR {as_removed(30)})",
    "Added in range": f"{AS_MK} AND {AS_IN_ADDED}",
    "Removed in range": f"{AS_MK} AND {AS_IN_REMOVED}",
}
AS_CHANGE_COLORS = {"Removed": "green", "Fixed": "green", "Gone or archived": "green", "Narrowed": "green",
                    "Less exposed": "green", "Added": "orange", "Opened": "orange", "Appeared": "orange",
                    "Widened": "orange", "More exposed": "orange", "Live": "text"}
# attack_surface_changes (collectors write it as they overwrite scope / reach / exposure tier), aliased c
CHG_BASE = "attack_surface_changes c " + team_of("c.server")
CHG_WHERE = f"c.site_label IN ($site) AND {rng_ts('c.changed_at')}"
CHG_LABEL = ("CASE c.attribute WHEN 'exposure' THEN '' ELSE c.attribute || ': ' END || "
             "coalesce(c.before, '?') || ' -> ' || coalesce(c.after, '?')")
CHG_TILES = [("Rules narrowed", "Narrowed", [{"color": "text", "value": None}, {"color": "green", "value": 1}]),
             ("Hosts less exposed", "Less exposed", [{"color": "text", "value": None}, {"color": "green", "value": 1}]),
             ("Rules widened", "Widened", [{"color": "text", "value": None}, {"color": "orange", "value": 1}]),
             ("Hosts more exposed", "More exposed", [{"color": "text", "value": None}, {"color": "orange", "value": 1}])]
CHANGE_CELL = [{"color": "green", "value": None}, {"color": "text", "value": 0}, {"color": "red", "value": 1}]

# Exposed hosts: managed Falcon hosts the exposure rules put in Public / Possibly public, or that a rule publishes
XH_BASE = ("asset_exposure xe JOIN assets a ON a.source = 'falcon' AND NOT a.retired AND a.source_asset_id = xe.aid "
           "LEFT JOIN dash_asset_risk r ON r.source = 'falcon_spotlight' AND r.source_asset_id = xe.aid "
           "LEFT JOIN host_patch_status p ON p.aid = xe.aid LEFT JOIN host_insights i ON i.aid = xe.aid "
           + team_of("a.hostname"))
XH_WHERE = f"{impact_spec.EXPOSED_HOST} AND a.site_label IN ($site)"
XH_SERVER = "a.product_type IN ('server', 'domain_controller')"
XH_FOCUS = {
    "Exposed hosts": "true",
    "Public": "xe.tier = 'Public'",
    "With a known-exploited vulnerability": "coalesce(r.open_kev_count, 0) > 0",
    "With a critical vulnerability": "coalesce(r.open_critical, 0) > 0",
    "Out-of-support OS": "coalesce(i.os_is_eol, false)",
    "Not patched in 35+ days": f"{XH_SERVER} AND p.last_patch_confirmed < now() - interval '35 days'",
    "Sensor not reporting 7+ days": "a.last_seen < now() - interval '7 days'",
}
XH_ISSUES = ("concat_ws(', ', CASE WHEN coalesce(r.open_kev_count, 0) > 0 THEN 'KEV' END, "
             "CASE WHEN coalesce(r.open_critical, 0) > 0 THEN 'critical' END, "
             "CASE WHEN coalesce(i.os_is_eol, false) THEN 'unsupported OS' END, "
             f"CASE WHEN {XH_FOCUS['Not patched in 35+ days']} THEN 'not patched 35+ days' END, "
             "CASE WHEN a.last_seen < now() - interval '7 days' THEN 'sensor silent' END)")
XH_COLS = f"""a.hostname AS "Host", {EXP_LABEL} AS "Exposure", {XH_ISSUES} AS "Issues",
              r.open_kev_count AS "Known exploited", r.open_critical AS "Critical", r.open_high AS "High",
              floor(EXTRACT(EPOCH FROM now() - p.last_patch_confirmed) / 86400)::int
                  AS "Days since patched", a.os_version AS "OS", a.last_seen::date AS "Last seen",
              xe.reason AS "Why exposed", array_to_string(xe.external_names, ', ') AS "External names",
              tm.teams AS "Team", CASE a.product_type WHEN 'domain_controller' THEN 'DC'
                                  ELSE initcap(coalesce(a.product_type, '')) END AS "Type", a.site_label AS "Site"
"""
XH_ORDER = ("coalesce(r.open_kev_count, 0) DESC, coalesce(r.open_critical, 0) DESC, xe.tier = 'Public' DESC, "
            "coalesce(r.open_high, 0) DESC, a.hostname")
XH_OVERRIDES = [exp_cell(), thresh_bg("Known exploited", [{"color": "transparent", "value": None}, {"color": "red", "value": 1}]),
                thresh_bg("Days since patched", [{"color": "transparent", "value": None},
                                                 {"color": "orange", "value": 36}, {"color": "red", "value": 91}])]

AS_HELP = {
    "How it's moving": "Each measure now, its change over 7 and 30 days (red = grew, green = shrank), and what was "
                       "added and removed in the selected time range. Past counts are rebuilt from when each item "
                       "was first seen and when it went; blank = the source hasn't been collected that long. Click "
                       "any number for the items behind it.",
    "Reduced in the selected range": "Published services and unused VIPs removed from the firewall config, external "
                                     "assets the scan stopped seeing (or that were archived), external risks fixed, "
                                     "rules narrowed and hosts made less exposed. Newest first.",
    "Grew in the selected range": "Published services and unused VIPs added, external assets first seen, external "
                                  "risks opened, rules widened and hosts made more exposed. Nothing first seen on a "
                                  "source's first collection counts (that's the baseline). Newest first.",
    "Rules narrowed": "Published services whose source scope got narrower (e.g. open to anyone -> geo) or whose "
                      "reach went from internet to WAN only, in the range.",
    "Rules widened": "Published services whose source scope got wider, or that went from WAN only to internet.",
    "Hosts less exposed": "Managed hosts whose exposure tier dropped (Public -> Possibly public -> Internal) or that "
                          "stopped being published, in the range.",
    "Hosts more exposed": "Managed hosts whose exposure tier rose or that became published, in the range.",
    "Exposed hosts": "Managed hosts the exposure rules rate Public or Possibly public, or that a firewall rule "
                     "publishes (directly or through a load balancer), from last night's run.",
    "Public": "Exposed hosts rated Public: a firewall or load balancer publishes them, or the external scan sees "
              "their own public address.",
    "With a known-exploited vulnerability": "Exposed hosts with an open finding on CISA's known-exploited list: fix first.",
    "With a critical vulnerability": "Exposed hosts with an open critical finding.",
    "Out-of-support OS": "Exposed hosts on an operating system past end of support.",
    "Not patched in 35+ days": "Exposed servers and DCs whose last confirmed patch is 35+ days old.",
    "Sensor not reporting 7+ days": "Exposed hosts whose Falcon sensor hasn't checked in for 7+ days: no current "
                             "patch or vulnerability data, no protection evidence.",
    "Exposed hosts, worst first": "Every exposed host with its findings, patch age, why it's rated exposed and "
                                  "its team. KEV and critical first.",
    "Published services by who can reach them": "Published services live on each day, by who can reach them. Rebuilt from the "
                                   "config history, using each service's current scope.",
    "External assets and risks": "External assets the scan saw, and open external risks, on each day.",
    "Vulnerabilities on exposed devices": "Open critical + high and KEV findings on exposed hosts, plus external risks "
                                  "(counted as Public), from the nightly snapshot.",
    "Exposed devices: critical + high found vs fixed per week": "Critical and high findings first found and fixed "
                                                                "on exposed assets, per week.",
}


def attack_surface():
    b = Builder()
    b.text("**Attack surface**: what we expose to the internet, how that moved over the last 7 and 30 days, what "
           "changed, and which exposed hosts need work. Every number opens the items behind it (full detail, "
           "server, team) to export and hand on. Use the time range for the change lists (**Last 7 days** for a "
           "weekly look). Rule-level fixes: **Published Services & NAT**. " + HOVER, h=3)

    b.row("How it's moving", note="Published services come from the firewall config, external assets and risks from "
          "the external scan (Hadrian). A service's **current** scope is used for its whole history, since the "
          "collector keeps only the latest; narrowing a rule shows under **Tightened and loosened**.")
    m_vals = ", ".join(f"({n}, '{k}', '{l}')" for n, (k, l) in enumerate(AS_MEASURES))
    moving = b.table("How it's moving", f"""
        SELECT m.label AS "Measure", count(i.kind) FILTER (WHERE i.live) AS "Now",
               CASE WHEN min(i.history_from) <= current_date - 7 THEN count(i.kind) FILTER (WHERE {as_added(7)})
                    - count(i.kind) FILTER (WHERE {as_removed(7)}) END AS "Change, 7 days",
               CASE WHEN min(i.history_from) <= current_date - 30 THEN count(i.kind) FILTER (WHERE {as_added(30)})
                    - count(i.kind) FILTER (WHERE {as_removed(30)}) END AS "Change, 30 days",
               count(i.kind) FILTER (WHERE {AS_IN_ADDED}) AS "Added in range",
               count(i.kind) FILTER (WHERE {AS_IN_REMOVED}) AS "Removed in range",
               min(i.history_from) AS "History from"
        FROM (VALUES {m_vals}) m(ord, key, label)
        LEFT JOIN attack_surface_items i ON m.key = ANY(i.measures) AND i.site_label IN ($site)
        GROUP BY m.ord, m.label ORDER BY m.ord""", h=11,
                     overrides=[{"matcher": {"id": "byName", "options": c},
                                 "properties": [{"id": "custom.cellOptions", "value": {"type": "color-text"}},
                                                {"id": "thresholds", "value": {"mode": "absolute", "steps": CHANGE_CELL}},
                                                {"id": "color", "value": {"mode": "thresholds"}}]}
                                for c in ("Change, 7 days", "Change, 30 days")]
                     + fixed_colors([("Removed in range", "green")]))

    b.row("Tightened and loosened in the selected range", note="What the nightly tables overwrite, logged as it "
          "changes (from the first collection after this was deployed): a published service's source scope or reach "
          "(**narrowed** = fewer sources can reach it, or internet -> WAN only), and a host's exposure tier.")
    chg_stats = []
    for label, change, th in CHG_TILES:
        chg_stats.append((b.stat(label, f"SELECT count(*) FROM {CHG_BASE} WHERE {CHG_WHERE} AND c.change = '{change}'",
                                 thresholds=th, w=6), change))

    b.row("What changed in the selected range")
    ledger = """
        SELECT {date}::date AS "Date", {label} AS "Change", i.kind AS "Kind", i.item AS "Item", i.detail AS "Detail",
               i.rating AS "Rating", i.server AS "Server", i.team AS "Team", i.site_label AS "Site"
        FROM attack_surface_items i WHERE i.site_label IN ($site) AND {cond}
        UNION ALL
        SELECT c.changed_at::date, c.change, c.object_type, c.item, c.detail, {chg_label}, c.server, tm.teams,
               c.site_label
        FROM {chg_base} WHERE {chg_where} AND c.change IN ({changes})
        ORDER BY 1 DESC, 3, 4 LIMIT 2000"""
    common = {"chg_label": CHG_LABEL, "chg_base": CHG_BASE, "chg_where": CHG_WHERE}
    b.table("Reduced in the selected range",
            ledger.format(date="i.closed", label=AS_GONE, cond=AS_IN_REMOVED, changes="'Narrowed', 'Less exposed'",
                          **common),
            w=12, h=11, overrides=[map_cell("Change", AS_CHANGE_COLORS), map_cell("Rating", NAT_SCOPE_COLORS)])
    b.table("Grew in the selected range",
            ledger.format(date="i.opened", label=AS_NEW, cond=AS_IN_ADDED, changes="'Widened', 'More exposed'",
                          **common),
            w=12, h=11, overrides=[map_cell("Change", AS_CHANGE_COLORS), map_cell("Rating", NAT_SCOPE_COLORS)])

    b.row("Exposed hosts: what needs doing", note=EXPOSURE_NOTE)
    xh_stats = []
    for label, th, w in (("Exposed hosts", NEUTRAL, 3), ("Public", NEUTRAL, 3), ("With a known-exploited vulnerability", RED_AT_1, 4),
                         ("With a critical vulnerability", RED_AT_1, 4), ("Out-of-support OS", ORANGE_AT_1, 3),
                         ("Not patched in 35+ days", ORANGE_AT_1, 4), ("Sensor not reporting 7+ days", ORANGE_AT_1, 3)):
        xh_stats.append((b.stat(label, f"SELECT count(*) FROM {XH_BASE} WHERE {XH_WHERE} AND {XH_FOCUS[label]}",
                                thresholds=th, w=w), label))
    b.table("Exposed hosts, worst first", f"SELECT {XH_COLS} FROM {XH_BASE} WHERE {XH_WHERE} ORDER BY {XH_ORDER} "
            "LIMIT 2000", h=11, overrides=XH_OVERRIDES)

    b.row("Trends")
    days = ("generate_series(('${__from:date}'::timestamptz)::date, ('${__to:date}'::timestamptz)::date, "
            "interval '1 day') d")
    live_on = ("d::date >= i.history_from AND i.opened::date <= d::date "
               "AND (i.closed IS NULL OR i.closed::date >= d::date)")
    b.ts("Published services by who can reach them", f"""
        SELECT d AS time, i.rating AS metric, count(*) AS value FROM {days}
        JOIN attack_surface_items i ON i.kind = 'Published service' AND i.site_label IN ($site) AND {live_on}
        GROUP BY 1, 2 ORDER BY 1""", colors=PUB_SCOPE_COLORS, stack=True)
    b.ts("External assets and risks", f"""
        SELECT d AS time, CASE WHEN i.kind = 'External asset' THEN 'External assets'
                               WHEN 'ext_crit_high' = ANY(i.measures) THEN 'Risks: critical / high'
                               ELSE 'Risks: medium / low' END AS metric, count(*) AS value FROM {days}
        JOIN attack_surface_items i ON i.kind IN ('External asset', 'External risk') AND i.site_label IN ($site)
             AND {live_on}
        GROUP BY 1, 2 ORDER BY 1""", colors={"External assets": "blue", "Risks: critical / high": "red",
                                              "Risks: medium / low": "dark-yellow"})
    b.ts("Vulnerabilities on exposed devices", f"""
        SELECT snapshot_date::timestamp AS time,
               sum(open_n) FILTER (WHERE severity IN ('critical', 'high')) AS "Critical + high",
               sum(kev) AS "Known exploited"
        FROM daily_exposure_metrics WHERE site_label IN ($site) AND {rng_d('snapshot_date')}
        GROUP BY 1 ORDER BY 1""", colors={"Critical + high": "orange", "Known exploited": "red"})
    b.ts("Exposed devices: critical + high found vs fixed per week", f"""
        SELECT date_trunc('week', snapshot_date)::timestamp AS time, sum(opened) AS "Opened", sum(fixed) AS "Fixed"
        FROM daily_exposure_flow WHERE site_label IN ($site) AND severity IN ('critical', 'high')
          AND {rng_d('snapshot_date')}
        GROUP BY 1 ORDER BY 1""", colors={"Opened": "orange", "Fixed": "green"}, bars=True)

    b.row("Behind a number", collapsed=True,
          note="Click a number above to list what it counts here, full screen. Esc goes back. "
          + EXPORT_HINT)
    items = b.table("Items behind a number", f"""
        SELECT CASE WHEN i.live THEN 'Live' ELSE {AS_GONE} END AS "Status", i.kind AS "Kind", i.item AS "Item",
               i.detail AS "Detail", i.rating AS "Rating", i.server AS "Server", i.team AS "Team",
               i.site_label AS "Site", i.opened::date AS "First seen", i.closed::date AS "Gone / fixed"
        FROM attack_surface_items i WHERE i.site_label IN ($site) AND {focus_case(AS_FOCUS)}
        ORDER BY i.live, coalesce(i.closed, i.opened) DESC LIMIT 3000""", h=12,
                    overrides=[map_cell("Status", AS_CHANGE_COLORS), map_cell("Rating", NAT_SCOPE_COLORS)])
    items["title"] = "Items behind a number: ${focus} ${dkey}"
    items["description"] = "The items counted in the cell you clicked in How it's moving. " + EXPORT_HINT
    hosts = b.table("Exposed hosts behind a number", f"""
        SELECT {XH_COLS} FROM {XH_BASE} WHERE {XH_WHERE} AND {focus_case(XH_FOCUS)}
        ORDER BY {XH_ORDER} LIMIT 3000""", h=12, overrides=XH_OVERRIDES)
    hosts["title"] = "Exposed hosts behind a number: ${focus}"
    hosts["description"] = "The hosts counted in the tile you clicked. " + EXPORT_HINT
    chg = b.table("Changes behind a number", f"""
        SELECT c.changed_at::date AS "Date", c.change AS "Change", c.object_type AS "Kind", c.item AS "Item",
               c.attribute AS "What changed", c.before AS "Before", c.after AS "After", c.detail AS "Detail",
               c.server AS "Server", tm.teams AS "Team", c.site_label AS "Site"
        FROM {CHG_BASE} WHERE {CHG_WHERE} AND c.change = ${{focus:sqlstring}}
        ORDER BY c.changed_at DESC, c.item LIMIT 3000""", h=12, overrides=[map_cell("Change", AS_CHANGE_COLORS)])
    chg["title"] = "Changes behind a number: ${focus}"
    chg["description"] = "The changes counted in the tile you clicked, in the selected range. " + EXPORT_HINT
    for panel, change in chg_stats:
        stat_link(panel, AS_UID, chg["id"], change, noun="these changes", keep_time=True)
    col_links(moving, AS_UID, items["id"], {"Now": "Now", "Change, 7 days": "Changed in 7 days",
                                            "Change, 30 days": "Changed in 30 days", "Added in range": "Added in range",
                                            "Removed in range": "Removed in range"}, "Measure", noun="these items",
              keep_time=True)
    for panel, focus in xh_stats:
        stat_link(panel, AS_UID, hosts["id"], focus, noun="these hosts")
    return dashboard(AS_UID, "Attack surface",
                     "What we expose to the internet and how it's moving: published services by scope, external "
                     "assets and risks, 7 and 30 day change, what was reduced or grew, and exposed hosts needing "
                     "work.", b, help=AS_HELP, tags=("exposure",), time_from="now-30d",
                     extra_vars=(textbox_var("focus", "Focus"), textbox_var("dkey", "Key")))


# =====================================================================
#  4. SecOps Cyber Team Worklist
# =====================================================================
# "Assessed" = Falcon has ever returned a vulnerability record (any status)
# for the host. A fully patched, assessed host with no history would read
# as unassessed -- rare enough on this estate to be a fair proxy, and the
# API has no "assessed, zero findings" signal to do better with.
ACTIVE_HOSTS = ("SELECT * FROM assets WHERE source = 'falcon' AND NOT retired "
                "AND last_seen > now() - interval '7 days'")
# "Falcon has returned vulnerability data for this host", as an index probe on
# vuln_findings (source, source_asset_id, ...) per host: IN / NOT IN (SELECT DISTINCT
# ...) read the whole multi-GB table and took 2-45 s depending on what was cached.
ASSESSED_A = ("EXISTS (SELECT 1 FROM vuln_findings v WHERE v.source = 'falcon_spotlight' "
              "AND v.source_asset_id = a.source_asset_id)")
CONFIRMED = "('Verified','UnpatchedTechnology','InfectedDevice')"


WORKLIST_HELP = {
    "Protected devices seen this week": "Hosts with a Falcon sensor that checked in within 7 days.",
    "Devices not checked for vulnerabilities": "Active hosts Falcon has returned no vulnerability data for: blind spots in the "
                                 "vulnerability figures.",
    "Coverage by site": "Per site: active hosts, how many are assessed, stale sensors and named machines missing a "
                        "sensor. Worst coverage first.",
    "Network devices by maker": "Sensorless devices seen only on the network, grouped by network-card maker -- "
                                     "a quick way to spot printers, phones, VMs and IoT.",
    "Confirmed risks open": "Open Hadrian risks that are verified, unpatched technology or infected devices.",
    "Passwords stolen by malware (infostealer)": "Open Hadrian infostealer findings: credentials of ours seen in malware logs.",
    "External assets: not tag-matched or not recently seen": "Hadrian assets with no site tag (site guessed from "
                                                             "the domain) or not seen recently.",
    "Extra access accounts (enabled)": "Enabled second accounts in the shared domain used only for VPN or remote "
                                       "apps.",
    "Legacy (no VPN or remote-app group)": "Enabled shared-domain access accounts in neither a VPN nor a remote-app "
                                           "group: confirm and remove.",
    "By site": "Shared-domain access accounts per home site, by what they're used for.",
    "Accounts": "Every shared-domain access account; enabled and stale ones first.",
    "DMARC pass rate by sending domain (range)": "Per From domain in the range: volume, pass rate and failures.",
    "Identity alerts: high": "Open Falcon Identity Protection detections rated critical or high.",
    "Identity alerts: medium": "Open Falcon Identity Protection detections rated medium.",
    "Identity alerts: low": "Open low-severity identity detections -- mostly unusual logins and bad-reputation IPs; "
                     "review in bulk rather than one by one.",
    "Threat-hunter alerts open (OverWatch)": "Open alerts from CrowdStrike's OverWatch threat hunters, any severity.",
    "Open identity alerts by type": "Open identity detections (low and up) by detection name.",
    "Alerts to triage": "Open identity detections rated medium and up, plus OverWatch alerts, oldest first. "
                            "Close them in the Falcon console; the next nightly pull clears them here.",
}

def worklist():
    b = Builder()
    b.text("Coverage gaps, data-quality problems and triage queues: the things to fix so every other dashboard "
           "and report tells the truth. Point-in-time (the time picker doesn't apply). Start with **Feed health**. "
           f"{HOVER}", h=2)

    b.row("Feed health")
    b.table("Data feeds: latest run", """
        SELECT DISTINCT ON (collector) collector AS "Feed", status AS "Status",
               started_at AS "Last run", round(EXTRACT(EPOCH FROM finished_at - started_at))::int AS "Seconds",
               (SELECT max(started_at) FROM collector_runs c2 WHERE c2.collector = r.collector AND c2.status = 'ok')
                   AS "Last success",
               left(error, 200) AS "Error"
        FROM collector_runs r ORDER BY collector, started_at DESC""", h=7, overrides=[
        {"matcher": {"id": "byName", "options": "Status"},
         "properties": [{"id": "custom.cellOptions", "value": {"type": "color-background"}},
                        {"id": "mappings", "value": [{"type": "value", "options": {
                            "ok": {"color": "green", "index": 0}, "partial": {"color": "orange", "index": 1},
                            "error": {"color": "red", "index": 2}, "running": {"color": "blue", "index": 3}}}]}]}],
        description="Disabled feeds keep their last run here. An 'error' row for a feed you rely on means its "
                    "panels and report figures are stale since 'Last success'.")

    open_det = "status IS DISTINCT FROM 'closed' AND site_label IN ($site)"
    b.row("Alerts waiting to be triaged", note="Identity alerts live in the identity console (the **child CID**), "
          "so they pile up unseen from the main one. Triage them there, and threat-hunter (OverWatch) alerts in the "
          "main console; the nightly Pushover digest lists new ones.")
    b.stat("Identity alerts: high", f"SELECT count(*) FROM security_alerts WHERE product = 'idp' "
           f"AND severity IN ('critical','high') AND {open_det}", w=6, thresholds=BAD_UP)
    b.stat("Identity alerts: medium", f"SELECT count(*) FROM security_alerts WHERE product = 'idp' AND severity = 'medium' "
           f"AND {open_det}", w=6, thresholds=BAD_UP)
    b.stat("Identity alerts: low", f"SELECT count(*) FROM security_alerts WHERE product = 'idp' AND severity = 'low' "
           f"AND {open_det}", w=6, thresholds=NEUTRAL)
    b.stat("Threat-hunter alerts open (OverWatch)", f"SELECT count(*) FROM security_alerts WHERE product = 'overwatch' AND {open_det}",
           w=6, thresholds=BAD_UP)
    b.table("Alerts to triage", f"""
        SELECT created_at AS "Raised", severity AS "Severity",
               CASE product WHEN 'idp' THEN 'Identity' WHEN 'overwatch' THEN 'OverWatch' ELSE product END AS "From",
               name AS "Alert", user_name AS "User", hostname AS "Host", site_label AS "Site",
               floor(EXTRACT(EPOCH FROM now() - created_at) / 86400)::int AS "Days open", link AS "Link"
        FROM security_alerts
        WHERE {open_det} AND ((product = 'idp' AND severity IN ('critical','high','medium')) OR product = 'overwatch')
        ORDER BY CASE severity WHEN 'critical' THEN 1 WHEN 'high' THEN 2 ELSE 3 END, created_at
        LIMIT 300""", w=16, h=9, overrides=[sev_cell(), bg("Days open")], links={"Link": "${__value.raw}"})
    det_types = b.bars("Open identity alerts by type", f"""
        SELECT name AS "Alert", count(*) AS "Open" FROM security_alerts
        WHERE product = 'idp' AND severity <> 'info' AND {open_det} GROUP BY 1 ORDER BY 2 DESC LIMIT 12""",
           w=8, h=9, thresholds=[{"color": "orange", "value": None}])

    b.row("Endpoint coverage", note="**Seen this week** = the security sensor checked in within 7 days. "
          "**Checked** = Falcon has returned vulnerability results for it. Anything not checked is invisible to "
          "every vulnerability figure.")
    b.stat("Protected devices seen this week", f"SELECT count(*) FROM ({ACTIVE_HOSTS}) a WHERE site_label IN ($site)",
           thresholds=NEUTRAL)
    b.stat("Checked for vulnerabilities (%)", f"""
        SELECT 100.0 * count(*) FILTER (WHERE {ASSESSED_A}) / NULLIF(count(*), 0)
        FROM ({ACTIVE_HOSTS}) a WHERE a.site_label IN ($site)""", unit="percent", decimals=1,
           thresholds=GOOD_PCT,
           description="Active managed hosts Falcon has returned vulnerability data for. Everything below 100% is "
                       "estate the vuln figures can't see.")
    b.stat("Devices not checked for vulnerabilities", f"""
        SELECT count(*) FROM ({ACTIVE_HOSTS}) a
        WHERE a.site_label IN ($site) AND NOT {ASSESSED_A}""", thresholds=BAD_UP)
    b.stat("Sensors not reporting", """
        SELECT count(*) FROM assets x WHERE x.source = 'falcon' AND NOT x.retired AND x.site_label IN ($site)
          AND """ + sh.not_reporting_sql("x"), thresholds=BAD_UP,
           description="Managed hosts whose sensor is silent past its type's limit (" + sh.describe() + "). "
                       "The table below puts machines still in use first: those are unprotected.")
    b.stat("Real machines with no sensor", f"""
        SELECT count(*) FROM assets WHERE source = 'falcon_unmanaged' AND NOT retired AND site_label IN ($site)
          AND discovery_class IN {dc.sql_in(dc.NAMED_MACHINES)}""", thresholds=BAD_UP,
           description="AD computer accounts in active use (servers, workstations, DCs) with no Falcon sensor -- "
                       "Discover's unmanaged list minus duplicates, service accounts, appliances and stale objects. "
                       "Network-only devices are counted separately below.")
    b.stat("Devices with no site (Ungrouped)", """
        SELECT count(*) FROM assets WHERE NOT retired AND site_label = 'Ungrouped'""", thresholds=BAD_UP,
           description="Managed + unmanaged hosts no site rule matched (ignores the Site filter). Fix with "
                       "falcon_groups / ou_contains / hostname_regex in config.yaml.")
    coverage = b.table("Coverage by site", f"""
        SELECT s.site_label AS "Site", COALESCE(a.active,0) AS "Seen this week",
               COALESCE(a.assessed,0) AS "Checked",
               round(100.0 * COALESCE(a.assessed,0) / NULLIF(a.active,0), 1) AS "% checked",
               COALESCE(st.n,0) AS "Sensors not reporting", COALESCE(u.n,0) AS "No sensor"
        FROM dim_site s
        LEFT JOIN (SELECT site_label, count(*) AS active,
                          count(*) FILTER (WHERE {ASSESSED_A}) AS assessed
                   FROM ({ACTIVE_HOSTS}) a GROUP BY 1) a ON a.site_label = s.site_label
        LEFT JOIN (SELECT x.site_label, count(*) n FROM assets x WHERE x.source = 'falcon' AND NOT x.retired
                     AND {sh.not_reporting_sql("x")} GROUP BY 1) st ON st.site_label = s.site_label
        LEFT JOIN (SELECT site_label, count(*) n FROM assets WHERE source = 'falcon_unmanaged' AND NOT retired
                     AND discovery_class IN {dc.sql_in(dc.NAMED_MACHINES)} GROUP BY 1) u ON u.site_label = s.site_label
        WHERE s.site_label IN ($site)
        ORDER BY "% checked" NULLS LAST, "Seen this week" DESC""", w=10, h=10,
            overrides=[thresh_bg("% checked", GOOD_PCT)])
    b.table("Devices not yet checked for vulnerabilities", f"""
        SELECT a.hostname AS "Hostname", a.site_label AS "Site", a.product_type AS "Type",
               a.os_version AS "OS", a.sensor_version AS "Sensor", a.last_seen AS "Last seen",
               array_to_string(a.groups, ', ') AS "Host groups"
        FROM ({ACTIVE_HOSTS}) a
        WHERE a.site_label IN ($site) AND NOT {ASSESSED_A}
        ORDER BY a.site_label, a.hostname""", w=14, h=10,
            description="Compare sensor version, host groups and policy against assessed hosts to find what "
                        "Exposure Management isn't covering.")

    b.row("Devices missing protection")
    b.table("Sensors not reporting", """
        SELECT CASE WHEN """ + sh.in_use_sql("x") + """ THEN 'Broken: machine still in use'
                    ELSE 'Probably off or retired' END AS "Likely",
               x.hostname AS "Hostname", x.site_label AS "Site", x.product_type AS "Type", x.os_version AS "OS",
               x.last_seen AS "Last check-in", (now()::date - x.last_seen::date) AS "Days silent",
               """ + sh.machine_seen_sql("x") + """ AS "Machine last seen",
               x.sensor_version AS "Sensor", array_to_string(x.ous, ' / ') AS "OU"
        FROM assets x WHERE x.source = 'falcon' AND NOT x.retired AND x.site_label IN ($site)
          AND """ + sh.not_reporting_sql("x") + """
        ORDER BY """ + sh.in_use_sql("x") + """ DESC, x.last_seen""", w=12, h=10,
            overrides=[bg("Days silent", "continuous-YlRd")],
            description="Broken (machine still logging on): fix the sensor first -- it's unprotected. "
                        "Probably off or retired: confirm, then remove from Falcon.")
    classes = b.table("Devices with no sensor, by kind", f"""
        SELECT {dc.sql_case()} AS "Kind", count(*) AS "Devices",
               CASE WHEN discovery_class IN {dc.sql_in(dc.ACTIONABLE)} THEN 'Yes' ELSE 'No' END AS "Needs a sensor?",
               {dc.sql_case(part=1)} AS "What to do"
        FROM assets WHERE source = 'falcon_unmanaged' AND NOT retired AND site_label IN ($site)
        GROUP BY discovery_class
        ORDER BY "Needs a sensor?" DESC, "Devices" DESC""", w=12, h=10,
            description="Discover's unmanaged list, sorted into real machines without a sensor vs records that "
                        "aren't missing endpoints at all. Classified by collectors/falcon_hosts.py.")

    b.row("Missing sensors: named machines")
    b.table("Servers, DCs and workstations with no sensor (AD accounts in use)", f"""
        SELECT hostname AS "Hostname", {dc.sql_case()} AS "Kind", site_label AS "Site",
               os_version AS "OS", last_seen AS "Last AD logon", description AS "AD description",
               ad_created::date AS "AD account created", domain AS "Domain"
        FROM assets WHERE source = 'falcon_unmanaged' AND NOT retired AND site_label IN ($site)
          AND discovery_class IN {dc.sql_in(dc.NAMED_MACHINES)}
        ORDER BY CASE discovery_class WHEN 'domain_controller_no_sensor' THEN 1 WHEN 'server_no_sensor' THEN 2
                                      WHEN 'cloud_no_sensor' THEN 3 ELSE 4 END,
                 site_label, hostname""", h=12,
            description="Real, in-use Windows machines Falcon knows from AD but that have no sensor. Install one, "
                        "or record why not (vendor-supported clinical systems). A workstation here can also be a "
                        "renamed managed host -- check the name in Falcon first.")

    b.row("Missing sensors: devices seen on the network")
    b.table("Network devices with no sensor (seen on the network)", f"""
        SELECT COALESCE(hostname, '(no hostname)') AS "Hostname", {dc.sql_case()} AS "Kind",
               COALESCE(mac_vendor, '?') AS "Maker", array_to_string(ips, ', ') AS "IPs",
               array_to_string(mac_addresses, ', ') AS "MACs", site_label AS "Site", last_seen AS "Last seen"
        FROM assets WHERE source = 'falcon_unmanaged' AND NOT retired AND site_label IN ($site)
          AND discovery_class IN ('vmware_nic', 'network_device')
        ORDER BY mac_vendor NULLS LAST, site_label, ips""", w=16, h=12,
            description="Seen talking on the network by managed sensors, no AD account. VMware MACs are VMs "
                        "without a sensor or ESXi management interfaces; Dell/Intel/HP/Lenovo NICs are often PCs; "
                        "printers, phones and IoT can't take a sensor.")
    vendors = b.table("Network devices by maker", """
        SELECT COALESCE(mac_vendor, '(unknown)') AS "Maker", count(*) AS "Devices",
               count(*) FILTER (WHERE hostname IS NOT NULL) AS "With hostname"
        FROM assets WHERE source = 'falcon_unmanaged' AND NOT retired AND site_label IN ($site)
          AND discovery_class IN ('vmware_nic', 'network_device')
        GROUP BY 1 ORDER BY 2 DESC""", w=8, h=12)

    b.row("Not missing endpoints (AD cleanup)", collapsed=True)
    b.table("Records that aren't missing devices", f"""
        SELECT hostname AS "Hostname", {dc.sql_case()} AS "Kind", managed_twin AS "Managed host",
               site_label AS "Site", os_version AS "OS", ad_enabled AS "AD enabled", last_seen AS "Last AD logon",
               description AS "AD description"
        FROM assets WHERE source = 'falcon_unmanaged' AND NOT retired AND site_label IN ($site)
          AND discovery_class NOT IN {dc.sql_in(dc.ACTIONABLE)}
        ORDER BY discovery_class, hostname""", h=12,
            description="Duplicates of managed hosts (Falcon didn't link the AD object), service accounts, "
                        "appliances, cluster/listener names, disabled or stale AD accounts. No sensor needed; "
                        "disabled/stale ones are AD cleanup.")

    b.row("Internet-facing systems (Hadrian): triage and tidy-up", note="Keeping Hadrian's picture accurate: assets "
          "without a site tag, and assets it hasn't seen lately (gone, or moved?).")
    b.stat("Potential risks to triage", f"""
        SELECT count(*) FROM vuln_findings WHERE source = 'hadrian' AND state IN ('OPEN','REOPENED')
          AND risk_type = 'Potential' AND site_label IN ($site)""", thresholds=BAD_UP,
           description="Unverified detections: confirm (promote) or dismiss in Hadrian.")
    b.stat("Confirmed risks open", f"""
        SELECT count(*) FROM vuln_findings WHERE source = 'hadrian' AND state IN ('OPEN','REOPENED')
          AND risk_type IN {CONFIRMED} AND site_label IN ($site)""", thresholds=BAD_UP)
    b.stat("Passwords stolen by malware (infostealer)", """
        SELECT count(*) FROM vuln_findings WHERE source = 'hadrian' AND state IN ('OPEN','REOPENED')
          AND risk_type = 'InfectedDevice' AND site_label IN ($site)""", thresholds=BAD_UP)
    b.stat("Assets not matched by tag", """
        SELECT count(*) FROM external_assets WHERE source = 'hadrian' AND NOT retired
          AND site_matched_by <> 'hadrian_tag' AND site_label IN ($site)""", thresholds=BAD_UP,
           description="Tag these in Hadrian -- the collector also writes them to reports/hadrian-suggested-tags.csv.")
    b.stat("Assets not seen in 30 days", """
        SELECT count(*) FROM external_assets WHERE source = 'hadrian' AND NOT retired AND site_label IN ($site)
          AND (last_seen IS NULL OR last_seen < now() - interval '30 days')""", thresholds=BAD_UP,
           description="Hadrian hasn't observed these recently: gone, moved, or no longer reachable. Archive "
                       "(zzArchive) if abandoned.")
    b.stat("Reopened risks", """
        SELECT count(*) FROM vuln_findings WHERE source = 'hadrian' AND state = 'REOPENED'
          AND site_label IN ($site)""", thresholds=BAD_UP,
           description="Risks marked fixed that Hadrian found again -- the fix didn't hold.")
    triage = b.table("Triage queue: potential risks by title", """
        SELECT title AS "Risk", max(plugin_family) AS "Category", max(vendor_priority) AS "Severity",
               count(*) AS "Open", count(DISTINCT site_label) AS "Sites", min(first_found)::date AS "Oldest"
        FROM vuln_findings WHERE source = 'hadrian' AND state IN ('OPEN','REOPENED') AND risk_type = 'Potential'
          AND site_label IN ($site)
        GROUP BY title
        ORDER BY CASE max(vendor_priority) WHEN 'Critical' THEN 1 WHEN 'High' THEN 2 WHEN 'Medium' THEN 3
                                           WHEN 'Low' THEN 4 ELSE 5 END, count(*) DESC""", w=14, h=10,
            overrides=[sev_cell("Severity")],
            description="Grouped so one decision clears many: confirm or dismiss each title across its assets.")
    b.table("Passwords stolen by malware (infostealer)", """
        SELECT title AS "Infection", site_label AS "Site", hostname AS "Asset", first_found::date AS "First seen",
               state AS "State"
        FROM vuln_findings WHERE source = 'hadrian' AND state IN ('OPEN','REOPENED')
          AND risk_type = 'InfectedDevice' AND site_label IN ($site)
        ORDER BY first_found""", w=10, h=10,
            description="Compromised credentials harvested from infected devices. Reset the named accounts and "
                        "find the device. Not masked here -- this dashboard is for the cyber team.")
    b.table("External assets: not tag-matched or not recently seen", """
        SELECT name AS "Asset", asset_type AS "Type", site_label AS "Site", site_matched_by AS "Site from",
               last_seen AS "Last seen by Hadrian"
        FROM external_assets WHERE source = 'hadrian' AND NOT retired AND site_label IN ($site)
          AND (site_matched_by <> 'hadrian_tag' OR last_seen IS NULL OR last_seen < now() - interval '30 days')
        ORDER BY last_seen NULLS FIRST""", h=8)

    b.row("Identity site mapping (config work)", collapsed=True)
    b.table("Identities in Ungrouped, by domain and OU", """
        SELECT COALESCE(domain, '(none)') AS "Domain",
               COALESCE(NULLIF(split_part(ou, ',', 1), ''), '(none)') AS "OU (first part)",
               count(*) AS "Identities", count(*) FILTER (WHERE enabled) AS "Enabled"
        FROM identity_entities WHERE NOT retired AND site_label = 'Ungrouped'
        GROUP BY 1, 2 ORDER BY 3 DESC LIMIT 200""", w=12, h=10,
            description="Ignores the Site filter. Each row is a mapping rule waiting to be written: add the "
                        "domain or OU fragment to the right site in config.yaml.")
    b.table("Identities per site", """
        SELECT s.site_label AS "Site", count(e.entity_id) AS "Identities",
               count(e.entity_id) FILTER (WHERE e.enabled) AS "Enabled"
        FROM dim_site s LEFT JOIN identity_entities e ON e.site_label = s.site_label AND NOT e.retired
        GROUP BY 1 ORDER BY 2 DESC""", w=12, h=10,
            description="A site with far fewer identities than staff is a sign its accounts are landing in "
                        "Ungrouped (or another site).")

    b.row("Shared-domain access accounts (VPN / remote apps)")
    b.text("Second accounts other sites' staff have in the shared domain only for **VPN** (SSL-VPN groups) or "
           "**remote apps** (MANAD over RDS). **Legacy** = in neither kind of group: older provisioning to confirm "
           "and remove. Enabled + stale = unused: disable now. The rest go when VPN moves to Azure authentication. "
           "Rules: collectors.falcon_identity.access_domain.", h=3)
    ACC = "access_account IS NOT NULL AND NOT retired AND site_label IN ($site)"
    STALE = ("EXISTS (SELECT 1 FROM identity_risk_factors f WHERE f.source = e.source AND f.entity_id = e.entity_id "
             "AND f.factor_type = 'STALE_ACCOUNT')")
    b.stat("Extra access accounts (enabled)", f"SELECT count(*) FROM identity_entities e WHERE {ACC} AND enabled IS NOT FALSE",
           thresholds=BAD_UP)
    b.stat("Enabled but unused (stale)", f"SELECT count(*) FROM identity_entities e WHERE {ACC} AND enabled IS NOT FALSE "
           f"AND {STALE}", thresholds=BAD_UP, description="Quick win: nobody is using these -- disable.")
    b.stat("Legacy (no VPN or remote-app group)", f"SELECT count(*) FROM identity_entities e WHERE {ACC} "
           "AND enabled IS NOT FALSE AND access_account = 'legacy'", thresholds=BAD_UP)
    b.newline()
    acc_site = b.table("By site", f"""
        SELECT site_label AS "Site",
               count(*) FILTER (WHERE access_account = 'vpn') AS "VPN",
               count(*) FILTER (WHERE access_account = 'rds') AS "Remote apps",
               count(*) FILTER (WHERE access_account = 'vpn+rds') AS "VPN + remote apps",
               count(*) FILTER (WHERE access_account = 'legacy') AS "Legacy",
               count(*) FILTER (WHERE enabled IS NOT FALSE) AS "Enabled",
               count(*) FILTER (WHERE enabled IS NOT FALSE AND {STALE}) AS "Enabled + stale"
        FROM identity_entities e WHERE {ACC}
        GROUP BY 1 ORDER BY "Enabled" DESC""", w=10, h=10, overrides=[bg("Enabled + stale", "continuous-YlRd")])
    b.table("Accounts", f"""
        SELECT display_name AS "Name", sam_account_name AS "Account", site_label AS "Site",
               access_account AS "Used for", CASE WHEN enabled IS FALSE THEN 'No' ELSE 'Yes' END AS "Enabled",
               CASE WHEN {STALE} THEN 'Yes' ELSE '' END AS "Stale",
               array_to_string(ARRAY(SELECT g FROM unnest(ad_groups) g
                                     WHERE g ~* '(vpn|manad|remote|terminal|rds|rdp)'), ', ') AS "Access groups"
        FROM identity_entities e WHERE {ACC}
        ORDER BY enabled IS FALSE, NOT {STALE}, site_label, display_name""", w=14, h=10)

    b.row("Mail sent in our name (DMARC)", collapsed=True)
    b.text("Populates once the **dmarc** collector is enabled and can reach the parsedmarc OpenSearch "
           "(`collectors.dmarc.opensearch_url` in config.yaml). Until then these panels are empty -- check "
           "**Feed health** above for its last error.", h=3)
    b.table("DMARC pass rate by sending domain (range)", f"""
        SELECT header_from AS "From domain", sum(messages) AS "Messages",
               round(100.0 * sum(dmarc_pass) / NULLIF(sum(messages), 0), 1) AS "Pass %",
               sum(quarantined) AS "Quarantined", sum(rejected) AS "Rejected"
        FROM dmarc_daily WHERE site_label IN ($site) AND {rng_d('report_date')}
        GROUP BY 1 ORDER BY "Pass %" NULLS LAST, 2 DESC""", w=12, h=9, overrides=[thresh_bg("Pass %", GOOD_PCT)])
    b.table("Top failing sources (range)", f"""
        SELECT header_from AS "From domain", COALESCE(source_name, source_base_domain, source_ip) AS "Source",
               source_country AS "Country", sum(messages - dmarc_pass) AS "Failing messages",
               bool_or(spf_aligned > 0) AS "Any SPF aligned", bool_or(dkim_aligned > 0) AS "Any DKIM aligned"
        FROM dmarc_daily WHERE site_label IN ($site) AND {rng_d('report_date')}
        GROUP BY 1, 2, 3 HAVING sum(messages - dmarc_pass) > 0 ORDER BY 4 DESC LIMIT 50""", w=12, h=9,
            description="Legitimate senders failing here need SPF/DKIM set up; unknown ones are spoofing.")

    b.row("Behind a number", collapsed=True,
          note="Click a tile's number, a count in **Coverage by site**, **Unmanaged assets by "
          "class**, **Network devices by MAC vendor**, the Hadrian triage queue or the access-account **By site** "
          "table, or a detection-type bar, to list what it counts here, full screen. Esc goes back. " + EXPORT_HINT)
    F = "${focus:sqlstring}"
    nr = sh.not_reporting_sql("x")
    det_focus = {"Identity alerts: high": "product = 'idp' AND severity IN ('critical','high')",
                 "Identity alerts: medium": "product = 'idp' AND severity = 'medium'",
                 "Identity alerts: low": "product = 'idp' AND severity = 'low'", "Threat-hunter alerts open (OverWatch)": "product = 'overwatch'",
                 "Open identity alerts of this type": "product = 'idp' AND severity <> 'info' AND name = $KEY"}
    host_focus = {"Sensors not reporting": f"x.source = 'falcon' AND {nr}",
                  "No sensor": f"x.source = 'falcon_unmanaged' AND x.discovery_class IN "
                                      f"{dc.sql_in(dc.NAMED_MACHINES)}",
                  "Devices with no site (Ungrouped)": "x.site_label = 'Ungrouped'",
                  "No sensor, this kind": f"x.source = 'falcon_unmanaged' AND {dc.sql_case('x.discovery_class')} = $KEY",
                  "Network devices from this maker": "x.source = 'falcon_unmanaged' AND x.discovery_class IN "
                                                      "('vmware_nic', 'network_device') AND "
                                                      "COALESCE(x.mac_vendor, '(unknown)') = $KEY"}
    risk_focus = {"Potential risks to triage": "v.risk_type = 'Potential'",
                  "Confirmed risks open": f"v.risk_type IN {CONFIRMED}",
                  "Passwords stolen by malware (infostealer)": "v.risk_type = 'InfectedDevice'", "Reopened risks": "v.state = 'REOPENED'",
                  "Potential risk": "v.risk_type = 'Potential' AND v.title = $KEY"}
    acc_focus = {"Access accounts, enabled": "e.enabled IS NOT FALSE",
                 "Access accounts, enabled and stale": f"e.enabled IS NOT FALSE AND {STALE}",
                 "Access accounts, legacy and enabled": "e.enabled IS NOT FALSE AND e.access_account = 'legacy'",
                 "Access accounts for VPN": "e.access_account = 'vpn'",
                 "Access accounts for remote apps": "e.access_account = 'rds'",
                 "Access accounts for VPN and remote apps": "e.access_account = 'vpn+rds'",
                 "Access accounts, legacy": "e.access_account = 'legacy'"}
    drill = items_drill(b, [
        item_cols("CASE product WHEN 'idp' THEN 'Identity detection' WHEN 'overwatch' THEN 'OverWatch' "
                  "ELSE product END", "coalesce(user_name, hostname, alert_id)", "site_label", "severity", 1,
                  "concat_ws(' · ', name, hostname, status)", "created_at")
        + f" FROM security_alerts WHERE ({focus_case(det_focus)}) AND {open_det}",
        item_cols("'Active host'", "a.hostname", "a.site_label", "NULL", 1,
                  f"concat_ws(' · ', a.product_type, a.os_version, 'sensor ' || a.sensor_version, CASE WHEN NOT "
                  f"{ASSESSED_A} THEN 'no vulnerability data' END)", "a.last_seen")
        + f" FROM ({ACTIVE_HOSTS}) a WHERE ({F} = 'Protected devices seen this week' OR ({F} = 'Devices not checked for vulnerabilities' "
          f"AND NOT {ASSESSED_A})) AND a.site_label IN ($site)",
        item_cols("CASE x.source WHEN 'falcon' THEN 'Host' ELSE 'No sensor' END",
                  "coalesce(x.hostname, array_to_string(x.ips, ', '), '(no hostname)')", "x.site_label",
                  f"CASE WHEN x.source = 'falcon' AND {sh.in_use_sql('x')} THEN 'high' END", 1,
                  f"concat_ws(' · ', CASE WHEN x.source = 'falcon' AND {sh.in_use_sql('x')} THEN 'broken: machine "
                  "still in use' END, x.product_type, x.os_version, CASE WHEN x.source = 'falcon_unmanaged' THEN "
                  f"{dc.sql_case('x.discovery_class')} END, x.mac_vendor, x.description)", "x.last_seen")
        + f" FROM assets x WHERE ({focus_case(host_focus)}) AND NOT x.retired "
          f"AND ({F} = 'Devices with no site (Ungrouped)' OR x.site_label IN ($site))",
        item_cols("'External risk'", "coalesce(v.hostname, v.source_asset_id)", "v.site_label", "v.severity", 1,
                  "concat_ws(' · ', v.title, v.risk_type, v.state, v.plugin_family)", "v.first_found")
        + f" FROM vuln_findings v WHERE ({focus_case(risk_focus)}) AND v.source = 'hadrian' "
          "AND v.state IN ('OPEN','REOPENED') AND v.site_label IN ($site)",
        item_cols("'External asset'", "name", "site_label", "NULL", 1,
                  "concat_ws(' · ', asset_type, 'site from ' || site_matched_by)", "last_seen")
        + f" FROM external_assets WHERE (({F} = 'Assets not matched by tag' AND site_matched_by <> 'hadrian_tag') "
          f"OR ({F} = 'Assets not seen in 30 days' AND (last_seen IS NULL OR last_seen < now() - interval '30 days'))) "
          "AND source = 'hadrian' AND NOT retired AND site_label IN ($site)",
        item_cols("'Access account'", "coalesce(e.display_name, e.sam_account_name)", "e.site_label", "NULL", 1,
                  f"concat_ws(' · ', e.sam_account_name, e.access_account, CASE WHEN e.enabled IS FALSE THEN "
                  f"'disabled' END, CASE WHEN {STALE} THEN 'stale' END)", "NULL")
        + f" FROM identity_entities e WHERE ({focus_case(acc_focus)}) AND e.{ACC}",
    ], "What the number you clicked counts. **Hosts in Ungrouped** ignores the Site filter, as its tile does.")
    W = "secops-worklist"
    link_tiles(b, W, drill["id"], {
        "Identity alerts: high": "Identity alerts: high", "Identity alerts: medium": "Identity alerts: medium", "Identity alerts: low": "Identity alerts: low",
        "Threat-hunter alerts open (OverWatch)": "Threat-hunter alerts open (OverWatch)", "Protected devices seen this week": "Protected devices seen this week",
        "Checked for vulnerabilities (%)": "Devices not checked for vulnerabilities",
        "Devices not checked for vulnerabilities": "Devices not checked for vulnerabilities", "Sensors not reporting": "Sensors not reporting",
        "Real machines with no sensor": "No sensor", "Devices with no site (Ungrouped)": "Devices with no site (Ungrouped)",
        "Potential risks to triage": "Potential risks to triage", "Confirmed risks open": "Confirmed risks open",
        "Passwords stolen by malware (infostealer)": "Passwords stolen by malware (infostealer)", "Assets not matched by tag": "Assets not matched by tag",
        "Assets not seen in 30 days": "Assets not seen in 30 days", "Reopened risks": "Reopened risks",
        "Extra access accounts (enabled)": "Access accounts, enabled",
        "Enabled but unused (stale)": "Access accounts, enabled and stale",
        "Legacy (no VPN or remote-app group)": "Access accounts, legacy and enabled"})
    cell_links(det_types, W, drill["id"], {"Open": "Open identity alerts of this type"}, dkey_col="Alert",
               noun="the detections")
    cell_links(coverage, W, drill["id"], {"Seen this week": "Protected devices seen this week",
               "% checked": "Devices not checked for vulnerabilities", "Sensors not reporting": "Sensors not reporting",
               "No sensor": "No sensor"}, site_col="Site", noun="the machines")
    cell_links(classes, W, drill["id"], {"Devices": "No sensor, this kind"}, dkey_col="Kind", noun="the devices")
    cell_links(vendors, W, drill["id"], {"Devices": "Network devices from this maker"}, dkey_col="Maker",
               noun="the devices")
    cell_links(triage, W, drill["id"], {"Open": "Potential risk"}, dkey_col="Risk", noun="the assets")
    cell_links(acc_site, W, drill["id"], {"VPN": "Access accounts for VPN",
               "Remote apps": "Access accounts for remote apps",
               "VPN + remote apps": "Access accounts for VPN and remote apps", "Legacy": "Access accounts, legacy",
               "Enabled": "Access accounts, enabled", "Enabled + stale": "Access accounts, enabled and stale"},
               site_col="Site", noun="the accounts")
    return dashboard("secops-worklist", "SecOps Cyber Team Worklist",
                     "Coverage gaps, data quality and triage queues for the cyber team", b, help=WORKLIST_HELP,
                     extra_vars=[textbox_var("dkey", "Key"), textbox_var("focus", "Showing", "All")])

# =====================================================================
#  5. Vulnerability Management
# =====================================================================
NIGHTLY = "As at the last nightly run (pre-computed by rollup_daily_metrics.py)."
CVSS_BG = thresh_bg("CVSS", [{"color": "yellow", "value": None}, {"color": "dark-yellow", "value": 4},
                             {"color": "orange", "value": 7}, {"color": "red", "value": 9}])
CVSS_PLAIN = {**CVSS_BG, "matcher": {"id": "byName", "options": "Severity score (CVSS)"}}
NVD_LINK = {"CVE": "https://nvd.nist.gov/vuln/detail/${__value.text}"}
SEV4 = {"Critical": "red", "High": "orange", "Medium": "dark-yellow", "Low": "yellow"}
SITE_SUMMARY = f"FROM dash_vuln_site_summary WHERE site_label IN ($site) AND {exp_cols()}"
EXP_TREND = f"daily_exposure_metrics WHERE NOT ({EXP_ALL}) AND {exp_cols('tier', 'published')}"
EXP_FLOW = f"daily_exposure_flow WHERE NOT ({EXP_ALL}) AND {exp_cols('tier', 'published')}"
NOT_FILTERED = " Not filtered by **Exposure** (whole estate)."

# Age of open vulnerabilities (owner, 2026-12-30): bands and device types from vuln_age.py, read from the nightly
# dash_vuln_age (per host) and daily_vuln_age_metrics (history, for the 7-day trend).
DEVTYPE_OPTS = [("Server", "Server"), ("Workstation", "Workstation"), ("External (internet-facing)", "External"),
                ("Other / unknown", "Other")]
assert [v for _, v in DEVTYPE_OPTS] == vuln_age.DEVICE_TYPES
DEVTYPE_VAR = {"name": "devtype", "type": "custom", "label": "Device type",
               "query": ",".join(f"{t} : {v}" for t, v in DEVTYPE_OPTS),
               "options": [{"text": "All", "value": "$__all", "selected": True}]
                          + [{"text": t, "value": v, "selected": False} for t, v in DEVTYPE_OPTS],
               "current": {"text": ["All"], "value": ["$__all"]}, "multi": True, "includeAll": True}
AGE_WHERE = f"site_label IN ($site) AND device_type IN ($devtype) AND {exp_cols()}"
# Green (new) -> deep red (old), owner 2026-12-30. Checked with the dataviz validator on Grafana's dark theme:
# neighbouring bands pass the colour-blind and normal-vision separation checks; the two darkest reds are under 3:1
# against the background, so the legend names and counts every slice and the slices carry % labels.
AGE_COLOURS = dict(zip(vuln_age.AGE_LABELS, ["#56A64B", "#FADE2A", "#FF9830", "#F2495C", "#B2132A", "#6E0A16"]))
AGE_ALL = "All severities"


def age_sev_cell():
    """Severity text colours, with the "All severities" row in plain text (unmapped text falls back to green)."""
    o = sev_cell()
    o["properties"][1]["value"][0]["options"][AGE_ALL] = {"color": "text", "index": len(SEV_COLORS)}
    return o
AGE_TREND = {"matcher": {"id": "byName", "options": "Trend"},
             "properties": [{"id": "custom.cellOptions", "value": {"type": "color-background"}},
                            {"id": "mappings", "value": [{"type": "value", "options": {
                                "↓ Falling": {"color": "green", "index": 0},
                                "→ Holding": {"color": "blue", "index": 1},
                                "↑ Rising": {"color": "red", "index": 2},
                                "Not enough history yet": {"color": "transparent", "index": 3}}}]}]}
# any rise red, any fall green, no change (or no history) uncoloured, as the "Change over 7 days" tiles
CHANGE_STEPS = [{"color": "green", "value": None}, {"color": "transparent", "value": 0}, {"color": "red", "value": 1}]
AGE_COLS = vuln_age.AGE_LABELS + ["Total"]


def age_band_sum(band, cond="TRUE"):
    """sum(n) over one age band (or every band, for "Total"), for rows matching `cond`."""
    return f"sum(n) FILTER (WHERE {cond}" + ("" if band == "Total" else f" AND age_band = '{band}'") + ")"


AGE_SEV = f"CASE WHEN GROUPING(severity) = 1 THEN '{AGE_ALL}' ELSE initcap(severity) END"
AGE_SEV_ORDER = ("CASE \"Severity\" WHEN 'Critical' THEN 1 WHEN 'High' THEN 2 WHEN 'Medium' THEN 3 "
                 "WHEN 'Low' THEN 4 WHEN '%s' THEN 9 ELSE 5 END" % AGE_ALL)
# the latest nightly snapshot and the one 7 days before it (as week_change), with this section's filters
AGE_HIST = f"""
    d AS (SELECT max(snapshot_date) AS now_d,
                 (SELECT max(snapshot_date) FROM daily_vuln_age_metrics
                  WHERE snapshot_date <= (SELECT max(snapshot_date) FROM daily_vuln_age_metrics) - 7) AS then_d
          FROM daily_vuln_age_metrics),
    h AS (SELECT m.*, m.snapshot_date = d.now_d AS is_now FROM daily_vuln_age_metrics m, d
          WHERE m.snapshot_date IN (d.now_d, d.then_d) AND {AGE_WHERE})"""
# an age table cell, as its links pass it on: the band ($focus), the severity row ($dkey), the section's filters
AGE_FOCUS = {**{f"Open {bd}": f"age_band = '{bd}'" for bd in vuln_age.AGE_LABELS}, "Open, any age": "true"}
AGE_CELL = (f"({focus_case(AGE_FOCUS)}) AND {AGE_WHERE} "
            f"AND (${{dkey:sqlstring}} = '{AGE_ALL}' OR initcap(severity) = ${{dkey:sqlstring}})")


def week_change(table, expr):
    """Latest daily snapshot of `expr` minus the one 7 days before it (same days for every site)."""
    return f"""
        WITH latest AS (SELECT max(snapshot_date) AS d FROM {table}),
             hist AS (SELECT max(snapshot_date) AS d FROM {table}, latest WHERE snapshot_date::date <= latest.d::date - 7),
             now_v AS (SELECT {expr} AS v FROM {table}, latest WHERE site_label IN ($site) AND snapshot_date = latest.d),
             then_v AS (SELECT {expr} AS v FROM {table}, hist WHERE site_label IN ($site) AND snapshot_date = hist.d)
        SELECT (now_v.v - then_v.v) AS delta FROM now_v, then_v"""


VULN_HELP = {
    "Open vulnerabilities": "Open weaknesses: one per vulnerability per device, plus Hadrian's internet-facing "
                            f"risks. {NIGHTLY}",
    "Critical and high": f"Open weaknesses rated critical or high. {NIGHTLY}",
    "Past fix deadline (% of open)": "Share of open weaknesses older than the days allowed to fix their severity. "
                                     "Drops sharply when more devices are checked, because new findings start at age "
                                     f"zero: read it with the count. {NIGHTLY}",
    "Known exploited (% of open)": "Share of open weaknesses that attackers are known to be using (CISA's KEV "
                                   f"list). {NIGHTLY}",
    "Open vulnerabilities by age": "How long the open weaknesses have been open, from when each was first found. "
                                   "The more sits in the darker (older) slices, the more is being left unfixed. "
                                   "Follows **Device type**, Site and Exposure. Every open weakness, as the **Open "
                                   f"vulnerabilities** tile counts. Click a count in the table beside it for the "
                                   f"devices. {NIGHTLY}",
    "Open vulnerabilities by severity and age": "Open weaknesses by severity and how long they've been open. **Change "
                                                "(7 days)** = the Total now minus 7 days ago; **Trend** reads it with "
                                                "the same band as Overview: within 5% (at least 1) = Holding. Click a "
                                                "count for the fixes that close the most of it, or the devices behind "
                                                "it. Follows **Device type**, Site and "
                                                f"Exposure. {NIGHTLY}",
    "Change over 7 days, by severity and age": "Each count in the table above now minus 7 days ago. Red = more than a "
                                               "week ago, green = fewer. Watch the right-hand columns: a rise there "
                                               "means weaknesses are aging into the older bands instead of being "
                                               "fixed. A fall in one band with a rise in the next is the same "
                                               "weaknesses getting older. Blank until there are 7 days of history.",
    "Attackable with no login (critical/high)": "Critical and high weaknesses an attacker can use over the network "
                                                "with no password and nobody clicking anything: reachable from "
                                                f"nothing. {NIGHTLY}",
    "Attackable with no login: trend": "The same count per day.",
    "Open vulnerabilities by severity": "Open weaknesses per day by severity. A sudden step is usually more devices "
                                        "being checked, not more risk.",
    "Net change: new minus fixed (range)": "New weaknesses minus fixed ones in the selected range. Below zero = "
                                               "we fixed more than arrived (winning); above zero = the backlog grew. "
                                               "Weaknesses on devices checked for the first time aren't counted as "
                                               "new (coverage, not new risk).",
    "New vs fixed per day": "Weaknesses first found (up) and fixed (down) per day. Newly checked devices = "
                            "everything found on a device's first day of checking (coverage, not new risk).",
    "Open vulnerabilities: change over 7 days": "Open weaknesses now minus 7 days ago. Any rise is red.",
    "Critical and high: change over 7 days": "Open critical and high weaknesses now minus 7 days ago.",
    "Past fix deadline: change over 7 days": "Weaknesses past their fix deadline now minus 7 days ago: the count "
                                             "behind the %, which can fall while the count rises when coverage grows.",
    "% past fix deadline: change over 7 days": "The % past deadline now minus 7 days ago, in percentage points: "
                                               "10% -> 12% is +2 pts (not +20%).",
    "% known exploited: change over 7 days": "The % known exploited now minus 7 days ago, in percentage points.",
    "Critical: days allowed to fix": "Days a critical weakness may stay open before it is past its deadline "
                                     "(current policy).",
    "High: days allowed to fix": "Days a high weakness may stay open before it is past its deadline.",
    "Medium: days allowed to fix": "Days a medium weakness may stay open before it is past its deadline.",
    "Low: days allowed to fix": "Days a low weakness may stay open before it is past its deadline.",
    "Past fix deadline by site and severity": "Per site and severity: open weaknesses, how many are past their "
                                              "deadline, and the %. Worst first.",
    "% past fix deadline, by severity": "The % past deadline per day for each severity.",
    "Known-exploited vulnerabilities": "Open weaknesses attackers are known to be using (CISA's KEV list), as at "
                                       "last night.",
    "Used in ransomware": "Known-exploited weaknesses CISA says ransomware gangs use.",
    "Past CISA's fix-by date": "Known-exploited weaknesses still open after the fix-by date CISA set.",
    "Known exploited: trend": "Known-exploited and ransomware-linked weaknesses per day.",
    "Known-exploited vulnerabilities, soonest CISA deadline first": "One row per known-exploited vulnerability: "
                                                                    "what it's in, how many devices and sites, and "
                                                                    "the oldest. The ID links to its public record "
                                                                    f"(NVD). {NIGHTLY}",
    "Likely next: not yet known exploited": "Open weaknesses with a 50%+ chance of being used by attackers in the "
                                            "next 30 days (EPSS) that aren't known exploited yet.",
    "Chance of attack in the next 30 days (EPSS)": "Average and highest chance of attack across open weaknesses, "
                                                   "per day.",
    "Data quality: severity detail available": "How many open weaknesses have full severity detail (a CVSS vector, "
                                               "from the vendor or looked up from NVD). For the cyber team: gaps "
                                               f"weaken the 'no login needed' figures. {NIGHTLY}",
    "Likely next, by vulnerability": "One row per vulnerability with a 50%+ chance of attack, not yet known "
                                     "exploited. Priority = severity-weighted count, scaled up by the chance of "
                                     f"attack, plus no-login exposure. {NIGHTLY}",
    "Devices carrying the most risk, ranked": "Devices ranked by their weaknesses, weighted up for critical, "
                                              f"known-exploited and no-login-needed ones. A ranking. {NIGHTLY}",
    "Top 10 fixes to deploy (all sites)": "One row per fix (e.g. one browser update, or one Hadrian risk). Priority "
                                          "= devices affected + severity + no login needed + known exploited + "
                                          "chance of attack: the single fixes that close the most, worst risk. Not "
                                          "filtered by Site. Click **Devices** or **Findings** for the devices (that "
                                          "list does follow Site). **Fix ID** is the vendor's remediation ID (or "
                                          f"product / rule) the row groups on. {NIGHTLY}",
    "Average days to fix, by severity": "Average days from first found to fixed, for weaknesses fixed each day.",
    "Fixed before the deadline, by severity (range)": "Share of weaknesses fixed in the range that were fixed "
                                                      "before their deadline.",
    "Products with the most open vulnerabilities": "Open weaknesses per product, by severity.",
    "Public hosts": "Managed hosts rated Public: a firewall or load balancer publishes them to more than a strict "
                    "source list, or their own public address is in the external scan.",
    "Possibly public hosts": "Managed hosts with weaker evidence of exposure: published to a strict source list, "
                             "Falcon's internet-exposure flag, a DMZ rule, or an external name resolving to them.",
    "Published hosts": "Managed hosts a firewall rule reaches (not WAN-only), directly or through a load balancer "
                       "vserver, whatever the source list.",
    "Exposed hosts with a known-exploited weakness": "Exposed hosts (as filtered) carrying at least one known-exploited weakness.",
    "Exposed hosts": "Every exposed managed host with its open weaknesses (as at last night) and the evidence for "
                     "its exposure. Worst first: public, then published, then known-exploited and critical counts.",
}


def vuln():
    b = Builder()
    b.text("Weaknesses (vulnerabilities) on our devices (Falcon) and on our internet-facing systems (Hadrian): how "
           "many, how bad, whether we're getting on top of them, and what to fix first. Figures are as at last night; "
           "trends come from the daily snapshots. Click any number for the devices behind it, ready to hand to the "
           f"team that fixes them. {HOVER}\n\n{EXPOSURE_NOTE} Rows that ignore it say so; exposed-host trends start "
           "from the night the filter was deployed.", h=4)

    b.row("Where we stand", note="Severity runs red (critical) to orange (high) to amber (medium) to yellow (low); "
          "green only ever means good news. When more devices are checked for the first time, counts rise and "
          "rates drop for a few weeks: that's coverage, not new risk.")
    tiles = {}   # focus -> stat panel; linked to the host list once it exists (bottom of the page)
    tiles["Open vulnerabilities"] = b.stat("Open vulnerabilities", f'SELECT COALESCE(sum(n), 0) AS "Open Findings" {SITE_SUMMARY}', w=6,
           thresholds=NEUTRAL)
    tiles["Critical and high"] = b.stat("Critical and high", "SELECT COALESCE(sum(n) FILTER (WHERE severity IN ('critical','high')), 0) "
           f'AS "Critical + High" {SITE_SUMMARY}', w=6,
           thresholds=[{"color": "green", "value": None}, {"color": "orange", "value": 1}, {"color": "red", "value": 25}])
    tiles["Past fix deadline"] = b.stat("Past fix deadline (% of open)", "SELECT round(100.0 * sum(n) FILTER (WHERE sla_breach) / NULLIF(sum(n),0), 1) "
           f'AS "SLA Breach Rate" {SITE_SUMMARY}', w=6, unit="percent",
           thresholds=[{"color": "green", "value": None}, {"color": "orange", "value": 10}, {"color": "red", "value": 25}])
    tiles["Known exploited"] = b.stat("Known exploited (% of open)", "SELECT round(100.0 * sum(n) FILTER (WHERE has_kev) / NULLIF(sum(n),0), 2) "
           f'AS "Active KEV %" {SITE_SUMMARY}', w=6, unit="percent", decimals=2,
           thresholds=[{"color": "green", "value": None}, {"color": "orange", "value": 5}, {"color": "red", "value": 15}])
    tiles["Attackable with no login (critical or high)"] = b.stat("Attackable with no login (critical/high)", "SELECT COALESCE(sum(n) FILTER (WHERE severity IN ('critical','high') "
           f'AND is_remote_no_auth), 0) AS "Remote+NoAuth Crit/High" {SITE_SUMMARY}', w=6, h=8,
           thresholds=[{"color": "green", "value": None}, {"color": "orange", "value": 1}, {"color": "red", "value": 25}])
    # each trend reads the estate-wide snapshot under Exposure = All, else daily_exposure_* (one branch runs)
    b.ts("Attackable with no login: trend", f"""
        SELECT snapshot_date::timestamp AS time, sum(remote_crit) AS "Remote Critical", sum(remote_high) AS "Remote High"
        FROM daily_site_metrics WHERE {EXP_ALL} AND site_label IN ($site) AND {rng_d('snapshot_date::date')}
        GROUP BY snapshot_date
        UNION ALL
        SELECT snapshot_date::timestamp, sum(remote_no_auth) FILTER (WHERE severity = 'critical'),
               sum(remote_no_auth) FILTER (WHERE severity = 'high')
        FROM {EXP_TREND} AND site_label IN ($site) AND {rng_d('snapshot_date')}
        GROUP BY snapshot_date ORDER BY time""", w=18, colors={"Remote Critical": "red", "Remote High": "orange"})

    b.row("How long they've been open", note="Open weaknesses by how long ago they were first found. The **Device "
          "type** filter (top of the page) applies to this section only: **External** = our internet-facing systems "
          "(Hadrian); an internet-exposed server or workstation still counts as a server or workstation (use "
          "**Exposure** for those). Domain controllers count as servers.")
    b.donut("Open vulnerabilities by age",
            "SELECT " + ", ".join(f'{age_band_sum(bd)} AS "{bd}"' for bd in vuln_age.AGE_LABELS)
            + f" FROM dash_vuln_age WHERE {AGE_WHERE}", AGE_COLOURS, w=8, h=11)
    age_table = b.table("Open vulnerabilities by severity and age", f"""
        WITH c AS (SELECT {AGE_SEV} AS "Severity", {", ".join(f'{age_band_sum(bd)} AS "{bd}"' for bd in AGE_COLS)}
                   FROM dash_vuln_age WHERE {AGE_WHERE} GROUP BY GROUPING SETS ((severity), ())),
        {AGE_HIST.strip()},
        t AS (SELECT {AGE_SEV} AS sev, coalesce(sum(n) FILTER (WHERE is_now), 0) AS now_n,
                     CASE WHEN max(d.then_d) IS NULL THEN NULL
                          ELSE coalesce(sum(n) FILTER (WHERE NOT is_now), 0) END AS then_n
              FROM h, d GROUP BY GROUPING SETS ((severity), ()))
        SELECT c.*, t.now_n - t.then_n AS "Change (7 days)",
               CASE WHEN t.then_n IS NULL THEN 'Not enough history yet'
                    WHEN t.now_n < t.then_n - greatest(t.then_n * 0.05, 1) THEN '↓ Falling'
                    WHEN t.now_n <= t.then_n + greatest(t.then_n * 0.05, 1) THEN '→ Holding'
                    ELSE '↑ Rising' END AS "Trend"
        FROM c LEFT JOIN t ON t.sev = c."Severity"
        ORDER BY {AGE_SEV_ORDER}""", w=16, h=11,
        overrides=[age_sev_cell(), AGE_TREND, thresh_bg("Change (7 days)", CHANGE_STEPS)])
    nohist = "CASE WHEN max(d.then_d) IS NULL THEN NULL ELSE coalesce({0}, 0) - coalesce({1}, 0) END"
    b.table("Change over 7 days, by severity and age", f"""
        WITH {AGE_HIST.strip()}
        SELECT * FROM (SELECT {AGE_SEV} AS "Severity",
               {", ".join(nohist.format(age_band_sum(bd, "is_now"), age_band_sum(bd, "NOT is_now")) + f' AS "{bd}"'
                          for bd in AGE_COLS)}
        FROM h, d GROUP BY GROUPING SETS ((severity), ())) x
        ORDER BY {AGE_SEV_ORDER}""", w=24, h=7,
        overrides=[age_sev_cell()] + [thresh_bg(bd, CHANGE_STEPS) for bd in AGE_COLS])

    b.row("Over time", note="**Net change** answers \"are we winning?\": below zero means we fixed more than "
          "arrived. A sudden step in the open count is usually more devices being checked, not more risk.")
    b.ts("Open vulnerabilities by severity", f"""
        SELECT snapshot_date::timestamp AS time, sum(crit) AS "Critical", sum(high) AS "High",
               sum(medium) AS "Medium", sum(low) AS "Low"
        FROM daily_site_metrics WHERE {EXP_ALL} AND site_label IN ($site) AND {rng_d('snapshot_date::date')}
        GROUP BY snapshot_date
        UNION ALL
        SELECT snapshot_date::timestamp, sum(open_n) FILTER (WHERE severity = 'critical'),
               sum(open_n) FILTER (WHERE severity = 'high'), sum(open_n) FILTER (WHERE severity = 'medium'),
               sum(open_n) FILTER (WHERE severity = 'low')
        FROM {EXP_TREND} AND site_label IN ($site) AND {rng_d('snapshot_date')}
        GROUP BY snapshot_date ORDER BY time""", w=24, colors=SEV4, stack=True)
    b.stat("Net change: new minus fixed (range)", f"""
        SELECT (COALESCE(sum(opened - opened_new_host),0) - COALESCE(sum(fixed),0))::int AS "Net Change" FROM (
          SELECT opened, opened_new_host, fixed FROM daily_vuln_flow_metrics
          WHERE {EXP_ALL} AND site_label IN ($site) AND {rng_d('snapshot_date')}
          UNION ALL
          SELECT opened, opened_new_host, fixed FROM {EXP_FLOW} AND site_label IN ($site) AND {rng_d('snapshot_date')}
        ) x""", w=6, h=8,
           thresholds=[{"color": "green", "value": None}, {"color": "red", "value": 1}])
    b.ts("New vs fixed per day", f"""
        SELECT snapshot_date::timestamp AS time, sum(opened - opened_new_host) AS "Opened",
               sum(opened_new_host) AS "Newly assessed hosts", -sum(fixed) AS "Closed" FROM (
          SELECT snapshot_date, opened, opened_new_host, fixed FROM daily_vuln_flow_metrics
          WHERE {EXP_ALL} AND site_label IN ($site) AND {rng_d('snapshot_date')}
          UNION ALL
          SELECT snapshot_date, opened, opened_new_host, fixed FROM {EXP_FLOW} AND site_label IN ($site)
            AND {rng_d('snapshot_date')}
        ) x GROUP BY 1 ORDER BY 1""", w=18, bars=True, stack=True,
         colors={"Opened": "red", "Newly assessed hosts": "blue", "Closed": "green"})

    b.row("Exposed hosts", collapsed=True, note="Managed hosts the nightly exposure run rates Public or possibly "
          "public, or that a firewall rule reaches (directly or through a load balancer): the same hosts as "
          "**Attack surface**, here with the Exposure filter. Under All it lists every exposed host. **Why** gives "
          "the evidence; Hadrian's own assets are on External exposure.")
    xe_where = ("x.site_label IN ($site) AND (x.tier <> 'Internal' OR x.published) AND "
                + exp_cols("x.tier", "x.published"))
    xh_focus = {"Public hosts": "x.tier = 'Public'", "Possibly public hosts": "x.tier = 'Possibly public'",
                "Published hosts": "x.published", "Exposed hosts with a known-exploited weakness": "coalesce(r.open_kev_count, 0) > 0"}
    for title, cond in xh_focus.items():
        tiles[title] = b.stat(title, f"""SELECT count(*) FROM asset_exposure x
                   LEFT JOIN dash_asset_risk r ON r.source = 'falcon_spotlight' AND r.source_asset_id = x.aid
                   WHERE {xe_where} AND {cond}""", w=6, h=3,
               thresholds=BAD_UP if "Known exploited" in title else NEUTRAL)
    b.table("Exposed hosts", f"""
        SELECT x.hostname AS "Host", x.site_label AS "Site", x.product_type AS "Type",
               {EXP_LABEL.replace('xe.', 'x.')} AS "Exposure",
               coalesce(r.open_critical, 0) AS "Crit", coalesce(r.open_high, 0) AS "High",
               coalesce(r.open_kev_count, 0) AS "Known exploited", coalesce(r.open_remote_no_auth, 0) AS "No login needed",
               array_to_string(x.external_names, ', ') AS "External names", x.reason AS "Why"
        FROM asset_exposure x
        LEFT JOIN dash_asset_risk r ON r.source = 'falcon_spotlight' AND r.source_asset_id = x.aid
        WHERE {xe_where}
        ORDER BY x.tier = 'Public' DESC, x.published DESC, "Known exploited" DESC, "Crit" DESC, "High" DESC, x.hostname
        LIMIT 1000""", h=10, overrides=[exp_cell(), thresh_bg("Known exploited", [{"color": "transparent", "value": None},
                                                                     {"color": "red", "value": 1}]), bg("Crit")])

    b.row("Change over 7 days", collapsed=True, note="Today's figure minus the figure 7 days ago. Rates are in "
          "percentage points (**pts**): 10% -> 12% is +2 pts, not +20%. Any rise is red. Straight after a coverage "
          "jump, trust the counts over the rates." + NOT_FILTERED)
    b.delta("Open vulnerabilities: change over 7 days", week_change("daily_site_metrics", "coalesce(sum(total),0)"), w=5)
    b.delta("Critical and high: change over 7 days",
            week_change("daily_site_metrics", "coalesce(sum(crit)+sum(high),0)"), w=5)
    b.delta("Past fix deadline: change over 7 days", week_change("daily_sla_metrics", "coalesce(sum(sla_breaches),0)"), w=5)
    b.delta("% past fix deadline: change over 7 days", week_change(
        "daily_sla_metrics", "round(100.0*sum(sla_breaches)/NULLIF(sum(total_vulns),0),1)"), w=5, suffix=" pts",
        decimals=1)
    b.delta("% known exploited: change over 7 days", week_change(
        "daily_kev_metrics", "round(100.0*sum(kev_open_total)/NULLIF(sum(kev_open_total)+sum(non_kev_open_total),0),2)"),
        w=4, suffix=" pts", decimals=2)

    b.row("Fix deadlines (SLA)", collapsed=True, note="Each severity has a number of days to fix it (the SLA, in "
          "the four tiles below). A vulnerability open longer than that is **past its fix deadline**." + NOT_FILTERED)
    for sev, color in (("critical", "red"), ("high", "orange"), ("medium", "dark-yellow"), ("low", "yellow")):
        b.stat(f"{sev.title()}: days allowed to fix", f"SELECT threshold_days AS \"Days\" FROM sla_policy WHERE severity = '{sev}'",
               w=6, h=3, color=color)
    b.table("Past fix deadline by site and severity", """
        SELECT site_label AS "Site", risk AS "Severity", total_vulns AS "Open", sla_breaches AS "Past deadline",
               round(100.0 * sla_breaches / NULLIF(total_vulns,0), 1) AS "% past deadline"
        FROM daily_sla_metrics WHERE site_label IN ($site)
          AND snapshot_date = (SELECT max(snapshot_date) FROM daily_sla_metrics)
        ORDER BY "% past deadline" DESC""", w=12, h=8)
    b.ts("% past fix deadline, by severity", f"""
        SELECT snapshot_date::timestamp AS time, risk AS metric,
               round(100.0 * sum(sla_breaches) / NULLIF(sum(total_vulns),0), 1) AS value
        FROM daily_sla_metrics WHERE site_label IN ($site) AND {rng_d('snapshot_date::date')}
        GROUP BY snapshot_date, risk ORDER BY time""", unit="percent", colors=SEV4)

    b.row("Known exploited (CISA KEV)", collapsed=True, note="**Known exploited** = the US cyber agency (CISA) has confirmed "
          "attackers are using this weakness right now (its KEV list): fix these first. CISA also sets a fix-by date. "
          "The tiles and trend are the whole estate; the table follows **Exposure**.")
    latest_kev = "snapshot_date = (SELECT max(snapshot_date) FROM daily_kev_metrics)"
    kev_tiles = {}
    for title, col, alias in (("Known-exploited vulnerabilities", "kev_open_total", "Known exploited"),
                              ("Used in ransomware", "kev_ransomware_total", "Used in ransomware"),
                              ("Past CISA's fix-by date", "kev_past_due_total", "Past Due")):
        kev_tiles[title] = b.stat(title, f'SELECT sum({col}) AS "{alias}" FROM daily_kev_metrics WHERE site_label IN ($site) AND {latest_kev}',
               w=8, thresholds=[{"color": "green", "value": None}, {"color": "red", "value": 1}])
    b.ts("Known exploited: trend", f"""
        SELECT snapshot_date::timestamp AS time, sum(kev_open_total) AS "Known exploited",
               sum(kev_ransomware_total) AS "Used in ransomware"
        FROM daily_kev_metrics WHERE site_label IN ($site) AND {rng_d('snapshot_date::date')}
        GROUP BY snapshot_date ORDER BY time""", w=24, colors={"Known exploited": "red", "Used in ransomware": "dark-red"})
    kev_cves = b.table("Known-exploited vulnerabilities, soonest CISA deadline first", f"""
        SELECT kev_cve_id AS "CVE",
               mode() WITHIN GROUP (ORDER BY product_family) FILTER (WHERE product_family IS NOT NULL) AS "Application",
               round(max(cvss_score)::numeric,1) AS "Severity score (CVSS)", max(kev_due_date) AS "CISA fix-by",
               max(kev_ransomware_use) AS "Used in ransomware", count(*) AS "Findings",
               count(DISTINCT source_asset_id) AS "Devices", count(DISTINCT site_label) AS "Sites",
               count(*) FILTER (WHERE severity='critical') AS "Crit", count(*) FILTER (WHERE severity='high') AS "High",
               count(*) FILTER (WHERE severity='medium') AS "Med", count(*) FILTER (WHERE severity='low') AS "Low",
               round(max(age_days)::numeric,1) AS "Oldest (days)"
        FROM dash_vuln_kev_epss WHERE has_kev AND site_label IN ($site) AND {exp_cols()}
        GROUP BY kev_cve_id ORDER BY "CISA fix-by" ASC NULLS LAST, "Crit" DESC LIMIT 100""", h=10,
            overrides=[CVSS_PLAIN], links=NVD_LINK)

    b.row("Likely to be attacked next (EPSS)", collapsed=True, note="**Chance of attack** (EPSS, from FIRST.org) = how likely a "
          "weakness is to be used by attackers in the next 30 days, updated daily. A high chance but not yet known "
          "exploited is the 'likely next' list: fix before it becomes urgent. The tile and chart are the whole "
          "estate; the table follows **Exposure**.")
    b.stat("Likely next: not yet known exploited", """
        SELECT sum(high_epss_non_kev_total) AS "High-EPSS Not Yet KEV" FROM daily_epss_metrics
        WHERE site_label IN ($site) AND snapshot_date = (SELECT max(snapshot_date) FROM daily_epss_metrics)""", w=6, h=8,
           thresholds=[{"color": "green", "value": None}, {"color": "orange", "value": 1}, {"color": "red", "value": 25}])
    b.ts("Chance of attack in the next 30 days (EPSS)", f"""
        SELECT snapshot_date::timestamp AS time, avg(avg_epss) AS "Avg EPSS", max(max_epss) AS "Max EPSS"
        FROM daily_epss_metrics WHERE site_label IN ($site) AND {rng_d('snapshot_date::date')}
        GROUP BY snapshot_date ORDER BY time""", w=18, unit="percentunit", minmax=(0, 1))
    b.table("Data quality: severity detail available", "SELECT * FROM dash_nvd_coverage", h=4)
    b.table("Likely next, by vulnerability", f"""
        SELECT epss_cve_id AS "CVE",
               mode() WITHIN GROUP (ORDER BY product_family) FILTER (WHERE product_family IS NOT NULL) AS "Application",
               round(max(cvss_score)::numeric,1) AS "Severity score (CVSS)", round((epss_score*100)::numeric,1) AS "Chance of attack %",
               round((epss_percentile*100)::numeric,1) AS "Higher than % of all", count(*) AS "Findings",
               count(DISTINCT source_asset_id) AS "Devices", count(DISTINCT site_label) AS "Sites",
               count(*) FILTER (WHERE severity='critical') AS "Crit", count(*) FILTER (WHERE severity='high') AS "High",
               count(*) FILTER (WHERE severity='medium') AS "Med", count(*) FILTER (WHERE severity='low') AS "Low",
               count(*) FILTER (WHERE is_remote_no_auth) AS "No login needed",
               round(max(age_days)::numeric,1) AS "Oldest (days)",
               ((count(*) FILTER (WHERE severity='critical')*10 + count(*) FILTER (WHERE severity='high')*5
                 + count(*) FILTER (WHERE severity='medium')*2 + count(*) FILTER (WHERE severity='low')*1)
                + ROUND((count(*) FILTER (WHERE severity='critical')*10 + count(*) FILTER (WHERE severity='high')*5
                         + count(*) FILTER (WHERE severity='medium')*2 + count(*) FILTER (WHERE severity='low')*1)
                        * epss_score)
                + (count(*) FILTER (WHERE is_remote_no_auth) * 5))::int AS "Priority"
        FROM dash_vuln_kev_epss WHERE site_label IN ($site) AND epss_score >= 0.5 AND NOT has_kev AND {exp_cols()}
        GROUP BY epss_cve_id, epss_score, epss_percentile ORDER BY "Priority" DESC LIMIT 100""", h=10,
            overrides=[CVSS_PLAIN], links=NVD_LINK)

    b.row("Devices carrying the most risk", collapsed=True, note="Devices ranked by how much risk they carry: more for critical, "
          "known-exploited and no-login-needed weaknesses. The score is for ranking, not a measure on its own.")
    b.table("Devices carrying the most risk, ranked", f"""
        SELECT hostname AS "Host", site_label AS "Site",
               CASE source WHEN 'hadrian' THEN 'External' ELSE 'Endpoint' END AS "Source", asset_type AS "Type",
               exp_tier || CASE WHEN exp_published THEN ' (published)' ELSE '' END AS "Exposure",
               open_critical AS "Crit", open_high AS "High", open_medium AS "Med", open_low AS "Low",
               open_kev_count AS "Known exploited", open_remote_no_auth AS "No login needed",
               round(oldest_open_finding_age_days::numeric,1) AS "Oldest (days)", risk_score AS "Risk score"
        FROM dash_asset_risk WHERE site_label IN ($site) AND {exp_cols()} ORDER BY risk_score DESC LIMIT 25""", h=10,
            overrides=[bg("Risk score"), exp_cell()])

    b.row("Fixes that close the most risk", collapsed=True, note="The single updates or changes that close the most, and the "
          "worst, risk across the region: the shortlist to hand to patching teams. Not filtered by Site or Exposure.")
    patches = b.table("Top 10 fixes to deploy (all sites)", """
        SELECT title AS "Fix", CASE source WHEN 'hadrian' THEN 'External' ELSE 'Endpoint' END AS "Source",
               affected_sites AS "Sites", product_family AS "Product", affected_assets AS "Devices",
               open_findings AS "Findings", crit AS "Crit", high AS "High", medium AS "Med", low AS "Low",
               remote_no_auth_count AS "No login needed", CASE WHEN has_kev THEN 'Yes' ELSE 'No' END AS "Known exploited",
               round((COALESCE(max_epss,0)*100)::numeric,1) AS "Chance of attack %", priority_score AS "Priority",
               fix_key AS "Fix ID"
        FROM dash_patch_impact ORDER BY priority_score DESC LIMIT 10""", h=10,
        overrides=[bg("Priority"), {"matcher": {"id": "byName", "options": "Fix ID"},
                                    "properties": [{"id": "custom.width", "value": 120}]}])

    b.row("How fast we fix", collapsed=True, note="How long fixes take: days from first found to fixed, and the "
          "share fixed before their deadline." + NOT_FILTERED)
    b.ts("Average days to fix, by severity", f"""
        SELECT snapshot_date::timestamp AS time, severity AS metric, avg(avg_remediation_days) AS value
        FROM daily_mttr_metrics WHERE site_label IN ($site) AND {rng_d('snapshot_date::date')}
        GROUP BY snapshot_date, severity ORDER BY time""", w=14, unit="d",
         colors={"critical": "red", "high": "orange", "medium": "dark-yellow", "low": "yellow"})
    b.bars("Fixed before the deadline, by severity (range)", f"""
        SELECT severity AS "Severity", round(100.0 * sum(sla_compliant_count) / NULLIF(sum(fixed_count),0), 1)
               AS "Fixed in time %"
        FROM daily_mttr_metrics WHERE site_label IN ($site) AND {rng_d('snapshot_date::date')}
        GROUP BY severity ORDER BY CASE severity WHEN 'critical' THEN 1 WHEN 'high' THEN 2 WHEN 'medium' THEN 3 ELSE 4 END""",
           w=10, unit="percent", minmax=(0, 100),
           thresholds=[{"color": "red", "value": None}, {"color": "orange", "value": 60}, {"color": "green", "value": 85}])

    b.row("Products", collapsed=True, note="Open findings by product from the latest snapshot -- where the backlog "
          "actually sits." + NOT_FILTERED + " The host list behind a count does follow it.")
    products = b.table("Products with the most open vulnerabilities", """
        SELECT product AS "Product", vendor AS "Vendor", product_family AS "Family", sum(open_crit) AS "Crit",
               sum(open_high) AS "High", sum(open_medium) AS "Med", sum(open_low) AS "Low", sum(open_total) AS "Total"
        FROM daily_product_metrics WHERE site_label IN ($site)
          AND snapshot_date = (SELECT max(snapshot_date) FROM daily_product_metrics)
        GROUP BY product, vendor, product_family ORDER BY "Total" DESC LIMIT 15""", h=10)

    b.row("Hosts and fixes behind a number", collapsed=True,
          note="Click a tile's number, **Findings** or **Assets** in the KEV table, a "
          "count in **Top patches** or **Top products**, to list the hosts behind it here, full screen. A count in "
          "the age table also offers the fixes that close it. Esc goes back. **Findings** is how many of the "
          "clicked number each row holds, so the column adds up to the number. " + EXPORT_HINT)
    sev = ("count(*) FILTER (WHERE severity = 'critical') AS crit, count(*) FILTER (WHERE severity = 'high') AS high, "
           "count(*) FILTER (WHERE severity = 'medium') AS med, count(*) FILTER (WHERE severity = 'low') AS low")
    live_open = f"state IN ('OPEN','REOPENED') AND site_label IN ($site) AND {exp_finding('source', 'source_asset_id')}"
    # the summary tiles: dash_asset_risk is built from the same nightly findings as dash_vuln_site_summary
    risk_focus = {"Open vulnerabilities": ("r.open_total > 0", "r.open_total"),
                  "Critical and high": ("r.open_critical + r.open_high > 0", "r.open_critical + r.open_high"),
                  "Past fix deadline": ("r.open_sla_breaches > 0", "r.open_sla_breaches"),
                  "Known exploited": ("r.open_kev_count > 0", "r.open_kev_count")}
    risk_n = "CASE ${focus:sqlstring} %s END" % " ".join(f"WHEN '{k}' THEN {n}" for k, (_, n) in risk_focus.items())
    kev_focus = {"Known-exploited vulnerabilities": "true", "Used in ransomware": "kev_ransomware_use = 'Known'",
                 "Past CISA's fix-by date": "kev_due_date < CURRENT_DATE"}
    drill = b.table("Hosts behind a number", f"""
        SELECT coalesce(h.hostname, x.hostname, x.source_asset_id) AS "Host", x.site_label AS "Site",
               CASE WHEN x.source = 'hadrian' THEN 'Public (external)' WHEN xe.aid IS NOT NULL THEN {EXP_LABEL}
                    ELSE coalesce(x.xtier, 'Internal') END AS "Exposure",
               h.os_version AS "OS", x.findings AS "Findings", x.crit AS "Crit", x.high AS "High", x.med AS "Med",
               x.low AS "Low", x.oldest AS "Oldest (days)", h.last_seen::date AS "Last seen"
        FROM (
          SELECT NULL AS source, source_asset_id, NULL AS hostname, site_label, count(*) AS findings,
                 {sev}, round(max(age_days)::numeric, 1) AS oldest, max(exp_tier) AS xtier
          FROM dash_vuln_kev_epss
          WHERE ${{focus:sqlstring}} = 'Carrying this known-exploited vulnerability' AND has_kev AND kev_cve_id = ${{dkey:sqlstring}}
            AND site_label IN ($site) AND {exp_cols()}
          GROUP BY 2, 4
          UNION ALL
          SELECT NULL, source_asset_id, NULL, site_label, count(*), {sev}, round(max(age_days)::numeric, 1),
                 max(exp_tier)
          FROM dash_vuln_kev_epss
          WHERE has_kev AND ({focus_case(kev_focus)}) AND site_label IN ($site) AND {exp_cols()}
          GROUP BY 2, 4
          UNION ALL
          SELECT source, source_asset_id, max(hostname), site_label, count(*), {sev},
                 round(max(EXTRACT(EPOCH FROM now() - first_found) / 86400)::numeric, 1), NULL
          FROM vuln_findings
          WHERE ${{focus:sqlstring}} = 'With open findings in this product' AND {live_open}
            AND last_found >= now() - interval '{DAYS_LAST_SEEN} days'
            AND coalesce(product_key, 'Unknown') = ${{dkey:sqlstring}}
          GROUP BY 1, 2, 4
          UNION ALL
          SELECT source, source_asset_id, max(hostname), site_label, count(*), {sev},
                 round(max(EXTRACT(EPOCH FROM now() - first_found) / 86400)::numeric, 1), NULL
          FROM vuln_findings
          WHERE ${{focus:sqlstring}} = 'Closed by this fix' AND {live_open}
            AND COALESCE(fix_id, 'product:' || product_key, source_rule_id) = ${{dkey:sqlstring}}
          GROUP BY 1, 2, 4
          UNION ALL
          SELECT source, source_asset_id, max(hostname), site_label, count(*), {sev},
                 round(max(EXTRACT(EPOCH FROM now() - first_found) / 86400)::numeric, 1), NULL
          FROM vuln_findings
          WHERE ${{focus:sqlstring}} = 'Attackable with no login (critical or high)' AND {live_open}
            AND severity IN ('critical', 'high') AND is_remote_no_auth
          GROUP BY 1, 2, 4
          UNION ALL
          SELECT source, source_asset_id, max(hostname), site_label, sum(n),
                 sum(n) FILTER (WHERE severity = 'critical'), sum(n) FILTER (WHERE severity = 'high'),
                 sum(n) FILTER (WHERE severity = 'medium'), sum(n) FILTER (WHERE severity = 'low'),
                 max(oldest_days), max(exp_tier)
          FROM dash_vuln_age WHERE {AGE_CELL}
          GROUP BY 1, 2, 4
          UNION ALL
          SELECT r.source, r.source_asset_id, r.hostname, r.site_label, {risk_n}, r.open_critical, r.open_high,
                 r.open_medium, r.open_low, round(r.oldest_open_finding_age_days::numeric, 1), r.exp_tier
          FROM dash_asset_risk r
          WHERE ({focus_case({k: c for k, (c, _) in risk_focus.items()})}) AND r.site_label IN ($site)
            AND {exp_cols('r.exp_tier', 'r.exp_published')}
          UNION ALL
          SELECT 'falcon_spotlight', x.aid, x.hostname, x.site_label, coalesce(r.open_total, 0),
                 coalesce(r.open_critical, 0), coalesce(r.open_high, 0), coalesce(r.open_medium, 0),
                 coalesce(r.open_low, 0), round(r.oldest_open_finding_age_days::numeric, 1), x.tier
          FROM asset_exposure x
          LEFT JOIN dash_asset_risk r ON r.source = 'falcon_spotlight' AND r.source_asset_id = x.aid
          WHERE ({focus_case(xh_focus)}) AND {xe_where}
        ) x
        LEFT JOIN asset_exposure xe ON x.source IS DISTINCT FROM 'hadrian' AND xe.aid = x.source_asset_id
        LEFT JOIN LATERAL (SELECT hostname, os_version, last_seen FROM assets
                           WHERE source_asset_id = x.source_asset_id ORDER BY retired, last_seen DESC NULLS LAST
                           LIMIT 1) h ON true
        ORDER BY x.findings DESC, x.crit DESC, x.high DESC LIMIT 3000""", h=12,
        overrides=[bg("Crit"), exp_cell()])
    drill["title"] = "Hosts behind a number: ${focus} ${dkey}"
    fixes = b.table("Fixes behind a number", f"""
        SELECT coalesce(p.title, f.fix_key) AS "Fix", CASE f.source WHEN 'hadrian' THEN 'External' ELSE 'Endpoint' END
               AS "Source", p.product_family AS "Product", f.findings AS "Findings", f.devices AS "Devices",
               round(100.0 * f.findings / NULLIF(sum(f.findings) OVER (), 0), 1) AS "% of the number",
               round(100.0 * sum(f.findings) OVER (ORDER BY f.findings DESC, f.devices DESC, f.fix_key
                                                   ROWS UNBOUNDED PRECEDING)
                     / NULLIF(sum(f.findings) OVER (), 0), 1) AS "Running total %",
               f.crit AS "Crit", f.high AS "High", f.med AS "Med", f.low AS "Low", f.oldest AS "Oldest (days)",
               f.fix_key AS "Fix ID"
        FROM (SELECT source, fix_key, sum(n) AS findings, count(DISTINCT source_asset_id) AS devices,
                     sum(n) FILTER (WHERE severity = 'critical') AS crit, sum(n) FILTER (WHERE severity = 'high') AS high,
                     sum(n) FILTER (WHERE severity = 'medium') AS med, sum(n) FILTER (WHERE severity = 'low') AS low,
                     max(oldest_days) AS oldest
              FROM dash_vuln_age_fix WHERE {AGE_CELL} GROUP BY 1, 2) f
        LEFT JOIN dash_patch_impact p ON p.source = f.source AND p.fix_key = f.fix_key
        ORDER BY f.findings DESC, f.devices DESC, f.fix_key LIMIT 200""", h=12,
        overrides=[bg("Findings"), {"matcher": {"id": "byName", "options": "Fix ID"},
                                    "properties": [{"id": "custom.width", "value": 120}]}])
    fixes["title"] = "Fixes behind a number: ${focus} ${dkey}"
    fixes["description"] = (
        "The fixes (updates or changes) that close the most of the age-table count you clicked, most first. "
        "**Findings** = how many of that count this fix closes (the column adds up to the count); **Devices** = how "
        "many devices need it; **Running total %** = how much of the count the fixes down to this row close "
        "together. Click **Findings** or **Devices** for the devices that need it (opens its own page; the "
        "browser's Back returns here). From last night's rollup. "
        "**Fix ID** is the vendor's remediation ID (or product / rule) the row groups on. Opened directly it's "
        "empty. " + EXPORT_HINT)
    # a fix's row -> the devices needing it, for the same age-table cell (focus and dkey carried over). Its own
    # page: Grafana doesn't reliably swap one full-screen panel for another on the same dashboard (live,
    # 2026-12-30: the list didn't appear), while a different dashboard always loads fresh.
    fix_hosts = (f"/d/{FIX_DEVICES_UID}/?${{site:queryparam}}&${{exposure:queryparam}}&${{devtype:queryparam}}"
                 "&var-focus=${focus:percentencode}&var-dkey=${dkey:percentencode}"
                 f"&var-dfix={fld('Fix ID')}")
    for col in ("Findings", "Devices"):
        fixes["fieldConfig"]["overrides"].append({
            "matcher": {"id": "byName", "options": col},
            "properties": [{"id": "links", "value": [{"title": "List the devices needing this fix", "url": fix_hosts}]}]})
    drill["description"] = (
        "The hosts behind the number you clicked; **Findings** is how many of that number are on each host. "
        "Summary tiles and Exposed hosts read last night's rollup, as the tiles do. Remote/no-auth, products and "
        "patches are listed live from the findings, so they can differ slightly from last night's count; product "
        "lists count findings seen in the last %d days, as the product snapshot does. Opened directly it's "
        "empty. %s" % (DAYS_LAST_SEEN, EXPORT_HINT))
    for focus, panel in tiles.items():
        stat_link(panel, "vuln-mgmt-core", drill["id"], focus, noun="the hosts", keep=("site", "exposure"))
    for focus, panel in kev_tiles.items():   # these tiles are estate-wide; the list follows Exposure
        stat_link(panel, "vuln-mgmt-core", drill["id"], focus, noun="the hosts", keep=("site", "exposure"))
    drill_links(kev_cves, "vuln-mgmt-core", drill["id"], {"Findings": "Carrying this known-exploited vulnerability",
                "Devices": "Carrying this known-exploited vulnerability"}, {"dkey": fld("CVE")}, keep=("site", "exposure"), noun="the hosts")
    drill_links(products, "vuln-mgmt-core", drill["id"], {c: "With open findings in this product" for c in
                ("Crit", "High", "Med", "Low", "Total")}, {"dkey": fld("Product")}, keep=("site", "exposure"),
                noun="the hosts")
    # age table cells: two links each, the fixes that close the count (first) and the devices behind it
    for col, focus in {**{bd: f"Open {bd}" for bd in vuln_age.AGE_LABELS}, "Total": "Open, any age"}.items():
        base = ("/d/vuln-mgmt-core/?${site:queryparam}&${exposure:queryparam}&${devtype:queryparam}"
                f"&var-dkey={fld('Severity')}&var-focus={quote(focus)}&viewPanel=")
        age_table["fieldConfig"]["overrides"].append({
            "matcher": {"id": "byName", "options": col},
            "properties": [{"id": "links", "value": [
                {"title": "Fixes that close the most of these", "url": base + str(fixes["id"])},
                {"title": "Devices with these", "url": base + str(drill["id"])}]}]})
    drill_links(patches, "vuln-mgmt-core", drill["id"], {c: "Closed by this fix" for c in ("Devices", "Findings")},
                {"dkey": fld("Fix ID")}, keep=("site", "exposure"), noun="the hosts")
    return dashboard("vuln-mgmt-core", "Vulnerability Management",
                     "Site/severity trending, SLA compliance, CISA KEV exposure, worst-devices hit list and MTTR across "
                     "every vulnerability source in vuln_findings (Falcon Exposure Management endpoints + Hadrian "
                     "external).", b, help=VULN_HELP, tags=("kev", "mttr", "vuln-management"), time_from="now-90d",
                     extra_vars=[EXPOSURE_VAR, DEVTYPE_VAR, textbox_var("dkey", "Key"),
                                 textbox_var("focus", "Showing", "All")])


# =====================================================================
#  5b. Devices needing a fix (second level of the Vulnerability Management age table)
# =====================================================================
FIX_DEVICES_UID = "vuln-fix-devices"


def fix_devices():
    """The devices that need one fix, for one age-table cell. Opened from "Fixes behind a number" with the
    cell's band ($focus), severity ($dkey), the fix ($dfix) and the Site / Exposure / Device type filters."""
    b = Builder()
    cell = f"{AGE_CELL} AND fix_key = ${{dfix:sqlstring}}"
    b.text("The devices that need this fix, for the count you clicked on **Vulnerability Management** (severity "
           "**${dkey}**, **${focus}**), with the same Site, Exposure and Device type filters. **Findings** = how many "
           "of that count the fix closes on each device, so the column adds up to the fix's Findings. Your "
           "browser's Back returns to the fixes list. " + EXPORT_HINT, h=3)
    b.table("This fix", f"""
        SELECT coalesce(p.title, ${{dfix:sqlstring}}) AS "Fix", p.product_family AS "Product",
               ${{dkey:sqlstring}} AS "Severity", ${{focus:sqlstring}} AS "Age", f.devices AS "Devices",
               f.findings AS "Findings", ${{dfix:sqlstring}} AS "Fix ID"
        FROM (SELECT count(DISTINCT source_asset_id) AS devices, coalesce(sum(n), 0) AS findings, max(source) AS src
              FROM dash_vuln_age_fix WHERE {cell}) f
        LEFT JOIN dash_patch_impact p ON p.source = f.src AND p.fix_key = ${{dfix:sqlstring}}""", h=3)
    b.table("Devices needing this fix", f"""
        SELECT coalesce(h.hostname, x.hostname, x.source_asset_id) AS "Host", x.site_label AS "Site",
               x.device_type AS "Device type",
               CASE WHEN x.source = 'hadrian' THEN 'Public (external)' WHEN xe.aid IS NOT NULL THEN {EXP_LABEL}
                    ELSE coalesce(x.xtier, 'Internal') END AS "Exposure",
               h.os_version AS "OS", x.findings AS "Findings", x.crit AS "Crit", x.high AS "High", x.med AS "Med",
               x.low AS "Low", x.oldest AS "Oldest (days)", h.last_seen::date AS "Last seen"
        FROM (SELECT source, source_asset_id, max(hostname) AS hostname, site_label, max(device_type) AS device_type,
                     sum(n) AS findings, sum(n) FILTER (WHERE severity = 'critical') AS crit,
                     sum(n) FILTER (WHERE severity = 'high') AS high, sum(n) FILTER (WHERE severity = 'medium') AS med,
                     sum(n) FILTER (WHERE severity = 'low') AS low, max(oldest_days) AS oldest, max(exp_tier) AS xtier
              FROM dash_vuln_age_fix WHERE {cell} GROUP BY 1, 2, 4) x
        LEFT JOIN asset_exposure xe ON x.source IS DISTINCT FROM 'hadrian' AND xe.aid = x.source_asset_id
        LEFT JOIN LATERAL (SELECT hostname, os_version, last_seen FROM assets
                           WHERE source_asset_id = x.source_asset_id ORDER BY retired, last_seen DESC NULLS LAST
                           LIMIT 1) h ON true
        ORDER BY x.findings DESC, x.crit DESC, x.high DESC, "Host" LIMIT 5000""", h=20,
            overrides=[bg("Crit"), exp_cell()],
            description="One row per device that needs this fix for the clicked count. Findings adds up to the "
                        "fix's Findings in the row above. From last night's rollup.")
    return dashboard(FIX_DEVICES_UID, "Devices needing a fix",
                     "Second level of the Vulnerability Management age table: the devices one fix applies to.", b,
                     tags=("vuln-management",), nav=False,
                     extra_vars=[EXPOSURE_VAR, DEVTYPE_VAR, textbox_var("dkey", "Severity", AGE_ALL),
                                 textbox_var("focus", "Age", "Open, any age"), textbox_var("dfix", "Fix")])


# =====================================================================
#  6. Servers (infrastructure, applications and database teams)
# =====================================================================
SERVERS_HELP = {
    "Servers seen this week": "Servers and domain controllers with a Falcon sensor seen in the last 7 days.",
    "Not patched 35+ days": "Servers whose last patch Falcon confirmed was more than 35 days ago: they've missed "
                            "at least one monthly cycle.",
    "Not patched 90+ days": "Servers with no confirmed patch in 90+ days: three or more monthly cycles missed.",
    "Reboot pending": "Patched but waiting on a restart before the patch takes effect.",
    "Not restarted in 35+ days": "Servers not restarted in 35+ days. Windows cumulative updates need a restart, so long uptime "
                   "usually means patches installed but not applied.",
    "Out-of-support OS": "Servers on an operating system the vendor no longer patches.",
    "Days since last confirmed patch": "Servers by how long since Falcon last confirmed a patch installed.",
    "Patching by OS version": "Per OS version: how long since its servers were patched, how many have missed "
                              "a cycle, are waiting on a reboot or have no patch data (Falcon's patch status covers "
                              "Windows). The exact build per server is in the Servers table.",
    "Servers": "Every active server, worst-patched first. Sort or filter any column; Site and OU help find the "
               "owning team.",
    "Top missing fixes on servers": "The fixes that would close the most critical/high findings on servers, by "
                                    "how many servers each applies to.",
    "Applications on servers": "Critical/high findings on servers by product family, excluding the Windows OS "
                               "itself: what the applications and database teams own.",
    "Database and middleware servers": "Servers with open findings in a database or middleware product (SQL "
                                       "Server, PostgreSQL, MySQL, Oracle, Java, Tomcat, IIS/.NET).",
    "Disk 85%+ full": "Servers with a disk 85% or more used, per Falcon's latest system insights.",
    "Busy servers": "Highest average CPU or memory use, per Falcon's system insights.",
    "Domain controllers": "Every domain controller: the servers whose compromise is everyone's compromise.",
    "Servers with no sensor": "DCs and Windows servers with an enabled AD account that logged on in the last 60 "
                              "days, plus cloud instances, that have no Falcon sensor. Install one, or record why "
                              "not. Classified by collectors/falcon_hosts.py.",
}

SRV_BASE = ("assets a LEFT JOIN host_patch_status p ON p.aid = a.source_asset_id "
            "LEFT JOIN host_insights i ON i.aid = a.source_asset_id "
            "LEFT JOIN dash_asset_risk r ON r.source = 'falcon_spotlight' AND r.source_asset_id = a.source_asset_id "
            "LEFT JOIN asset_exposure xe ON xe.aid = a.source_asset_id")
SRV_EXP = exp_cols("coalesce(xe.tier, 'Internal')", "coalesce(xe.published, false)")
SRV_WHERE = ("a.source = 'falcon' AND NOT a.retired AND a.product_type IN ('server','domain_controller') "
             f"AND a.last_seen > now() - interval '7 days' AND a.site_label IN ($site) AND {SRV_EXP}")
DAYS_PATCHED = "floor(EXTRACT(EPOCH FROM now() - p.last_patch_confirmed) / 86400)::int"
# Drill-down (servers()). SRV_ANY drops the 7-day activity test because "What to fix" counts every
# non-retired server; the OS counts are active-only, so their focuses add it back.
SRV_ANY = ("a.source = 'falcon' AND NOT a.retired AND a.product_type IN ('server','domain_controller') "
           f"AND a.site_label IN ($site) AND {SRV_EXP}")
_OS = "a.last_seen > now() - interval '7 days' AND coalesce(a.os_version, '') = $KEY"
_SRV_FINDING = ("EXISTS (SELECT 1 FROM vuln_findings vf WHERE vf.source = 'falcon_spotlight' "
                "AND vf.source_asset_id = a.source_asset_id AND vf.state IN ('OPEN','REOPENED') "
                "AND vf.severity IN ('critical','high') AND %s)")
SRV_FOCUS = {
    "On this OS": _OS,
    "On this OS, not patched 35+ days": _OS + " AND p.last_patch_confirmed < now() - interval '35 days'",
    "On this OS, not patched 90+ days": _OS + " AND p.last_patch_confirmed < now() - interval '90 days'",
    "On this OS, reboot pending": _OS + " AND p.reboot_required",
    "On this OS, up 35+ days": _OS + " AND a.last_reboot < now() - interval '35 days'",
    "On this OS, no patch data": _OS + " AND p.last_patch_confirmed IS NULL",
    "Missing this fix": _SRV_FINDING % "vf.fix_title = $KEY",
    "Running this product": _SRV_FINDING % "vf.product_family = $KEY",
}
SRV_OS_DRILL = {"Servers": "On this OS", "Not patched 35+ d": "On this OS, not patched 35+ days",
                "90+ d": "On this OS, not patched 90+ days", "Reboot pending": "On this OS, reboot pending",
                "Not restarted 35+ d": "On this OS, up 35+ days", "No patch data": "On this OS, no patch data"}
DAYS_UP = "floor(EXTRACT(EPOCH FROM now() - a.last_reboot) / 86400)::int"
DB_FAMILIES = ("'Microsoft SQL & Data Platform', 'PostgreSQL', 'MySQL / MariaDB', 'Oracle Database', "
               "'Java Runtime (JRE/JDK)', 'Apache Tomcat', 'Microsoft .NET Core / ASP.NET', 'Java / Middleware - Log4j', "
               "'Apache HTTP Server', 'Microsoft Sharepoint'")


def servers():
    b = Builder()
    b.text("For the infrastructure, applications and database teams: which servers are behind on patching, "
           "waiting on a reboot, carrying the most risk, or running short of disk. Point-in-time (the time picker "
           f"doesn't apply). **Last patch confirmed** is Falcon's date for the most recent patch it saw installed "
           f"(the console's Exposure Management > Patches). {HOVER}\n\n{EXPOSURE_NOTE} It applies to every "
           "panel except **No sensor** (no Falcon host to classify).", h=4)

    b.row("Patching (days since Falcon confirmed a patch)", collapsed=True, note="For patch groups, deadlines "
          "and who is overdue, use **Server patch compliance**: this row is Falcon's own days-since-patch view. "
          "Monthly patching means anything past **35 days** has missed a cycle. **Reboot pending** = installed "
          "but not yet applied. Falcon's patch tracking starts 2 Sep 2025, so the longest figure (~400+ days) "
          "means nothing confirmed since then -- it may be longer.")
    days_bands = [{"color": "green", "value": None}, {"color": "orange", "value": 1}, {"color": "red", "value": 25}]
    b.stat("Servers seen this week", f"SELECT count(*) FROM {SRV_BASE} WHERE {SRV_WHERE}", thresholds=NEUTRAL)
    b.stat("Not patched 35+ days", f"SELECT count(*) FROM {SRV_BASE} WHERE {SRV_WHERE} "
           "AND p.last_patch_confirmed < now() - interval '35 days'", thresholds=days_bands)
    b.stat("Not patched 90+ days", f"SELECT count(*) FROM {SRV_BASE} WHERE {SRV_WHERE} "
           "AND p.last_patch_confirmed < now() - interval '90 days'", thresholds=BAD_UP)
    b.stat("Reboot pending", f"SELECT count(*) FROM {SRV_BASE} WHERE {SRV_WHERE} AND p.reboot_required",
           thresholds=BAD_UP)
    b.stat("Not restarted in 35+ days", f"SELECT count(*) FROM {SRV_BASE} WHERE {SRV_WHERE} "
           "AND a.last_reboot < now() - interval '35 days'", thresholds=days_bands)
    b.stat("Out-of-support OS", f"SELECT count(*) FROM {SRV_BASE} WHERE {SRV_WHERE} AND i.os_is_eol", thresholds=BAD_UP)
    b.bars("Days since last confirmed patch", f"""
        SELECT band AS "Last patched", count(*) AS "Servers" FROM (
          SELECT CASE WHEN p.last_patch_confirmed IS NULL THEN '6 never / unknown'
                      WHEN {DAYS_PATCHED} <= 7 THEN '1 within 7 days' WHEN {DAYS_PATCHED} <= 35 THEN '2 8-35 days'
                      WHEN {DAYS_PATCHED} <= 90 THEN '3 36-90 days' WHEN {DAYS_PATCHED} <= 180 THEN '4 91-180 days'
                      ELSE '5 over 180 days' END AS band
          FROM {SRV_BASE} WHERE {SRV_WHERE}) x
        GROUP BY band ORDER BY band""", w=8, h=8, thresholds=[{"color": "orange", "value": None}])
    by_os = b.table("Patching by OS version", f"""
        SELECT a.os_version AS "OS", count(*) AS "Servers",
               percentile_disc(0.5) WITHIN GROUP (ORDER BY {DAYS_PATCHED}) AS "Median days since patched",
               count(*) FILTER (WHERE p.last_patch_confirmed < now() - interval '35 days') AS "Not patched 35+ d",
               count(*) FILTER (WHERE p.last_patch_confirmed < now() - interval '90 days') AS "90+ d",
               count(*) FILTER (WHERE p.reboot_required) AS "Reboot pending",
               count(*) FILTER (WHERE a.last_reboot < now() - interval '35 days') AS "Not restarted 35+ d",
               count(*) FILTER (WHERE p.last_patch_confirmed IS NULL) AS "No patch data"
        FROM {SRV_BASE} WHERE {SRV_WHERE}
        GROUP BY 1 ORDER BY 2 DESC""", w=16, h=8, overrides=[bg("Median days since patched")])

    b.row("Servers", note="One row per active server. **Crit / High / Known exploited** = open weaknesses as at "
          "last night (known exploited = attackers are using it now: fix first). Use the column filters (funnel "
          "icon) to cut to one team's servers.")
    b.table("Servers", f"""
        SELECT a.hostname AS "Server", a.site_label AS "Site", a.os_version AS "OS", a.kernel_version AS "Build",
               {DAYS_PATCHED} AS "Days since patched", p.reboot_required AS "Reboot pending",
               p.pending_patches AS "Pending patches", {DAYS_UP} AS "Days since restart",
               r.open_critical AS "Crit", r.open_high AS "High", r.open_kev_count AS "Known exploited", {EXP_LABEL} AS "Exposure",
               i.disk_used_pct AS "Disk %", i.cpu_avg_pct AS "CPU avg %", i.mem_avg_pct AS "Mem avg %",
               CASE WHEN a.product_type = 'domain_controller' THEN 'Domain controller' ELSE i.form_factor END AS "Type",
               a.model AS "Model", a.ous[1] AS "AD location (OU)", a.last_login_user AS "Last login"
        FROM {SRV_BASE} WHERE {SRV_WHERE}
        ORDER BY p.last_patch_confirmed NULLS FIRST, r.open_kev_count DESC NULLS LAST LIMIT 1500""", h=14,
            overrides=[thresh_bg("Days since patched", [{"color": "transparent", "value": None},
                                                        {"color": "orange", "value": 36}, {"color": "red", "value": 91}]),
                       thresh_bg("Days since restart", [{"color": "transparent", "value": None},
                                             {"color": "orange", "value": 36}, {"color": "red", "value": 91}]),
                       thresh_bg("Known exploited", [{"color": "transparent", "value": None}, {"color": "red", "value": 1}]),
                       thresh_bg("Disk %", [{"color": "transparent", "value": None},
                                            {"color": "orange", "value": 85}, {"color": "red", "value": 95}]),
                       exp_cell()])

    b.row("What to fix", note="Where one change clears the most. Fix titles are Falcon's remediation text.")
    srv_findings = ("vuln_findings vf JOIN assets a ON a.source = 'falcon' AND a.source_asset_id = vf.source_asset_id "
                    "AND a.product_type IN ('server','domain_controller') AND NOT a.retired "
                    "WHERE vf.source = 'falcon_spotlight' AND vf.state IN ('OPEN','REOPENED') "
                    f"AND vf.severity IN ('critical','high') AND a.site_label IN ($site) AND {exp_aid('a.source_asset_id')}")
    srv_fixes = b.table("Top missing fixes on servers", f"""
        SELECT vf.fix_title AS "Fix", max(vf.product_family) AS "Product",
               count(DISTINCT vf.source_asset_id) AS "Servers", count(*) AS "Critical/high vulnerabilities",
               count(*) FILTER (WHERE vf.severity = 'critical') AS "Critical"
        FROM {srv_findings} AND vf.fix_title IS NOT NULL
        GROUP BY 1 ORDER BY 3 DESC, 4 DESC LIMIT 25""", w=12, h=10, overrides=[bg("Servers")])
    srv_apps = b.table("Applications on servers", f"""
        SELECT vf.product_family AS "Product", count(DISTINCT vf.source_asset_id) AS "Servers",
               count(*) FILTER (WHERE vf.severity = 'critical') AS "Critical", count(*) FILTER (WHERE vf.severity = 'high') AS "High"
        FROM {srv_findings} AND vf.product_family NOT LIKE 'Microsoft Windows OS%%'
        GROUP BY 1 ORDER BY 2 DESC LIMIT 25""".replace("%%", "%"), w=12, h=10, overrides=[bg("Servers")])
    b.table("Database and middleware servers", f"""
        SELECT x.hostname AS "Server", x.site_label AS "Site", x.products AS "Products with critical/high",
               x.crit AS "Critical", x.high AS "High",
               floor(EXTRACT(EPOCH FROM now() - p.last_patch_confirmed) / 86400)::int AS "Days since patched"
        FROM (SELECT a.source_asset_id, a.hostname, a.site_label, string_agg(DISTINCT vf.product_family, ', ') AS products,
                     count(*) FILTER (WHERE vf.severity = 'critical') AS crit, count(*) FILTER (WHERE vf.severity = 'high') AS high
              FROM {srv_findings} AND vf.product_family IN ({DB_FAMILIES})
              GROUP BY 1, 2, 3) x
        LEFT JOIN host_patch_status p ON p.aid = x.source_asset_id
        ORDER BY x.crit DESC, x.high DESC LIMIT 300""", h=9, overrides=[bg("Critical")])

    b.row("Servers behind a number", collapsed=True,
          note="Click a count in **Patching by OS version**, **Top missing fixes** "
          "or **Applications on servers** to list the servers it counts here, full screen. Esc goes back. "
          + EXPORT_HINT)
    drill = b.table("Servers behind a number", f"""
        SELECT a.hostname AS "Server", a.site_label AS "Site", a.os_version AS "OS",
               {DAYS_PATCHED} AS "Days since patched", p.reboot_required AS "Reboot pending",
               p.pending_patches AS "Pending patches", {DAYS_UP} AS "Days since restart",
               r.open_critical AS "Crit", r.open_high AS "High", r.open_kev_count AS "Known exploited", {EXP_LABEL} AS "Exposure",
               CASE WHEN a.product_type = 'domain_controller' THEN 'Domain controller' ELSE i.form_factor END AS "Type",
               a.last_seen::date AS "Last seen", a.ous[1] AS "AD location (OU)"
        FROM {SRV_BASE} WHERE {SRV_ANY} AND {focus_case(SRV_FOCUS)}
        ORDER BY r.open_kev_count DESC NULLS LAST, r.open_critical DESC NULLS LAST, p.last_patch_confirmed NULLS FIRST
        LIMIT 3000""", h=12,
            overrides=[thresh_bg("Days since patched", [{"color": "transparent", "value": None},
                                                        {"color": "orange", "value": 36}, {"color": "red", "value": 91}]),
                       thresh_bg("Known exploited", [{"color": "transparent", "value": None}, {"color": "red", "value": 1}])])
    drill["title"] = "Servers behind a number: ${focus} ${dkey}"
    drill["description"] = ("The servers counted in the cell you clicked. Opened directly it's empty: click a "
                            "count above. " + EXPORT_HINT)
    drill_links(by_os, "secops-servers", drill["id"], SRV_OS_DRILL, {"dkey": fld("OS")}, noun="these servers")
    drill_links(srv_fixes, "secops-servers", drill["id"], {c: "Missing this fix" for c in
                ("Servers", "Critical/high vulnerabilities", "Critical")}, {"dkey": fld("Fix")}, noun="these servers")
    drill_links(srv_apps, "secops-servers", drill["id"], {c: "Running this product" for c in
                ("Servers", "Critical", "High")}, {"dkey": fld("Product")}, noun="these servers")

    b.row("Capacity and health", collapsed=True,
          note="From Falcon's system insights (refreshed nightly): disk is the fullest "
          "reported volume, CPU and memory are Falcon's recent averages.")
    b.table("Disk 85%+ full", f"""
        SELECT a.hostname AS "Server", a.site_label AS "Site", i.disk_used_pct AS "Disk %",
               i.disk_free_gb AS "Free GB", i.disk_total_gb AS "Total GB"
        FROM {SRV_BASE} WHERE {SRV_WHERE} AND i.disk_used_pct >= 85 ORDER BY i.disk_used_pct DESC LIMIT 200""",
            w=11, h=9, overrides=[thresh_bg("Disk %", [{"color": "transparent", "value": None},
                                                       {"color": "orange", "value": 85}, {"color": "red", "value": 95}])])
    b.table("Busy servers", f"""
        SELECT a.hostname AS "Server", a.site_label AS "Site", i.cpu_avg_pct AS "CPU avg %", i.cpu_max_pct AS "CPU max %",
               i.mem_avg_pct AS "Mem avg %", round(i.mem_total_mb / 1024)::int AS "RAM GB"
        FROM {SRV_BASE} WHERE {SRV_WHERE} AND (i.cpu_avg_pct >= 70 OR i.mem_avg_pct >= 90)
        ORDER BY greatest(i.cpu_avg_pct, i.mem_avg_pct) DESC LIMIT 200""", w=13, h=9,
            overrides=[thresh_bg("CPU avg %", [{"color": "transparent", "value": None},
                                               {"color": "orange", "value": 70}, {"color": "red", "value": 90}]),
                       thresh_bg("Mem avg %", [{"color": "transparent", "value": None},
                                               {"color": "orange", "value": 90}, {"color": "red", "value": 95}])])

    b.row("Domain controllers", collapsed=True)
    b.table("Domain controllers", f"""
        SELECT a.hostname AS "Domain controller", a.site_label AS "Site", a.os_version AS "OS", a.kernel_version AS "Build",
               {DAYS_PATCHED} AS "Days since patched", p.reboot_required AS "Reboot pending", {DAYS_UP} AS "Days since restart",
               r.open_critical AS "Crit", r.open_high AS "High", r.open_kev_count AS "Known exploited", i.os_is_eol AS "Out-of-support OS"
        FROM {SRV_BASE} WHERE {SRV_WHERE} AND a.product_type = 'domain_controller'
        ORDER BY i.os_is_eol DESC NULLS LAST, p.last_patch_confirmed NULLS FIRST""", h=10,
            overrides=[thresh_bg("Days since patched", [{"color": "transparent", "value": None},
                                                        {"color": "orange", "value": 36}, {"color": "red", "value": 91}]),
                       thresh_bg("Known exploited", [{"color": "transparent", "value": None}, {"color": "red", "value": 1}])])

    b.row("No sensor", collapsed=True,
          note="Machines Falcon Discover found that are confirmed real and in use but have no sensor: "
          "not patch-tracked, not scanned, not protected, so they're in none of the panels above. Network-only "
          "devices (unconfirmed) are on the Endpoint dashboard.")
    b.table("Servers with no sensor", f"""
        SELECT COALESCE(hostname, '(no hostname)') AS "Name", {dc.sql_case()} AS "Kind", site_label AS "Site",
               os_version AS "OS", last_seen::date AS "Last AD logon", ad_created::date AS "AD account created",
               array_to_string(ips, ', ') AS "IPs", description AS "AD description", ous[1] AS "AD location (OU)"
        FROM assets WHERE source = 'falcon_unmanaged' AND NOT retired AND site_label IN ($site)
          AND discovery_class IN ('domain_controller_no_sensor', 'server_no_sensor', 'cloud_no_sensor')
        ORDER BY CASE discovery_class WHEN 'domain_controller_no_sensor' THEN 1 WHEN 'server_no_sensor' THEN 2
                                      ELSE 3 END, site_label, hostname""", h=10)
    return dashboard("secops-servers", "Servers", "Server patching, reboots, risk, applications and capacity for the "
                     "infrastructure, applications and database teams.", b, help=SERVERS_HELP,
                     extra_vars=[EXPOSURE_VAR, textbox_var("dkey", "Key"), textbox_var("focus", "Showing", "All")])


# =====================================================================
#  7. Impact (programme impact since Day 0)
# =====================================================================
COHORT_COLS = {"14 days %": "closed_14", "30 days %": "closed_30", "60 days %": "closed_60"}
# targets live in impact_spec.COHORT_TARGETS (shared with the monthly impact report)
COHORT_LEGEND = ("Colours are the target for each window: " + "; ".join(
    f"{col.replace(' %', '')} green from {impact_spec.COHORT_TARGETS[k][1]:g}%, amber from "
    f"{impact_spec.COHORT_TARGETS[k][0]:g}%" for col, k in COHORT_COLS.items())
    + ". Below that is red. Fixed in 7 days and fixed so far aren't coloured.")
IMPACT_HELP = {
    "Scorecard: Day 0 vs now": "Each measure on the first day on record (Day 0) and on the latest night, for the "
                               "selected sites (TEST left out). A measure added later is compared from its own "
                               "first day, shown as (from DD Mon). Rates are worked out from the summed counts. "
                               "Better/worse follows the direction that's good for that measure.",
    "Actions logged": "Everything in the action log: findings this programme surfaced that led to (or need) action.",
    "Remediated": "Marked Done with a closed date and a ticket ref or evidence note. Done without them is counted "
                  "separately as 'Done, no evidence'.",
    "Done, no evidence": "Marked Done but with no closed date, or no ticket ref or evidence note -- not counted as "
                         "remediated until one is added.",
    "Risk accepted": "Accepted risk is not remediation: the exposure remains. Includes acceptances past their review "
                     "date or missing an approver or review date (shown separately in the Outcome column).",
    "Open": "Action log entries still Open or In progress.",
    "Days since Day 0": "How long the impact measures have been recorded.",
    "Servers patched within 35 days": "Share of active servers whose last confirmed patch is within 35 days.",
    "Devices with a known-exploited vulnerability": "Share of active devices with at least one open CISA KEV finding.",
    "Open critical / high past fix deadline": "Share of open critical and of open high findings past their fix deadline (SLA).",
    "Enabled accounts that are stale": "Share of enabled accounts Falcon Identity flags stale.",
    "Attack surface": "Internet-facing published services, those open to any source, unused VIPs and exposed hosts "
                      "with a KEV finding, per night. Same counts as the Attack surface dashboard; the days before "
                      "the nightly count began are rebuilt from first / last seen.",
    "Backlogs": "Counts that should fall: servers not patched in 90+ days, identity detections awaiting triage, "
                "confirmed external risks, machines missing a sensor.",
    "How fast each Patch Tuesday gets fixed": "Each month's Microsoft findings that appeared in the week after Patch Tuesday on hosts "
                             "already being assessed, and the share fixed within 7 / 14 / 30 / 60 days (blank until "
                             "that many days have passed). The comparable, month-on-month measure of time to patch. " + COHORT_LEGEND,
    "Vulnerabilities open at 60 days": "In the latest cohort that is 60+ days old: its findings not fixed within 60 days "
                                "(expired ones left out, as in the percentages).",
    "Devices with vulnerabilities open at 60 days": "Hosts with at least one of those findings.",
    "Hosts holding 80% of them": "The fewest hosts that together hold 80% of the findings open at 60 days. Small "
                                 "compared with the hosts count = a few problem machines; close to it = spread wide.",
    "Still open now": "Of the findings open at 60 days, how many are still open today.",
    "Stuck by check-in and type": "Where the tail sits. Hosts silent for weeks or gone from Falcon can't patch until "
                                  "they're back (or retired); hosts seen this week are patchable now.",
    "Stuck by site": "Per site: hosts in the cohort, how many still had findings open at day 60, and the site's "
                     "60-day fix rate against the same target as the cohort table.",
    "Stuck servers by team": "Servers and DCs with findings from the cohort still open at day 60, by their team in "
                             "LogicMonitor (matched by short hostname, so silent servers keep their team). A server "
                             "with two teams counts in both, so rows can add up to more than the total. "
                             "**(no team)** = no team set in LogicMonitor, or not in it at all. Workstations aren't "
                             "included (they have no team), nor are hosts gone from Falcon entirely (their type is unknown).",
    "Stuck hosts": "Hosts with findings from the cohort still open at day 60, most first. Team is shown for servers "
                   "only (from LogicMonitor). Last patch confirmed is Falcon's installed-patches date.",
    "Action log": "From the Impact action log workbook on SharePoint (Metrics > Impact), loaded nightly.",
}
IMP_SITES = "site_label IN ($site) AND site_label <> ALL(ARRAY[" + ", ".join(f"'{x}'" for x in impact_spec.EXCLUDE_SITES) + "])"
# the stuck-after-60-days panels show the latest cohort that has reached 60 days
STUCK_COHORT = "(SELECT max(cohort) FROM patch_cohort_metrics WHERE closed_60 IS NOT NULL)"
STUCK = (f"patch_cohort_stuck s LEFT JOIN assets a ON a.source = 'falcon' AND a.source_asset_id = s.source_asset_id "
         f"WHERE s.cohort = {STUCK_COHORT} AND " + IMP_SITES.replace("site_label", "s.site_label"))
STUCK_CHECKIN = ("CASE WHEN a.source_asset_id IS NULL OR a.retired THEN 'Gone from Falcon' "
                 "WHEN a.last_seen >= now() - interval '7 days' THEN 'Seen in last 7 days' "
                 "WHEN a.last_seen >= now() - interval '30 days' THEN 'Silent 7-30 days' ELSE 'Silent 30+ days' END")
# a server's teams from LogicMonitor, matched by short hostname like server_patch_compliance, but without that view's
# seen-in-7-days filter: a silent server still belongs to a team
STUCK_TEAMS = ("LEFT JOIN LATERAL (SELECT array_agg(DISTINCT trim(t) ORDER BY trim(t)) AS teams FROM lm_devices l "
               "CROSS JOIN LATERAL unnest(string_to_array(l.team, ',')) t WHERE NOT l.retired AND trim(t) <> '' "
               "AND l.host_key = lower(split_part(a.hostname, '.', 1))) lt ON true")
STUCK_SERVER = "a.product_type IN ('server', 'domain_controller')"
STUCK_TYPE = "CASE a.product_type WHEN 'domain_controller' THEN 'DC' ELSE initcap(coalesce(a.product_type, 'unknown')) END"


def _impact_rate(num, den, label):
    return (f"""SELECT snapshot_date::timestamp AS time,
               round(100.0 * sum(value) FILTER (WHERE metric = '{num}')
                     / NULLIF(sum(value) FILTER (WHERE metric = '{den}'), 0), 1) AS "{label}"
        FROM daily_impact_metrics WHERE {IMP_SITES} AND {rng_d('snapshot_date')} GROUP BY 1 ORDER BY 1""")


def impact():
    b = Builder()
    b.text("What has changed since this programme started measuring (**Day 0**, the first day on record): "
           "the scorecard, month-by-month Patch Tuesday remediation, and the log of what was found and done. "
           f"Region figures leave out TEST. {HOVER}", h=2)
    vals = ", ".join(f"({i}, '{label}', '{num}', {('NULL' if den is None else repr(den))}, '{good}')"
                     for i, (_, label, num, den, good) in enumerate(impact_spec.SCORECARD))
    scorecard = f"""
        WITH d AS (SELECT min(snapshot_date) AS d0, max(snapshot_date) AS d1 FROM daily_impact_metrics),
        f AS (SELECT metric, min(snapshot_date) AS f0 FROM daily_impact_metrics WHERE {IMP_SITES} GROUP BY metric),
        m AS (SELECT metric, max(f.f0) AS f0, sum(value) FILTER (WHERE snapshot_date = f.f0) AS b,
                     sum(value) FILTER (WHERE snapshot_date = d.d1) AS c
              FROM daily_impact_metrics JOIN f USING (metric), d
              WHERE {IMP_SITES} AND (snapshot_date = f.f0 OR snapshot_date = d.d1) GROUP BY metric),
        s(ord, label, num, den, good) AS (VALUES {vals}),
        v AS (SELECT s.ord, s.label, s.good, s.den IS NOT NULL AS rate,
                     CASE WHEN n.f0 > (SELECT d0 FROM d) THEN n.f0 END AS since,
                     CASE WHEN s.den IS NULL THEN n.b ELSE round(100.0 * n.b / NULLIF(dd.b, 0), 1) END AS b,
                     CASE WHEN s.den IS NULL THEN n.c ELSE round(100.0 * n.c / NULLIF(dd.c, 0), 1) END AS c
              FROM s LEFT JOIN m n ON n.metric = s.num LEFT JOIN m dd ON dd.metric = s.den)
        SELECT label AS "Measure",
               CASE WHEN rate THEN b || '%' ELSE to_char(b, 'FM999,999,999') END
                   || coalesce(' (from ' || to_char(since, 'DD Mon') || ')', '') AS "Day 0",
               CASE WHEN rate THEN c || '%' ELSE to_char(c, 'FM999,999,999') END AS "Now",
               CASE WHEN c = b THEN 'no change'
                    ELSE (CASE WHEN c > b THEN '+' ELSE '' END) ||
                         CASE WHEN rate THEN round(c - b, 1) || ' pts' ELSE to_char(c - b, 'FM999,999,999') END END AS "Change",
               CASE WHEN c = b OR c IS NULL OR b IS NULL THEN 'Same'
                    WHEN (c > b) = (good = 'up') THEN 'Better' ELSE 'Worse' END AS "Direction"
        FROM v ORDER BY ord"""

    b.row("Headline")
    outcome = f"SELECT count(*) FROM impact_actions WHERE ({impact_spec.OUTCOME_SQL}) IN "
    attention = [{"color": "text", "value": None}, {"color": "orange", "value": 1}]
    b.stat("Actions logged", "SELECT count(*) FROM impact_actions", thresholds=NEUTRAL, w=4)
    b.stat("Remediated", outcome + "('remediated')", w=4, color="green")
    b.stat("Done, no evidence", outcome + "('done_unverified')", w=4, thresholds=attention)
    b.stat("Risk accepted", outcome + "('accepted', 'accepted_review')", w=4, thresholds=NEUTRAL)
    b.stat("Open", outcome + "('open')", w=4, thresholds=attention)
    b.stat("Days since Day 0", "SELECT current_date - min(snapshot_date) FROM daily_impact_metrics", w=4,
           thresholds=NEUTRAL)
    b.table("Scorecard: Day 0 vs now", scorecard, w=24, h=14, overrides=[{
        "matcher": {"id": "byName", "options": "Direction"},
        "properties": [{"id": "custom.cellOptions", "value": {"type": "color-background"}},
                       {"id": "mappings", "value": [{"type": "value", "options": {
                           "Better": {"color": "green", "index": 0}, "Worse": {"color": "red", "index": 1},
                           "Same": {"color": "transparent", "index": 2}}}]}]}])

    b.row("Trends", note="Rates from the nightly impact snapshot. A rate can rise just because coverage grew -- "
          "read with the scorecard and the cohorts.")
    b.ts("Servers patched within 35 days", _impact_rate("servers_patched_35d", "servers_active", "Patched within 35 days"),
         w=12, unit="percent", minmax=(0, 100), colors={"Patched within 35 days": "green"})
    b.ts("Devices with a known-exploited vulnerability",
         _impact_rate("hosts_with_kev", "hosts_active", "Devices with known exploited"), w=12, unit="percent", minmax=(0, 100),
         colors={"Devices with known exploited": "red"})
    b.ts("Open critical / high past fix deadline", f"""
        SELECT snapshot_date::timestamp AS time,
               round(100.0 * sum(value) FILTER (WHERE metric = 'crit_past_sla') / NULLIF(sum(value) FILTER (WHERE metric = 'crit_open'), 0), 1) AS "Critical",
               round(100.0 * sum(value) FILTER (WHERE metric = 'high_past_sla') / NULLIF(sum(value) FILTER (WHERE metric = 'high_open'), 0), 1) AS "High"
        FROM daily_impact_metrics WHERE {IMP_SITES} AND {rng_d('snapshot_date')} GROUP BY 1 ORDER BY 1""",
         w=12, unit="percent", minmax=(0, 100), colors={"Critical": "red", "High": "orange"})
    b.ts("Enabled accounts that are stale", _impact_rate("stale_accounts", "enabled_accounts", "Stale"), w=12,
         unit="percent", minmax=(0, 100), colors={"Stale": "orange"})
    b.ts("Backlogs", f"""
        SELECT snapshot_date::timestamp AS time,
               sum(value) FILTER (WHERE metric = 'servers_unpatched_90d') AS "Servers not patched 90+ days",
               sum(value) FILTER (WHERE metric = 'identity_triage') AS "Identity detections to triage",
               sum(value) FILTER (WHERE metric = 'ext_confirmed_open') AS "Confirmed external risks",
               sum(value) FILTER (WHERE metric = 'missing_sensors') AS "Machines missing a sensor"
        FROM daily_impact_metrics WHERE {IMP_SITES} AND {rng_d('snapshot_date')} GROUP BY 1 ORDER BY 1""", w=12)
    b.ts("Attack surface", f"""
        SELECT snapshot_date::timestamp AS time,
               sum(value) FILTER (WHERE metric = 'pub_internet') AS "Internet-facing published services",
               sum(value) FILTER (WHERE metric = 'pub_unrestricted') AS "...open to anyone",
               sum(value) FILTER (WHERE metric = 'pub_unused') AS "Unused published addresses (VIPs)",
               sum(value) FILTER (WHERE metric = 'exposed_hosts_kev') AS "Exposed hosts with known exploited"
        FROM daily_impact_metrics WHERE {IMP_SITES} AND {rng_d('snapshot_date')} GROUP BY 1 ORDER BY 1""", w=12,
         colors={"...open to anyone": "red", "Exposed hosts with known exploited": "dark-red", "Unused published addresses (VIPs)": "dark-yellow",
                 "Internet-facing published services": "blue"})

    b.row("How fast each Patch Tuesday gets fixed", note="Time to patch, month by month: each cohort is fixed when it starts, so "
          "coverage growth can't move it. The first week after release is still collecting (hosts are rescanned).")
    b.table("How fast each Patch Tuesday gets fixed", f"""
        SELECT cohort AS "Patch Tuesday", sum(findings) AS "Vulnerabilities", sum(hosts) AS "Hosts",
               round(100.0 * sum(closed_7) / NULLIF(sum(findings) - sum(expired), 0), 1) AS "Fixed in 7 days %",
               round(100.0 * sum(closed_14) / NULLIF(sum(findings) - sum(expired), 0), 1) AS "14 days %",
               round(100.0 * sum(closed_30) / NULLIF(sum(findings) - sum(expired), 0), 1) AS "30 days %",
               round(100.0 * sum(closed_60) / NULLIF(sum(findings) - sum(expired), 0), 1) AS "60 days %",
               round(100.0 * sum(closed_now) / NULLIF(sum(findings) - sum(expired), 0), 1) AS "Fixed so far %",
               max(days_elapsed) AS "Days since"
        FROM patch_cohort_metrics WHERE {IMP_SITES} GROUP BY 1 ORDER BY 1 DESC""", h=7,
            overrides=[cohort_bg(c, k) for c, k in COHORT_COLS.items()])

    b.row("Stuck after 60 days", note="The latest cohort that has reached 60 days: the findings still open at day "
          "60, by host. Is the tail a few problem machines, or spread across the fleet?")
    b.stat("Vulnerabilities open at 60 days", f"SELECT coalesce(sum(s.open_at_60), 0) FROM {STUCK}", w=6,
           thresholds=NEUTRAL)
    b.stat("Devices with vulnerabilities open at 60 days", f"SELECT count(*) FROM {STUCK}", w=6, thresholds=NEUTRAL)
    b.stat("Hosts holding 80% of them", f"""
        SELECT count(*) FROM (SELECT s.open_at_60, sum(s.open_at_60) OVER (ORDER BY s.open_at_60 DESC, s.source_asset_id) AS cum,
                                     sum(s.open_at_60) OVER () AS tot FROM {STUCK}) r
        WHERE cum - open_at_60 < 0.8 * tot""", w=6, thresholds=NEUTRAL)
    b.stat("Still open now", f"SELECT coalesce(sum(s.open_now), 0) FROM {STUCK}", w=6, thresholds=NEUTRAL)
    b.table("Stuck by check-in and type", f"""
        SELECT {STUCK_CHECKIN} AS "Check-in", {STUCK_TYPE} AS "Type", count(*) AS "Hosts",
               sum(s.open_at_60) AS "Open at 60 days",
               round(100.0 * sum(s.open_at_60) / NULLIF(sum(sum(s.open_at_60)) OVER (), 0), 1) AS "% of stuck",
               sum(s.open_now) AS "Still open now"
        FROM {STUCK} GROUP BY 1, 2 ORDER BY 4 DESC""", w=12, h=8)
    b.table("Stuck by site", f"""
        SELECT m.site_label AS "Site", m.hosts AS "Hosts in the group", coalesce(x.hosts, 0) AS "Hosts stuck",
               coalesce(x.open60, 0) AS "Open at 60 days",
               round(100.0 * m.closed_60 / NULLIF(m.findings - m.expired, 0), 1) AS "60 days %",
               coalesce(x.opennow, 0) AS "Still open now"
        FROM patch_cohort_metrics m
        LEFT JOIN (SELECT s.site_label, count(*) AS hosts, sum(s.open_at_60) AS open60, sum(s.open_now) AS opennow
                   FROM {STUCK} GROUP BY 1) x ON x.site_label = m.site_label
        WHERE m.cohort = {STUCK_COHORT} AND {IMP_SITES.replace("site_label", "m.site_label")}
        ORDER BY 4 DESC""", w=12, h=8, overrides=[cohort_bg("60 days %", "closed_60")])
    b.table("Stuck servers by team", f"""
        SELECT tm AS "Team", count(*) AS "Servers stuck", sum(s.open_at_60) AS "Open at 60 days",
               sum(s.open_now) AS "Still open now",
               count(*) FILTER (WHERE NOT a.retired AND a.last_seen >= now() - interval '7 days') AS "Seen in last 7 days",
               count(*) FILTER (WHERE a.last_seen < now() - interval '7 days' OR a.retired) AS "Silent or retired",
               max(s.open_at_60) AS "Most on one server"
        FROM {STUCK.replace(" WHERE ", " " + STUCK_TEAMS + " CROSS JOIN LATERAL unnest(coalesce(lt.teams, ARRAY['(no team)'])) tm WHERE ", 1)}
          AND {STUCK_SERVER}
        GROUP BY 1 ORDER BY 3 DESC""", h=8)
    b.table("Stuck hosts", f"""
        SELECT s.cohort AS "Patch Tuesday", coalesce(a.hostname, s.source_asset_id) AS "Host", s.site_label AS "Site",
               {STUCK_TYPE} AS "Type", CASE WHEN {STUCK_SERVER} THEN coalesce(array_to_string(lt.teams, ', '),
               '(no team)') END AS "Team", a.os_version AS "OS", {STUCK_CHECKIN} AS "Check-in", a.last_seen AS "Last seen",
               s.open_at_60 AS "Open at 60 days", s.open_now AS "Still open now", s.findings AS "Vulnerabilities in the group",
               p.last_patch_confirmed AS "Last patch confirmed"
        FROM {STUCK.replace(" WHERE ", " LEFT JOIN host_patch_status p ON p.aid = s.source_asset_id "
                            + STUCK_TEAMS + " WHERE ", 1)}
        ORDER BY s.open_at_60 DESC, 2 LIMIT 500""", h=10)

    b.row("Action log")
    order = " ".join(f"WHEN '{k}' THEN {i}" for i, (k, _, _) in enumerate(impact_spec.OUTCOMES))
    colour = {"open": "red", "warn": "orange", "neutral": "blue", "good": "green"}
    b.table("Action log", f"""
        SELECT found AS "Found", what AS "What was found", source AS "How", site_label AS "Site", severity AS "Severity",
               action AS "Action", owner_team AS "Owner", status AS "Status", outcome AS "Outcome",
               closed AS "Closed", ticket_ref AS "Ticket", review_date AS "Review date"
        FROM (SELECT *, {impact_spec.OUTCOME_SQL} AS outcome FROM impact_actions) a
        ORDER BY CASE outcome {order} END, found DESC NULLS LAST""", h=12,
            overrides=[{"matcher": {"id": "byName", "options": "Outcome"},
                        "properties": [{"id": "custom.cellOptions", "value": {"type": "color-text"}},
                                       {"id": "mappings", "value": [{"type": "value", "options": {
                                           k: {"text": label, "color": colour[role], "index": i}
                                           for i, (k, label, role) in enumerate(impact_spec.OUTCOMES)}}]}]},
                       sev_cell()])
    return dashboard("secops-impact", "Programme impact", "What this programme found and what changed since Day 0: "
                     "scorecard, Patch Tuesday remediation cohorts and the action log.", b, help=IMPACT_HELP,
                     time_from="now-90d")


# =====================================================================
#  8. Server patch compliance (against the SCCM schedule, per team)
# =====================================================================
PC_HELP = {
    "Servers": "Active servers and domain controllers (Falcon sensor seen in 7 days) for the selected sites and teams.",
    "On track": "Servers judged on track out of those that can be judged: patched since their group's current "
                "window opened (deadline passed, no reboot pending), or, with no current window, patched within "
                "35 days. Servers still inside their window, and servers with no patch data, aren't judged.",
    "Overdue: past deadline": "In an SCCM patch group whose deadline has passed, and Falcon hasn't confirmed a "
                              "patch since the window opened.",
    "Behind: 35+ days": "No current window to judge against (no patch group, not in LogicMonitor, window not "
                        "started yet, or a stale deployment) and no confirmed patch in 35+ days: a missed monthly "
                        "cycle.",
    "Reboot pending after deadline": "Patched since the window opened but still waiting on a restart after the "
                                     "deadline, so the patch isn't in effect.",
    "No patch group": "Monitored in LogicMonitor but in no SCCM update group (tagged Patch-None in Falcon). Either "
                      "patched some other way or not at all -- worth confirming which.",
    "Not in LogicMonitor": "Servers with a Falcon sensor that LogicMonitor doesn't know, so there's no schedule or "
                           "team for them.",
    "Status": "Every server in scope by status (the rule is in the panel descriptions and the ops guide).",
    "By team": "One row per team (from LogicMonitor). A server managed by several teams counts under each. "
               "On track % = on track / judged, shown with the base.",
    "By patch group": "Each SCCM group's current deployment: the most common window start and state among its "
                      "servers, the latest deadline (one tier/group can span several SCCM collections), and how "
                      "many of its servers Falcon has confirmed patched since their window opened.",
    "Overdue servers": "Past their group's deadline and not confirmed patched since the window opened, most exposed "
                       "first (known-exploited, then critical vulnerabilities).",
    "Behind with no current window": "No patch in 35+ days and no current window to judge against, longest first. "
                                     "Mostly servers in no patch group.",
    "Top missing fixes on servers not on track": "Falcon's fixes for open critical/high findings on overdue or behind "
                                                 "servers: one change that clears the most.",
    "Schedule problems": "Schedules that can't be judged properly: deployments that started 45+ days ago (not this "
                         "month's), groups with no dates, and servers in an SCCM group that have no Falcon sensor.",
    "All servers": "Every server in scope with its schedule and status. Use the column filters to cut further.",
    "Servers behind a number": "The servers counted in a cell you clicked in 'By patch group' or 'By team' "
                               "(numbers there are links). Press Esc to go back. Opened directly, it lists every "
                               "server in scope.",
}
# Drill-down: a click on a count in "By patch group" / "By team" reopens this dashboard with the hidden
# variables pgroup (patch group, '' = any) and focus (which count) set, showing the drill panel full screen.
# Each focus is the same condition the clicked column counts.
PC_FOCUS = {
    "All": "true",
    "Overdue": "c.status = 'Overdue: past deadline'",
    "Patched this window": "c.last_patch_confirmed >= c.window_start",
    "Reboot pending (any)": "c.status LIKE 'Patched, reboot pending%'",
    "Reboot pending after deadline": "c.status = 'Patched, reboot pending'",
    "Behind 35+ days": "c.status = 'Behind: 35+ days'",
    "In window now": "c.schedule_state = 'In window'",
    "No patch group": "c.schedule_state = 'No patch group'",
    "With KEV": "r.open_kev_count > 0",
    "Off track": "st.judged AND NOT st.on_track",
}
PC_GROUP_DRILL = {"Servers": "All", "Patched": "Patched this window", "Reboot": "Reboot pending (any)",
                  "Overdue": "Overdue"}
PC_TEAM_DRILL = {"Servers": "All", "Overdue": "Overdue", "Behind 35+ d": "Behind 35+ days",
                 "Reboot pending": "Reboot pending after deadline", "In window now": "In window now",
                 "No patch group": "No patch group", "Servers with known exploited": "With KEV",
                 "Critical on off-track servers": "Off track"}
# same filter as "Top missing fixes on servers not on track" (crit/high, open, Falcon)
PC_FOCUS["Missing this fix, not on track"] = (
    "st.judged AND NOT st.on_track AND EXISTS (SELECT 1 FROM vuln_findings vf WHERE vf.source = 'falcon_spotlight' "
    "AND vf.source_asset_id = c.aid AND vf.state IN ('OPEN','REOPENED') AND vf.severity IN ('critical','high') "
    "AND vf.fix_title = ${pfix:sqlstring})")
PC_FIX_DRILL = {"Servers": "Missing this fix, not on track", "Critical/high vulnerabilities": "Missing this fix, not on track",
                "Critical": "Missing this fix, not on track"}
PC_UID = "secops-patch-compliance"
PC_BASE = ("server_patch_compliance c JOIN server_patch_compliance_status st USING (status) "
           "LEFT JOIN dash_asset_risk r ON r.source = 'falcon_spotlight' AND r.source_asset_id = c.aid "
           "LEFT JOIN asset_exposure xe ON xe.aid = c.aid")
PC_TEAM = "EXISTS (SELECT 1 FROM unnest(string_to_array(c.team, ',')) t WHERE trim(t) IN ($team))"
PC_EXP = exp_cols("coalesce(xe.tier, 'Internal')", "coalesce(xe.published, false)")
PC_WHERE = f"c.site_label IN ($site) AND {PC_TEAM} AND {PC_EXP}"
PC_STATUS_COLORS = {"Overdue: past deadline": "red", "Behind: 35+ days": "orange", "Patched, reboot pending": "orange",
                    "Patched, reboot pending (in window)": "blue", "Not patched yet (in window)": "blue",
                    "No patch data": "text", "Patched this cycle": "green", "Patched within 35 days": "green"}
PC_DAYS = [{"color": "transparent", "value": None}, {"color": "orange", "value": 36}, {"color": "red", "value": 91}]


def status_cell(col="Status"):
    return {"matcher": {"id": "byName", "options": col},
            "properties": [{"id": "custom.cellOptions", "value": {"type": "color-text"}},
                           {"id": "mappings", "value": [{"type": "value", "options": {
                               k: {"color": v, "index": i} for i, (k, v) in enumerate(PC_STATUS_COLORS.items())}}]}]}


def patch_compliance():
    b = Builder()
    b.text("Are servers patched in line with their SCCM patch schedule? For system owners, per team. The schedule "
           "(patch group, window, deadline) and team come from **LogicMonitor**; whether a server has patched comes "
           "from **Falcon** (last patch confirmed). A server is **on track** if Falcon confirmed a patch after its "
           "group's current window opened, or, where there's no current window, within 35 days. Point-in-time (the "
           f"time picker doesn't apply). {HOVER}\n\n{EXPOSURE_NOTE} Servers with no Falcon sensor (listed under "
           "Schedule problems) aren't classified, so they only show under All.", h=5)

    b.row("Where things stand", note="**Assumed** thresholds, no agreed policy yet: 35 days = one monthly cycle; a "
          "window that opened 45+ days ago is a stale deployment, judged on the 35-day rule instead.")
    b.stat("Servers", f"SELECT count(*) FROM {PC_BASE} WHERE {PC_WHERE}", thresholds=NEUTRAL)
    b.stat("On track", f"""SELECT count(*) FILTER (WHERE st.on_track) || ' / ' || count(*) FILTER (WHERE st.judged)
           FROM {PC_BASE} WHERE {PC_WHERE}""", thresholds=NEUTRAL)
    b.stat("Overdue: past deadline", f"SELECT count(*) FROM {PC_BASE} WHERE {PC_WHERE} "
           "AND c.status = 'Overdue: past deadline'", thresholds=BAD_UP)
    b.stat("Behind: 35+ days", f"SELECT count(*) FROM {PC_BASE} WHERE {PC_WHERE} AND c.status = 'Behind: 35+ days'",
           thresholds=BAD_UP)
    b.stat("Reboot pending after deadline", f"SELECT count(*) FROM {PC_BASE} WHERE {PC_WHERE} "
           "AND c.status = 'Patched, reboot pending'", thresholds=BAD_UP)
    b.stat("No patch group", f"SELECT count(*) FROM {PC_BASE} WHERE {PC_WHERE} AND c.schedule_state = 'No patch group'",
           thresholds=NEUTRAL)
    b.stat("Not in LogicMonitor", f"SELECT count(*) FROM {PC_BASE} WHERE {PC_WHERE} "
           "AND c.schedule_state = 'Not in LogicMonitor'", w=4, h=8, thresholds=NEUTRAL)
    b.bars("Status", f"""
        SELECT c.status AS "Status", count(*) AS "Servers" FROM {PC_BASE} WHERE {PC_WHERE}
        GROUP BY c.status, st.sort_order ORDER BY st.sort_order""", w=6, h=8, thresholds=[{"color": "orange", "value": None}])
    by_group = b.table("By patch group", f"""
        SELECT c.schedule AS "Patch group",
               to_char(mode() WITHIN GROUP (ORDER BY c.window_start), 'YYYY-MM-DD') AS "Opens",
               to_char(max(c.deadline) FILTER (WHERE c.schedule_state <> 'Stale deployment'), 'YYYY-MM-DD') AS "Deadline",
               mode() WITHIN GROUP (ORDER BY c.schedule_state) AS "State", count(*) AS "Servers",
               count(*) FILTER (WHERE c.last_patch_confirmed >= c.window_start) AS "Patched",
               count(*) FILTER (WHERE c.status LIKE 'Patched, reboot pending%%') AS "Reboot",
               count(*) FILTER (WHERE c.status = 'Overdue: past deadline') AS "Overdue",
               round(100.0 * count(*) FILTER (WHERE c.last_patch_confirmed >= c.window_start) / count(*))::int
                 AS "Patched %%",
               percentile_disc(0.5) WITHIN GROUP (ORDER BY c.days_since_patched) AS "Median days"
        FROM {PC_BASE} WHERE {PC_WHERE} AND c.patch_group IS NOT NULL
        GROUP BY c.schedule ORDER BY min(c.patch_tier) NULLS LAST, c.schedule""".replace("%%", "%"), w=14, h=8,
            overrides=[thresh_bg("Overdue", [{"color": "transparent", "value": None}, {"color": "red", "value": 1}])])

    b.row("By team", note="Teams come from LogicMonitor; a server several teams manage counts under each, so team "
          "rows can add up to more than the total. **(no team)** = no team set in LogicMonitor, or not in it at all.")
    by_team = b.table("By team", f"""
        SELECT x.team AS "Team", count(*) AS "Servers",
               round(100.0 * count(*) FILTER (WHERE x.on_track) / nullif(count(*) FILTER (WHERE x.judged), 0))::int
                 AS "On track %%",
               count(*) FILTER (WHERE x.on_track) || ' / ' || count(*) FILTER (WHERE x.judged) AS "On track / judged",
               count(*) FILTER (WHERE x.status = 'Overdue: past deadline') AS "Overdue",
               count(*) FILTER (WHERE x.status = 'Behind: 35+ days') AS "Behind 35+ d",
               count(*) FILTER (WHERE x.status = 'Patched, reboot pending') AS "Reboot pending",
               count(*) FILTER (WHERE x.schedule_state = 'In window') AS "In window now",
               count(*) FILTER (WHERE x.schedule_state = 'No patch group') AS "No patch group",
               percentile_disc(0.5) WITHIN GROUP (ORDER BY x.days_since_patched) AS "Median days since patched",
               count(*) FILTER (WHERE x.kev > 0) AS "Servers with known exploited",
               coalesce(sum(x.crit) FILTER (WHERE x.judged AND NOT x.on_track), 0) AS "Critical on off-track servers"
        FROM (SELECT trim(t) AS team, c.status, c.schedule_state, c.days_since_patched, st.on_track, st.judged,
                     r.open_kev_count AS kev, r.open_critical AS crit
              FROM {PC_BASE} CROSS JOIN LATERAL unnest(string_to_array(c.team, ',')) t
              WHERE c.site_label IN ($site) AND trim(t) IN ($team) AND {PC_EXP}) x
        GROUP BY x.team ORDER BY "Overdue" DESC, "Behind 35+ d" DESC, x.team""".replace("%%", "%"), h=10,
            overrides=[thresh_bg("On track %", [{"color": "red", "value": None}, {"color": "orange", "value": 80},
                                                {"color": "green", "value": 95}]),
                       thresh_bg("Overdue", [{"color": "transparent", "value": None}, {"color": "red", "value": 1}]),
                       thresh_bg("Behind 35+ d", [{"color": "transparent", "value": None}, {"color": "orange", "value": 1}]),
                       thresh_bg("Servers with known exploited", [{"color": "transparent", "value": None}, {"color": "red", "value": 1}])])

    b.row("Biggest problems")
    b.table("Overdue servers", f"""
        SELECT c.hostname AS "Server", c.team AS "Team", c.site_label AS "Site", c.schedule AS "Patch group",
               to_char(c.deadline, 'YYYY-MM-DD') AS "Deadline", to_char(c.last_patch_confirmed, 'YYYY-MM-DD') AS "Last patch confirmed",
               c.days_since_patched AS "Days since patched", c.reboot_required AS "Reboot pending",
               c.days_up AS "Days since restart", r.open_kev_count AS "Known exploited", r.open_critical AS "Critical", r.open_high AS "High",
               {EXP_LABEL} AS "Exposure", c.os_version AS "OS"
        FROM {PC_BASE} WHERE {PC_WHERE} AND c.status = 'Overdue: past deadline'
        ORDER BY r.open_kev_count DESC NULLS LAST, r.open_critical DESC NULLS LAST, c.days_since_patched DESC NULLS FIRST
        LIMIT 500""", w=12, h=10,
            overrides=[thresh_bg("Days since patched", PC_DAYS),
                       thresh_bg("Known exploited", [{"color": "transparent", "value": None}, {"color": "red", "value": 1}])])
    b.table("Behind with no current window", f"""
        SELECT c.hostname AS "Server", c.team AS "Team", c.site_label AS "Site", c.schedule_state AS "Why no window",
               to_char(c.last_patch_confirmed, 'YYYY-MM-DD') AS "Last patch confirmed", c.days_since_patched AS "Days since patched",
               r.open_kev_count AS "Known exploited", r.open_critical AS "Critical", c.os_version AS "OS"
        FROM {PC_BASE} WHERE {PC_WHERE} AND c.status = 'Behind: 35+ days'
        ORDER BY c.days_since_patched DESC NULLS FIRST, r.open_kev_count DESC NULLS LAST LIMIT 500""", w=12, h=10,
            overrides=[thresh_bg("Days since patched", PC_DAYS),
                       thresh_bg("Known exploited", [{"color": "transparent", "value": None}, {"color": "red", "value": 1}])])
    top_fixes = b.table("Top missing fixes on servers not on track", f"""
        SELECT vf.fix_title AS "Fix", max(vf.product_family) AS "Product",
               count(DISTINCT vf.source_asset_id) AS "Servers", count(*) AS "Critical/high vulnerabilities",
               count(*) FILTER (WHERE vf.severity = 'critical') AS "Critical",
               string_agg(DISTINCT trim(t), ', ') AS "Teams"
        FROM vuln_findings vf
        JOIN server_patch_compliance c ON c.aid = vf.source_asset_id
        JOIN server_patch_compliance_status st USING (status)
        CROSS JOIN LATERAL unnest(string_to_array(c.team, ',')) t
        WHERE vf.source = 'falcon_spotlight' AND vf.state IN ('OPEN','REOPENED') AND vf.severity IN ('critical','high')
          AND vf.fix_title IS NOT NULL AND st.judged AND NOT st.on_track
          AND c.site_label IN ($site) AND trim(t) IN ($team) AND {exp_aid('c.aid')}
        GROUP BY vf.fix_title ORDER BY 3 DESC, 4 DESC LIMIT 25""", w=14, h=10, overrides=[bg("Servers")])
    b.table("Schedule problems", f"""
        SELECT * FROM (
          SELECT c.hostname AS "Server", c.team AS "Team", c.schedule AS "Patch group",
                 CASE c.schedule_state WHEN 'Stale deployment' THEN 'Window opened ' || to_char(c.window_start, 'YYYY-MM-DD')
                                       || ': not this month''s deployment' ELSE 'Group has no window dates' END AS "Problem"
          FROM {PC_BASE} WHERE {PC_WHERE} AND c.schedule_state IN ('Stale deployment', 'Group has no dates')
          UNION ALL
          SELECT l.display_name, coalesce(d.team, '(no team)'), l.patch_group, 'In an SCCM group but no Falcon sensor'
          FROM lm_device_patch l JOIN lm_devices d USING (device_id)
          WHERE l.in_patch_group AND l.falcon_aid IS NULL AND l.site_label IN ($site)
            AND EXISTS (SELECT 1 FROM unnest(string_to_array(coalesce(d.team, '(no team)'), ',')) t
                        WHERE trim(t) IN ($team))
        ) x ORDER BY "Problem", "Server" """, w=10, h=10)

    b.row("Servers behind a number", collapsed=True,
          note="Click a count in **By patch group**, **By team** or **Top missing "
          "fixes** to list the servers it counts here, full screen. Esc goes back. " + EXPORT_HINT)
    focus_sql = " ".join(f"WHEN '{k}' THEN {v}" for k, v in PC_FOCUS.items())
    drill = b.table("Servers behind a number", f"""
        SELECT c.hostname AS "Server", c.status AS "Status", c.team AS "Team", c.site_label AS "Site",
               c.schedule AS "Patch group", to_char(c.window_start, 'YYYY-MM-DD') AS "Window opens",
               to_char(c.deadline, 'YYYY-MM-DD') AS "Deadline", to_char(c.last_patch_confirmed, 'YYYY-MM-DD') AS "Last patch confirmed",
               c.days_since_patched AS "Days since patched", c.reboot_required AS "Reboot pending",
               c.days_up AS "Days since restart", r.open_kev_count AS "Known exploited", r.open_critical AS "Critical", r.open_high AS "High",
               c.os_version AS "OS"
        FROM {PC_BASE} WHERE {PC_WHERE}
          AND (${{pgroup:sqlstring}} = '' OR c.schedule = ${{pgroup:sqlstring}})
          AND CASE ${{focus:sqlstring}} {focus_sql} ELSE false END
        ORDER BY r.open_kev_count DESC NULLS LAST, r.open_critical DESC NULLS LAST, c.days_since_patched DESC NULLS FIRST
        LIMIT 3000""", h=12,
            overrides=[status_cell(), thresh_bg("Days since patched", PC_DAYS),
                       thresh_bg("Known exploited", [{"color": "transparent", "value": None}, {"color": "red", "value": 1}])])
    drill["title"] = "Servers behind a number: ${focus} ${pgroup}${pfix}"
    drill["description"] = PC_HELP["Servers behind a number"] + " " + EXPORT_HINT
    drill_links(by_group, PC_UID, drill["id"], PC_GROUP_DRILL, keep=("site", "team"), noun="these servers",
                set_vars={"pgroup": fld("Patch group"), "pfix": ""})
    drill_links(by_team, PC_UID, drill["id"], PC_TEAM_DRILL, noun="these servers",
                set_vars={"team": fld("Team"), "pgroup": "", "pfix": ""})
    drill_links(top_fixes, PC_UID, drill["id"], PC_FIX_DRILL, keep=("site", "team"), noun="these servers",
                set_vars={"pgroup": "", "pfix": fld("Fix")})

    b.row("All servers", collapsed=True)
    b.table("All servers", f"""
        SELECT c.hostname AS "Server", c.status AS "Status", c.team AS "Team", c.site_label AS "Site",
               c.schedule AS "Patch group", c.schedule_state AS "Schedule", to_char(c.window_start, 'YYYY-MM-DD') AS "Window opens",
               to_char(c.deadline, 'YYYY-MM-DD') AS "Deadline", to_char(c.last_patch_confirmed, 'YYYY-MM-DD') AS "Last patch confirmed",
               c.days_since_patched AS "Days since patched", c.reboot_required AS "Reboot pending",
               c.pending_patches AS "Pending patches", c.days_up AS "Days since restart",
               r.open_kev_count AS "Known exploited", r.open_critical AS "Critical", r.open_high AS "High",
               {EXP_LABEL} AS "Exposure", c.os_version AS "OS"
        FROM {PC_BASE} WHERE {PC_WHERE}
        ORDER BY st.sort_order, c.days_since_patched DESC NULLS FIRST LIMIT 3000""", h=14,
            overrides=[status_cell(), thresh_bg("Days since patched", PC_DAYS),
                       thresh_bg("Known exploited", [{"color": "transparent", "value": None}, {"color": "red", "value": 1}])])

    team_var = {"name": "team", "type": "query", "label": "Team", "datasource": DS,
                "query": "SELECT DISTINCT trim(t) FROM server_patch_compliance, unnest(string_to_array(team, ',')) t ORDER BY 1",
                "definition": "teams from server_patch_compliance", "refresh": 1, "sort": 0,
                "multi": True, "includeAll": True, "current": {"text": "All", "value": "$__all"}}
    # hidden, set by the drill links (textbox so any value from the URL is accepted; quoted with :sqlstring)
    drill_vars = [textbox_var("pgroup", "Patch group"), textbox_var("pfix", "Fix"),
                  textbox_var("focus", "Showing", "All")]
    return dashboard("secops-patch-compliance", "Server patch compliance",
                     "Servers patched in line with their SCCM schedule, per team: overdue servers, missed cycles, "
                     "schedule gaps.", b, help=PC_HELP, extra_vars=[team_var, EXPOSURE_VAR, *drill_vars])


# =====================================================================
#  Preview: new visual types, to try out before they move into the
#  dashboards above (status history, stacked bars, annotations)
# =====================================================================
PREVIEW_HELP = {
    "Feed health by night": "One row per collector, one cell per day: how that collector's last run of the day "
                            "ended. Blocked = the vendor refused us (e.g. a CDN block), not a bug here. Didn't run "
                            "= no run that day (the 10:00 catch-up counts).",
    "Patch status by team": "Servers per team (from LogicMonitor) split by patch status, the same statuses as the "
                            "Server patch compliance dashboard. A server several teams manage counts under each.",
    "Critical + high: opened vs fixed per week": "Endpoint and external findings first seen vs fixed, per week "
                                                 "(weeks start Monday). Fixed above opened = the backlog shrank.",
    "Open critical + high by site": "Open critical and high findings per site from the nightly snapshot. The "
                                    "markers are explained above the chart.",
}
FEED_STATES = [("OK", "green"), ("Partial", "orange"), ("Blocked by vendor", "purple"), ("Failed", "red"),
               ("Didn't run", "transparent"), ("Still running", "blue")]
PATCH_BANDS = [  # (column, statuses, colour), in stacking order
    ("On track", ("Patched this cycle", "Patched within 35 days"), "green"),
    ("In window", ("Not patched yet (in window)", "Patched, reboot pending (in window)"), "blue"),
    ("Reboot pending", ("Patched, reboot pending",), "yellow"),
    ("Behind 35+ days", ("Behind: 35+ days",), "orange"),
    ("Overdue", ("Overdue: past deadline",), "red"),
    ("No patch data", ("No patch data",), "gray"),
]


def fixed_colors(cols):
    return [{"matcher": {"id": "byName", "options": n},
             "properties": [{"id": "color", "value": {"mode": "fixed", "fixedColor": c}}]} for n, c in cols]


def anno(name, color, sql):
    return {"name": name, "enable": True, "iconColor": color, "datasource": DS,
            "target": {"refId": "Anno", "format": "table", "rawQuery": True, "editorMode": "code",
                       "rawSql": " ".join(sql.split())}}


PREVIEW_ANNOTATIONS = [
    # second Tuesday of each month
    anno("Patch Tuesday", "blue", """
        SELECT t AS time, 'Patch Tuesday' AS text, 'patch-tuesday' AS tags FROM (
          SELECT m + (((2 - extract(dow FROM m)::int + 7) % 7) + 7) * interval '1 day' AS t
          FROM generate_series(date_trunc('month', $__timeFrom()::timestamptz), $__timeTo()::timestamptz,
                               interval '1 month') m) x
        WHERE $__timeFilter(t)"""),
    anno("New data feed", "green", """
        SELECT min(started_at) AS time, 'First data from ' || collector AS text, 'feed' AS tags
        FROM collector_runs WHERE status IN ('ok', 'partial') GROUP BY collector
        HAVING $__timeFilter(min(started_at))"""),
    anno("Action logged", "orange", """
        SELECT found::timestamptz AS time,
               what || coalesce(' (' || site_label || ')', '') || coalesce(': ' || status, '') AS text,
               'action-log' AS tags
        FROM impact_actions
        WHERE found IS NOT NULL AND $__timeFilter(found::timestamptz)
          AND (site_label IS NULL OR site_label IN ($site))"""),
]


def preview():
    b = Builder()
    b.text("**Preview** of three display ideas for the existing dashboards: a feed-health grid, stacked bars "
           "and chart annotations. Same data as the other dashboards; nothing here is new data. Once one is "
           f"agreed it moves into its dashboard and this one goes. {HOVER}", h=2)

    b.row("Feed health (status history)", note="Did each collector's data land, night by night? A vendor block or "
          "a credential that expired shows as a run of red or purple cells.")
    codes = {name: i for i, (name, _) in enumerate(FEED_STATES)}
    feed = b._panel("status-history", "Feed health by night", f"""
        WITH days AS (SELECT generate_series(('${{__from:date}}'::timestamptz)::date, ('${{__to:date}}'::timestamptz)::date,
                                             interval '1 day')::timestamptz AS d),
             c AS (SELECT DISTINCT collector FROM collector_runs WHERE {rng_ts('started_at')}),
             last AS (SELECT DISTINCT ON (collector, date_trunc('day', started_at))
                             collector, date_trunc('day', started_at) AS d, status, error
                      FROM collector_runs WHERE {rng_ts('started_at')}
                      ORDER BY collector, date_trunc('day', started_at), started_at DESC)
        SELECT days.d AS time, c.collector AS metric,
               CASE WHEN l.status IS NULL THEN {codes["Didn't run"]}
                    WHEN l.status = 'ok' THEN {codes["OK"]}
                    WHEN l.status = 'partial' THEN {codes["Partial"]}
                    WHEN l.error LIKE 'EdgeBlocked%%' THEN {codes["Blocked by vendor"]}
                    WHEN l.status = 'running' THEN {codes["Still running"]}
                    ELSE {codes["Failed"]} END AS value
        FROM days CROSS JOIN c LEFT JOIN last l ON l.collector = c.collector AND l.d = days.d
        ORDER BY 1, 2""".replace("%%", "%"), 24, 10, fmt="time_series",
        defaults={"color": {"mode": "thresholds"},
                  "mappings": [{"type": "value", "options": {str(i): {"text": n, "color": c, "index": i}
                                                             for i, (n, c) in enumerate(FEED_STATES)}}],
                  "custom": {"lineWidth": 1, "fillOpacity": 80}},
        options={"showValue": "never", "rowHeight": 0.85, "colWidth": 0.9,
                 "legend": {"showLegend": True, "displayMode": "list", "placement": "bottom"},
                 "tooltip": {"mode": "single"}})

    b.row("Stacked bars", note="The same counts as the tables on the other dashboards, drawn so the worst team or "
          "week stands out without reading every column.")
    cols = ",\n".join(
        "count(*) FILTER (WHERE x.status IN (%s)) AS \"%s\"" % (", ".join("'%s'" % v for v in st), name)
        for name, st, _ in PATCH_BANDS)
    b._panel("barchart", "Patch status by team", f"""
        SELECT x.team AS "Team", {cols}
        FROM (SELECT trim(t) AS team, c.status FROM server_patch_compliance c
              CROSS JOIN LATERAL unnest(string_to_array(c.team, ',')) t WHERE c.site_label IN ($site)) x
        GROUP BY x.team
        ORDER BY count(*) FILTER (WHERE x.status = 'Overdue: past deadline') DESC, count(*) DESC""", 12, 10,
        defaults={"custom": {"fillOpacity": 85, "lineWidth": 0}},
        overrides=fixed_colors([(n, c) for n, _, c in PATCH_BANDS]),
        options={"orientation": "horizontal", "stacking": "normal", "xField": "Team", "showValue": "never",
                 "barWidth": 0.8, "legend": {"showLegend": True, "displayMode": "list", "placement": "bottom"},
                 "tooltip": {"mode": "multi"}})
    b._panel("barchart", "Critical + high: opened vs fixed per week", f"""
        SELECT to_char(date_trunc('week', snapshot_date), 'DD Mon') AS "Week of",
               sum(opened) AS "Opened", sum(fixed) AS "Fixed"
        FROM daily_vuln_flow_metrics
        WHERE severity IN ('critical', 'high') AND site_label IN ($site)
          AND {rng_d('snapshot_date')}
        GROUP BY date_trunc('week', snapshot_date) ORDER BY date_trunc('week', snapshot_date)""", 12, 10,
        defaults={"custom": {"fillOpacity": 85, "lineWidth": 0}},
        overrides=fixed_colors([("Opened", "red"), ("Fixed", "green")]),
        options={"orientation": "vertical", "stacking": "none", "xField": "Week of", "showValue": "auto",
                 "barWidth": 0.8, "groupWidth": 0.7,
                 "legend": {"showLegend": True, "displayMode": "list", "placement": "bottom"},
                 "tooltip": {"mode": "multi"}})

    b.row("Annotations", note="Markers on the time axis of every chart on this dashboard: **blue** = Patch "
          "Tuesday, **green** = first data from a feed, **orange** = an action from the impact action log. Hover a "
          "marker for detail; toggle each kind at the top of the page. They explain jumps where they happen.")
    b.ts("Open critical + high by site", f"""
        SELECT snapshot_date::timestamp AS time, site_label AS metric, sum(crit + high) AS value
        FROM daily_site_metrics WHERE site_label IN ($site) AND {rng_d('snapshot_date::date')}
        GROUP BY 1, 2 ORDER BY 1""", w=24, h=10)
    return dashboard("secops-preview", "SecOps preview: new visuals",
                     "Trial of status history, stacked bars and annotations before they move into the main "
                     "dashboards.", b, help=PREVIEW_HELP, annotations=PREVIEW_ANNOTATIONS, tags=("preview",),
                     nav=False)


CW_HELP = {
    "Public + vulnerable": "Servers the external scan (Hadrian) can see that are still missing the fix for at least "
                           "one of the watch's CVEs. These page someone via Pushover.",
    "Possibly public + vulnerable": "Vulnerable servers with a weaker sign of exposure: Falcon marks them internet-"
                                    "exposed, they sit behind a shared NAT IP the external scan sees, have a public IP "
                                    "the scan doesn't list, or match the DMZ rules in config. Worth confirming.",
    "Internal + vulnerable": "Vulnerable servers with no sign of external exposure. Still reachable from inside.",
    "Patched / no finding": "Falcon closed the finding (Patched), or the sensor is current and Falcon has no finding "
                            "for these CVEs on it (No finding).",
    "Vulnerable": "Servers missing the fix for at least one of the watch's CVEs (Spotlight, or the build / KB rule), "
                  "whatever their exposure. Includes restart pending and no fix.",
    "Patched": "Falcon closed the finding, or the build / KB rule says the fix is installed.",
    "No finding / can't tell": "Nothing says either way: No finding (Falcon has no record of the CVEs on it and no "
                               "build / KB rule decides) plus Can't tell (no sensor, stale sensor, not assessed, role "
                               "unconfirmed). "
                               "Not confirmed fixed. Servers watched = Patched + Vulnerable + this.",
    "Can't tell": "No sensor (LogicMonitor knows the server, Falcon doesn't), Sensor stale (not seen in "
                  "stale_sensor_days), Not assessed (Falcon has no findings for these CVEs anywhere yet), or Role "
                  "unconfirmed (in scope only from an installed-app record, e.g. IIS Express, never seen running, "
                  "and Spotlight silent: check by hand).",
    "Patch status": "Every server in the watch's scope (running the service), by where it stands. Unpatched (red): "
                    "vulnerable, a fix exists, no restart pending. Restart pending (amber): vulnerable, Falcon reports "
                    "a restart pending -- usually installed, needs the reboot. No fix (purple): vulnerable and no "
                    "update exists for its OS. Patched (green): Falcon closed it, or the build / KB check says fixed. "
                    "No finding (blue): Falcon has no record of these CVEs on it and no build / KB rule applies: "
                    "nothing says it's vulnerable, nothing confirms it's fixed. Can't tell (grey): no sensor, stale "
                    "sensor, not assessed, or role unconfirmed. Click a slice "
                    "to list those servers.",
    "Servers watched": "All servers in the watch with the filters above: servers running the service, by "
                       "Falcon evidence (role process, installed application) and LogicMonitor's category for a "
                       "watch scoped by role, or LogicMonitor's category alone otherwise.",
    "Last checked": "Time since cve_watch.py last finished (every 30 min). Orange after an hour, red after three.",
    "Servers": "Every server in the watch's scope, most urgent first: vulnerable, then vulnerable "
               "with no fix, can't tell, no finding, patched last; public before possibly public before internal "
               "within each. Click any number in the tiles or in Servers by exposure and status to list just those servers. "
               "External names: hostnames from the external scan tied to this server (internal DNS resolves them "
               "to its address, or they sit on its public IP). Why exposed: the evidence behind the Exposure column. "
               "A name that resolves to a reverse proxy marks the proxy, not the server behind it. Patch group and deadline come from "
               "LogicMonitor (SCCM). In scope by: which source showed the server runs the service (Falcon, "
               "LogicMonitor, or both). Vulnerable: no fix = an open CVE has no update for this server's OS (config "
               "no_fix_builds, e.g. Server 2012 R2 / 2008 R2): it needs replacing, isolating or a filter in front. "
               "Watches: the picked watches that cover the server. With several picked, each server is listed "
               "once at its worst status across them (vulnerable in any = Vulnerable), Open vulnerabilities (CVEs) and Fix join "
               "them, and Detail gives each watch's status.",
    "Servers by exposure and status": "Servers per exposure tier and status, as at the last check. Of which no fix = vulnerable "
                         "servers whose OS gets no update for an open CVE (out of support): patching can't close "
                         "them, so they need replacing, isolating or filtering in front.",
    "No fix available": "Vulnerable servers where an open CVE has no update for the server's OS (out of support, "
                        "e.g. Server 2012 R2 / 2008 R2). Patching can't close these: replace, isolate, or put a "
                        "filter (WAF / reverse proxy rule) in front. Purple in the Status column.",
    "Restart pending (vulnerable)": "Vulnerable servers where Falcon reports a restart pending: usually the update "
                                    "is installed and the server just needs a reboot.",
    "Falcon flags it on servers the watch doesn't cover": "Servers where Falcon has a finding for these "
        "CVEs but the watch's scope (its role from Falcon and LogicMonitor, or LogicMonitor's category) doesn't "
        "show the service (e.g. IIS). For a CVE in a shared component such as the .NET "
        "Framework that's most Windows servers, and most aren't exploitable this way. Look at the Public and "
        "Possibly public ones first: they may run the service without LogicMonitor knowing. Public ones still alert.",
    "What Falcon sees per vulnerability (CVE)": "Hosts with an open / closed finding per CVE across the whole estate (not just the "
                                "servers above). Zero and zero = Spotlight isn't assessing that CVE yet, so "
                                "'No finding' says nothing about it. For such a CVE with a fixed_by rule in config, "
                                "the build/KB columns count the servers above judged by Windows build (live from "
                                "Falcon) or installed KB instead: Missing counts as Vulnerable, Can't tell doesn't. "
                                "One row per CVE and picked watch.",
    "Patch status over time (% of servers)": "The donut, over time: each 30-minute check's servers split into "
        "Unpatched (red), Restart pending (amber), No fix (purple), Patched (green), No finding (blue) and Can't "
        "tell (grey), as a share of all servers in the watch's scope. Green growing = progress; blue is not "
        "confirmed fixed (a jump into blue usually means Falcon's assessment changed, not the servers). Checks "
        "before 11 Dec afternoon only recorded vulnerable / not, so their vulnerable share all shows as Unpatched. "
        "With several watches picked, a server counts once per watch covering it here (unlike the donut).",
    "Vulnerable servers by exposure": "Vulnerable servers per exposure tier at each check (counts). Checks from "
                                      "before the Team filter existed show only with Team = All. With several "
                                      "watches picked, one line per watch and tier.",
}
CW_STATUS_COLORS = {"Vulnerable: no fix": "purple", "Vulnerable": "red", "Sensor stale": "orange", "No sensor": "orange", "Not assessed": "text",
                    "Role unconfirmed": "text", "Patched": "green", "No finding": "blue"}
CW_EXPOSURE_COLORS = {"Public": "red", "Possibly public": "orange", "Internal": "text"}
# Team filter: "All" sends '__all' (allValue), so All also covers rows with no team split
# (progress counts from before it existed); a server several teams manage matches each.
def cw_team(col):
    return ("('__all' IN ($team) OR EXISTS (SELECT 1 FROM unnest(string_to_array(%s, ',')) t "
            "WHERE trim(t) IN ($team)))" % col)


# Watch is multi-select: several watches overlay. ${watch:sqlstring} is one quoted value per pick.
CW_WATCHES = "(${watch:sqlstring})"
CW_FILTER = "h.site_label IN ($site) AND " + cw_team("coalesce(nullif(h.team, ''), '(no team)')")
# Per watch, unmerged: the "Falcon only" list, one row per watch and server
CW_ANY = f"h.watch IN {CW_WATCHES} AND NOT h.retired AND {CW_FILTER}"
# In scope (LogicMonitor's category, or the watch's role from server_roles; not "Falcon only"), one row per
# server across the picked watches, so a server two watches cover counts once. It takes its worst status
# (vulnerable, then can't tell, no finding, patched) and most exposed tier; its open CVEs, fixes and watches
# are the union; no fix / restart pending count when any watch it's vulnerable in says so. With one watch
# picked each row is that watch's row as stored.
_CW_IN = f"y.watch IN {CW_WATCHES} AND NOT y.retired AND y.source <> 'Falcon only'"
_CW_STATUS_RANK = ("CASE y.status WHEN 'Vulnerable' THEN 0 WHEN 'Patched' THEN 3 WHEN 'No finding' THEN 2 "
                   "ELSE 1 END")
_CW_EXPO_RANK = "CASE y.exposure WHEN 'Public' THEN 0 WHEN 'Possibly public' THEN 1 ELSE 2 END"
CW_FROM = f"""(
          SELECT y.host_key, y.hostname, y.site_label, y.team, y.patch_group, y.patch_deadline, y.os,
                 y.sensor_last_seen, y.scope_evidence, y.source, y.status, e.exposure, e.exposure_reason,
                 e.external_names, a.no_fix, coalesce(a.reboot_vuln, y.reboot_required) AS reboot_required,
                 coalesce(a.open_cves, '{{}}') AS open_cves, coalesce(a.fix_titles, '{{}}') AS fix_titles,
                 CASE WHEN cardinality(a.watches) > 1 THEN a.details ELSE y.status_detail END AS status_detail,
                 a.watches, a.vulnerable_since, a.patched_at, a.alerted_at
          FROM (SELECT DISTINCT ON (y.host_key) y.* FROM cve_watch_hosts y WHERE {_CW_IN}
                ORDER BY y.host_key, {_CW_STATUS_RANK}, y.no_fix, y.watch) y
          CROSS JOIN LATERAL (
            SELECT array_agg(x.watch ORDER BY x.watch) AS watches,
                   coalesce(bool_or(x.no_fix) FILTER (WHERE x.status = 'Vulnerable'), false) AS no_fix,
                   bool_or(x.reboot_required) FILTER (WHERE x.status = 'Vulnerable') AS reboot_vuln,
                   (SELECT array_agg(DISTINCT c ORDER BY c) FROM cve_watch_hosts z, unnest(z.open_cves) c
                    WHERE z.host_key = y.host_key AND {_CW_IN.replace('y.', 'z.')}) AS open_cves,
                   (SELECT array_agg(DISTINCT f ORDER BY f) FROM cve_watch_hosts z, unnest(z.fix_titles) f
                    WHERE z.host_key = y.host_key AND {_CW_IN.replace('y.', 'z.')}) AS fix_titles,
                   string_agg(x.watch || ': ' || x.status || coalesce(' (' || x.status_detail || ')', ''), '; '
                              ORDER BY x.watch) AS details,
                   min(x.vulnerable_since) AS vulnerable_since, max(x.patched_at) AS patched_at,
                   max(x.alerted_at) AS alerted_at
            FROM cve_watch_hosts x WHERE x.host_key = y.host_key AND {_CW_IN.replace('y.', 'x.')}) a
          CROSS JOIN LATERAL (
            SELECT x.exposure, x.exposure_reason, x.external_names FROM cve_watch_hosts x
            WHERE x.host_key = y.host_key AND {_CW_IN.replace('y.', 'x.')}
            ORDER BY {_CW_EXPO_RANK.replace('y.', 'x.')}, x.watch LIMIT 1) e
        ) h"""
CW_WHERE = CW_FILTER
# Server lists: vulnerable (patchable) first, then vulnerable with no fix, can't tell, no finding, patched
# last; within each, public -> possibly public -> internal.
CW_RANK = ("CASE WHEN h.status = 'Vulnerable' AND NOT h.no_fix THEN 0 WHEN h.status = 'Vulnerable' THEN 1 "
           "WHEN h.status IN ('No sensor', 'Sensor stale', 'Not assessed', 'Role unconfirmed') THEN 2 WHEN h.status = 'No finding' THEN 3 "
           "ELSE 4 END, CASE h.exposure WHEN 'Public' THEN 0 WHEN 'Possibly public' THEN 1 ELSE 2 END")
CW_UID = "secops-cve-watch"
CANT_TELL = "h.status IN ('No sensor', 'Sensor stale', 'Not assessed', 'Role unconfirmed')"
# Drill-down: focus -> the condition the clicked number counts (tile titles; Servers by exposure and status columns use $KEY)
CW_FOCUS = {
    "Public + vulnerable": "h.exposure = 'Public' AND h.status = 'Vulnerable'",
    "Possibly public + vulnerable": "h.exposure = 'Possibly public' AND h.status = 'Vulnerable'",
    "Internal + vulnerable": "h.exposure = 'Internal' AND h.status = 'Vulnerable'",
    "Patched / no finding": "h.status IN ('Patched', 'No finding')",
    "Vulnerable": "h.status = 'Vulnerable'",
    "No finding / can't tell": f"(h.status = 'No finding' OR {CANT_TELL})",
    "Restart pending (vulnerable)": "h.status = 'Vulnerable' AND h.reboot_required",
    "No fix available": "h.status = 'Vulnerable' AND h.no_fix",
    "Can't tell": CANT_TELL,
    "Vulnerable in this tier": "h.exposure = $KEY AND h.status = 'Vulnerable'",
    "No fix in this tier": "h.exposure = $KEY AND h.status = 'Vulnerable' AND h.no_fix",
    "Patched in this tier": "h.exposure = $KEY AND h.status = 'Patched'",
    "No finding in this tier": "h.exposure = $KEY AND h.status = 'No finding'",
    "Can't tell in this tier": f"h.exposure = $KEY AND {CANT_TELL}",
    "All in this tier": "h.exposure = $KEY",
    "Servers watched": "TRUE",
    # donut slices: one each, no overlap (no fix wins over restart pending wins over unpatched)
    "Unpatched": "h.status = 'Vulnerable' AND NOT h.no_fix AND h.reboot_required IS NOT TRUE",
    "Restart pending": "h.status = 'Vulnerable' AND NOT h.no_fix AND h.reboot_required",
    "No fix": "h.status = 'Vulnerable' AND h.no_fix",
    "Patched": "h.status = 'Patched'",
    "No finding": "h.status = 'No finding'",
}
# donut slice -> colour: red / amber / green as the team reads them, purple = no update exists, blue = Falcon has
# no record of the CVEs on it (no evidence either way: not green, which would read as fixed)
CW_DONUT = [("Unpatched", "red"), ("Restart pending", "orange"), ("No fix", "purple"), ("Patched", "green"),
            ("No finding", "blue"), ("Can't tell", "gray")]
CW_COLS = """h.hostname AS "Server", h.site_label AS "Site", coalesce(h.team, '') AS "Team",
               h.exposure AS "Exposure", array_to_string(h.external_names, ', ') AS "External names",
               CASE WHEN h.status = 'Vulnerable' AND h.no_fix THEN 'Vulnerable: no fix' ELSE h.status END AS "Status",
               array_to_string(h.open_cves, ', ') AS "Open vulnerabilities (CVEs)",
               array_to_string(h.watches, ', ') AS "Watches", h.status_detail AS "Detail",
               h.exposure_reason AS "Why exposed", array_to_string(h.fix_titles, '; ') AS "Fix",
               CASE h.reboot_required WHEN true THEN 'Yes' WHEN false THEN 'No' END AS "Restart pending",
               h.vulnerable_since AS "Vulnerable since", h.patched_at AS "Patched at",
               coalesce(h.patch_group, '') AS "Patch group", h.patch_deadline AS "Patch deadline",
               h.sensor_last_seen AS "Sensor last seen", coalesce(h.scope_evidence, 'LogicMonitor') AS "In scope by",
               h.alerted_at AS "Alerted"
"""


def stat_drill(panel, focus, drill_id, noun="these servers"):
    """Clicking a stat's number opens the drill panel listing what it counts."""
    url = (f"/d/{CW_UID}/?${{watch:queryparam}}&${{site:queryparam}}&${{team:queryparam}}"
           f"&var-focus={quote(focus)}&var-dkey=&viewPanel={drill_id}")
    panel["fieldConfig"]["defaults"]["links"] = [{"title": f"List {noun}", "url": url}]
RED_AT_1 = [{"color": "green", "value": None}, {"color": "red", "value": 1}]
ORANGE_AT_1 = [{"color": "green", "value": None}, {"color": "orange", "value": 1}]


def map_cell(col, colors):
    return {"matcher": {"id": "byName", "options": col},
            "properties": [{"id": "custom.cellOptions", "value": {"type": "color-text"}},
                           {"id": "mappings", "value": [{"type": "value", "options": {
                               k: {"color": v, "index": i} for i, (k, v) in enumerate(colors.items())}}]}]}


def cve_watch():
    b = Builder()
    b.text("**CVE watch**: for an urgent CVE, which servers running the affected service still need the fix, and how "
           "exposed each one is. Refreshed every 30 minutes by `cve_watch.py`: patch status live from **Falcon "
           "Spotlight**, servers in scope from **Falcon** (what runs on them) and **LogicMonitor**, exposure from the **Hadrian** external scan and "
           "Falcon. Falcon shows a server as patched only after the update is installed and usually rebooted. "
           "Pick several watches in **Watch** to overlay them: each server then counts once, at its worst status "
           "across them, with every open CVE listed. "
           f"{HOVER}", h=3)

    b.row("Where things stand")
    # donut on the left (9 wide), number tiles on the right (15 wide), 12 high together:
    #   exposure    Public + vulnerable | Possibly public + vulnerable | No fix available
    #   the split   Servers watched = Patched + Vulnerable + No finding / can't tell (adds up to the total)
    #   detail      Restart pending | Can't tell | Last checked
    top, DW, TW, TH = b.y, 9, 5, 4
    slices = ",\n".join(f"count(*) FILTER (WHERE {CW_FOCUS[n]}) AS \"{n}\"" for n, _ in CW_DONUT)
    donut = b._panel("piechart", "Patch status", f"""
        SELECT {slices} FROM {CW_FROM} WHERE {CW_WHERE}""", DW, 3 * TH,
        overrides=fixed_colors(CW_DONUT),
        options={"pieType": "donut", "displayLabels": ["value"],
                 "reduceOptions": {"values": False, "calcs": ["lastNotNull"], "fields": ""},
                 "legend": {"showLegend": True, "displayMode": "table", "placement": "right",
                            "values": ["value", "percent"]},
                 "tooltip": {"mode": "single"}})
    donut["gridPos"] = {"x": 0, "y": top, "w": DW, "h": 3 * TH}
    cnt = f"SELECT count(*) FROM {CW_FROM} WHERE {CW_WHERE}"
    tiles = []
    for title, kw, (col, row, w) in (
            ("Public + vulnerable", {"thresholds": RED_AT_1}, (0, 0, TW)),
            ("Possibly public + vulnerable", {"thresholds": ORANGE_AT_1}, (TW, 0, TW)),
            ("No fix available", {"thresholds": [{"color": "green", "value": None}, {"color": "purple", "value": 1}]},
             (2 * TW, 0, TW)),
            ("Servers watched", {"thresholds": NEUTRAL}, (0, 1, 3)),
            ("Patched", {"color": "green"}, (3, 1, 4)),
            ("Vulnerable", {"thresholds": RED_AT_1}, (7, 1, 4)),
            ("No finding / can't tell", {"color": "blue"}, (11, 1, 4)),
            ("Restart pending (vulnerable)", {"thresholds": ORANGE_AT_1}, (0, 2, TW)),
            ("Can't tell", {"thresholds": ORANGE_AT_1}, (TW, 2, TW)),
            ("Last checked", None, (2 * TW, 2, TW))):
        if kw is None:
            t = b.stat(title, """SELECT EXTRACT(EPOCH FROM now() - max(finished_at)) FROM collector_runs
                       WHERE collector = 'cve_watch' AND status IN ('ok', 'partial')""", unit="s",
                       thresholds=[{"color": "green", "value": None}, {"color": "orange", "value": 3600},
                                   {"color": "red", "value": 10800}])
        else:
            t = b.stat(title, f"{cnt} AND {CW_FOCUS[title]}", **kw)
            tiles.append((t, title))
        t["gridPos"] = {"x": DW + col, "y": top + row * TH, "w": w, "h": TH}
    b.x, b.row_h, b.y = 0, 0, top + 3 * TH

    b.table("Servers", f"""
        SELECT {CW_COLS}
        FROM {CW_FROM} WHERE {CW_WHERE}
        ORDER BY {CW_RANK}, h.vulnerable_since NULLS LAST, h.hostname""", h=14,
        overrides=[map_cell("Status", CW_STATUS_COLORS), map_cell("Exposure", CW_EXPOSURE_COLORS)])

    tier_tbl = b.table("Servers by exposure and status", f"""
        SELECT h.exposure AS "Exposure",
               count(*) FILTER (WHERE h.status = 'Vulnerable') AS "Vulnerable",
               count(*) FILTER (WHERE h.status = 'Vulnerable' AND h.no_fix) AS "Of which no fix",
               count(*) FILTER (WHERE h.status = 'Patched') AS "Patched",
               count(*) FILTER (WHERE h.status = 'No finding') AS "No finding",
               count(*) FILTER (WHERE {CANT_TELL}) AS "Can't tell",
               count(*) AS "Servers"
        FROM {CW_FROM} WHERE {CW_WHERE}
        GROUP BY h.exposure
        ORDER BY CASE h.exposure WHEN 'Public' THEN 0 WHEN 'Possibly public' THEN 1 ELSE 2 END""", w=12, h=7,
        overrides=[map_cell("Exposure", CW_EXPOSURE_COLORS)])
    b.table("What Falcon sees per vulnerability (CVE)", """
        SELECT c.cve_id AS "CVE", c.watch AS "Watch", c.open_hosts AS "Hosts open", c.fixed_hosts AS "Hosts fixed",
               CASE WHEN c.open_hosts + c.fixed_hosts > 0 THEN 'Assessed'
                    WHEN c.by_build_missing IS NOT NULL THEN 'Not assessed yet: checked by build / KB'
                    ELSE 'Not assessed by Falcon yet' END AS "Falcon",
               c.by_build_missing AS "Missing (build/KB)", c.by_build_fixed AS "Fixed (build/KB)",
               c.by_build_unknown AS "Can't tell (build/KB)", c.checked_at AS "Checked"
        FROM cve_watch_cves c WHERE c.watch IN (${watch:sqlstring}) ORDER BY c.cve_id, c.watch""", w=12, h=7,
        links=NVD_LINK)

    b.row("Falcon flags it on servers the watch doesn't cover", collapsed=True)
    b.table("Falcon flags it on servers the watch doesn't cover", f"""
        SELECT h.hostname AS "Server", h.watch AS "Watch", h.site_label AS "Site", h.exposure AS "Exposure",
               array_to_string(h.external_names, ', ') AS "External names", CASE WHEN h.status = 'Vulnerable' AND h.no_fix THEN 'Vulnerable: no fix' ELSE h.status END AS "Status",
               array_to_string(h.open_cves, ', ') AS "Open vulnerabilities (CVEs)", h.exposure_reason AS "Why exposed",
               h.os AS "OS", h.vulnerable_since AS "Vulnerable since", h.alerted_at AS "Alerted"
        FROM cve_watch_hosts h WHERE {CW_ANY} AND h.source = 'Falcon only'
        ORDER BY {CW_RANK}, h.hostname, h.watch""", h=12,
        overrides=[map_cell("Status", CW_STATUS_COLORS), map_cell("Exposure", CW_EXPOSURE_COLORS)])

    b.row("Servers behind a number", collapsed=True)
    drill = b.table("Servers behind a number", f"""
        SELECT {CW_COLS}
        FROM {CW_FROM} WHERE {CW_WHERE} AND {focus_case(CW_FOCUS)}
        ORDER BY {CW_RANK}, h.vulnerable_since NULLS LAST, h.hostname""", h=14,
        overrides=[map_cell("Status", CW_STATUS_COLORS), map_cell("Exposure", CW_EXPOSURE_COLORS)])
    drill["title"] = "Servers behind a number: ${focus} ${dkey}"
    drill["description"] = ("The servers counted in the number you clicked (a tile, or a cell in Servers by exposure and status), "
                            "same filters. Opened directly it's empty. Esc goes back. " + EXPORT_HINT)
    for panel, title in tiles:
        stat_drill(panel, title, drill["id"])
    drill_links(donut, CW_UID, drill["id"], {n: n for n, _ in CW_DONUT}, {"dkey": ""},
                keep=("watch", "site", "team"), noun="these servers")
    drill_links(tier_tbl, CW_UID, drill["id"],
                {"Vulnerable": "Vulnerable in this tier", "Of which no fix": "No fix in this tier",
                 "Patched": "Patched in this tier", "No finding": "No finding in this tier",
                 "Can't tell": "Can't tell in this tier", "Servers": "All in this tier"},
                {"dkey": fld("Exposure")}, keep=("watch", "site", "team"), noun="these servers")

    b.row("Progress")
    # rows from before the slice was recorded only know the status: vulnerable ones count as Unpatched
    slice_expr = ("coalesce(slice, CASE status WHEN 'Vulnerable' THEN 'Unpatched' WHEN 'Patched' THEN 'Patched' "
                  "WHEN 'No finding' THEN 'No finding' ELSE 'Can''t tell' END)")
    order = "ARRAY[" + ", ".join("'%s'" % n.replace("'", "''") for n, _ in reversed(CW_DONUT)) + "]"
    pct = b.ts("Patch status over time (% of servers)", f"""
        WITH s AS (
          SELECT checked_at, {slice_expr} AS slice, sum(hosts) AS n
          FROM cve_watch_counts
          WHERE watch IN (${{watch:sqlstring}}) AND {rng_ts('checked_at')} AND {cw_team('team')}
          GROUP BY 1, 2)
        SELECT checked_at AS time, slice AS metric,
               round(100.0 * n / sum(n) OVER (PARTITION BY checked_at), 1) AS value
        FROM s ORDER BY 1, array_position({order}, slice)""", w=24, h=10, unit="percent", stack=True,
        colors=dict(CW_DONUT), minmax=(0, 100))
    pct["fieldConfig"]["defaults"]["custom"].update({"fillOpacity": 70, "lineWidth": 1})
    pct["options"]["tooltip"] = {"mode": "multi", "sort": "none"}
    # several watches picked: one line per watch and tier (one watch keeps the tier names and colours)
    b.ts("Vulnerable servers by exposure", f"""
        SELECT checked_at AS time,
               CASE WHEN cardinality(ARRAY[${{watch:sqlstring}}]::text[]) > 1 THEN watch || ' · ' ELSE '' END
                 || exposure || ': vulnerable' AS metric, sum(hosts) AS value
        FROM cve_watch_counts
        WHERE watch IN (${{watch:sqlstring}}) AND status = 'Vulnerable' AND {rng_ts('checked_at')}
          AND {cw_team('team')}
        GROUP BY 1, 2 ORDER BY 1""", w=24, h=7,
        colors={"Public: vulnerable": "red", "Possibly public: vulnerable": "orange",
                "Internal: vulnerable": "yellow"})

    watch_var = {"name": "watch", "type": "query", "label": "Watch", "datasource": DS,
                 # oldest watch first: it opens by default, and a newly added watch doesn't take its place
                 "query": "SELECT watch FROM cve_watch_hosts WHERE NOT retired GROUP BY watch ORDER BY min(first_seen), watch",
                 "definition": "watches, oldest first", "refresh": 1, "sort": 0,
                 # several at once overlay: each server once, with every picked watch's open CVEs
                 "multi": True, "includeAll": True}
    team_var = {"name": "team", "type": "query", "label": "Team", "datasource": DS,
                "query": "SELECT DISTINCT trim(t) FROM cve_watch_hosts, unnest(string_to_array("
                         "coalesce(nullif(team, ''), '(no team)'), ',')) t WHERE NOT retired ORDER BY 1",
                "definition": "teams from cve_watch_hosts (LogicMonitor)", "refresh": 1, "sort": 0,
                "multi": True, "includeAll": True, "allValue": "'__all'",
                "current": {"text": "All", "value": "$__all"}}
    d = dashboard(CW_UID, "SecOps CVE watch",
                  "Live patch status and exposure of the servers an urgent CVE affects (cve_watch.py, every 30 min).",
                  b, help=CW_HELP, time_from="now-24h",
                  extra_vars=(watch_var, team_var, textbox_var("dkey", "Key"), textbox_var("focus", "Showing", "All")))
    d["refresh"] = "5m"
    return d


def moved(uid, title, to):
    """What's left at a split dashboard's old uid: push_dashboards.py never deletes, so without this the old copy
    would stay in Grafana, stale. Links to where each part went; out of the SecOps menu."""
    b = Builder()
    b.text(f"**{title} has been split** so each team has its own page:\n\n"
           + "\n".join(f"- [{t}](/d/{u}/?${{site:queryparam}}&${{__url_time_range}}): {what}" for u, t, what in to)
           + "\n\nUpdate bookmarks. This page can be deleted in Grafana once nobody lands on it.", h=6)
    return dashboard(uid, f"{title} (moved)", "Split; links to the new pages.", b, tags=("moved",), nav=False)


def main():
    for fname, fn in (("secops-preview.json", preview),("secops-overview.json", overview),
                      ("secops-cve-watch.json", cve_watch),
                      ("secops-endpoint.json", endpoint), ("secops-identity.json", identity),
                      ("secops-email.json", email), ("secops-external.json", external),
                      ("secops-endpoint-identity.json", lambda: moved("secops-endpoint-identity", "Endpoint & Identity", [
                          ("secops-endpoint", "Endpoint", "sensor coverage, detections, removable media"),
                          ("secops-identity", "Identity", "account risk, Entra ID, MFA, sign-ins")])),
                      ("secops-email-external.json", lambda: moved("secops-email-external", "Email & External Exposure", [
                          ("secops-email", "Email", "email threats, DMARC"),
                          ("secops-external", "External exposure", "Hadrian's internet-facing assets and risks")])),
                      ("secops-published-nat.json", published_nat),
                      ("secops-attack-surface.json", attack_surface),
                      ("secops-worklist.json", worklist),
                      ("vuln-dashboard.json", vuln),
                      (f"{FIX_DEVICES_UID}.json", fix_devices),
                      ("secops-servers.json", servers),
                      ("secops-impact.json", impact),
                      ("secops-patch-compliance.json", patch_compliance)):
        path = os.path.join(HERE, fname)
        with open(path, "w") as f:
            json.dump(fn(), f, indent=2)
            f.write("\n")
        print(f"wrote {path}")


if __name__ == "__main__":
    main()
