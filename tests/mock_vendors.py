#!/usr/bin/env python3
"""
In-process mock of every vendor API the collectors call, shaped on the
documented responses, with multi-page pagination on each so paging logic is
actually exercised. Used by tests/run_e2e.py -- never by production code.
"""
import datetime as dt
import json
import re
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

NOW = dt.datetime.now(dt.timezone.utc)


def iso(days_ago=0, hours_ago=0):
    return (NOW - dt.timedelta(days=days_ago, hours=hours_ago)).strftime("%Y-%m-%dT%H:%M:%SZ")


HOSTS = {
    "aid1": {"device_id": "aid1", "hostname": "RVH-WS01", "groups": ["g1"], "tags": [], "machine_domain": "corp",
             "ou": ["Workstations"], "local_ip": "10.1.2.3", "platform_name": "Windows", "os_version": "Windows 11",
             "product_type_desc": "Workstation", "last_seen": iso(0, 2), "first_seen": iso(300),
             "agent_version": "7.20", "reduced_functionality_mode": "no", "status": "normal",
             "mac_address": "00-50-56-aa-bb-01", "device_policies": {"prevention": {"policy_id": "p1"}}},
    "aid2": {"device_id": "aid2", "hostname": "LKH-SRV01", "groups": [], "kernel_version": "10.0.17763.5000", "tags": ["SensorGroupingTags/LKH", "FalconGroupingTags/Owner-Vendor"],
             "local_ip": "10.9.0.4", "platform_name": "Windows", "product_type_desc": "Server",
             "last_seen": iso(2), "first_seen": iso(400), "reduced_functionality_mode": "no"},
    "aid3": {"device_id": "aid3", "hostname": "RANDOM01", "groups": [], "tags": [], "machine_domain": "rvh.local",
             "product_type_desc": "Workstation", "last_seen": iso(20), "first_seen": iso(500),
             "reduced_functionality_mode": "yes"},
    "aid4": {"device_id": "aid4", "hostname": "MYSTERY", "groups": [], "tags": ["FalconGroupingTags/Patch-T9"],
             "product_type_desc": "Domain Controller", "last_seen": iso(1), "first_seen": iso(100)},
}


def _vuln(vid, aid, cve, sev, score, status, *, vector=None, exploit=0, app=("google", "chrome", "Chrome 120"),
          rem=None, created=30, updated=1, closed=None, suppressed=False, kev=False):
    h = HOSTS[aid]
    return {
        "id": vid, "aid": aid, "status": status, "vulnerability_id": cve,
        "created_timestamp": iso(created), "updated_timestamp": iso(updated),
        "closed_timestamp": iso(closed) if closed is not None else None,
        "cve": {"id": cve, "base_score": score, "severity": sev, "vector": vector, "exploit_status": exploit,
                "exprt_rating": "HIGH", "types": ["Vulnerability"], "description": f"{cve} desc",
                "is_cisa_kev": kev, "remediation_level": "O"},
        "apps": [{"vendor_normalized": app[0], "product_name_normalized": app[1], "product_name_version": app[2]}],
        "remediation": {"ids": [rem[0]] if rem else [],
                        "entities": [{"id": rem[0], "title": rem[1], "action": rem[1]}] if rem else []},
        "host_info": {"hostname": h["hostname"], "groups": [{"id": g, "name": "RVH Workstations"} for g in h.get("groups", [])],
                      "tags": h.get("tags", []), "machine_domain": h.get("machine_domain"),
                      "product_type_desc": h.get("product_type_desc"), "internet_exposure": "No"},
        "suppression_info": {"is_suppressed": suppressed},
    }


OPEN_VULNS = [
    _vuln("v1", "aid1", "CVE-2024-0001", "CRITICAL", 9.8, "open", vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
          exploit=90, rem=("R1", "Update Google Chrome to 131"), updated=10),
    _vuln("v2", "aid1", "CVE-2024-0002", "HIGH", 8.1, "reopen", rem=("R1", "Update Google Chrome to 131")),
    _vuln("v3", "aid2", "CVE-2023-9999", "MEDIUM", 5.0, "open", suppressed=True),
    _vuln("v4", "aid4", "CVE-2021-44228", "CRITICAL", 10.0, "open", vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H",
          exploit=90, app=("apache", "log4j", "log4j 2.14"), rem=("R2", "Update Apache Log4j"), kev=True),
]
# cve_watch.py: Spotlight records for the watched CVEs (filter cve.id:[...]). Mutable: the
# e2e test flips statuses between runs. Hosts beyond HOSTS are seeded into `assets` by the test.
def _wvuln(vid, aid, hostname, status, ptype="Server", cve="CVE-2026-142748", created=1, closed=None):
    return {"id": vid, "aid": aid, "status": status, "vulnerability_id": cve,
            "created_timestamp": iso(created), "updated_timestamp": iso(0),
            "closed_timestamp": iso(closed) if closed is not None else None,
            "cve": {"id": cve, "base_score": 9.8, "severity": "CRITICAL"},
            "apps": [{"vendor_normalized": "microsoft", "product_name_normalized": ".net_framework"}],
            "remediation": {"entities": [{"id": "RW1", "title": "Install the December .NET Framework update"}]},
            "host_info": {"hostname": hostname, "product_type_desc": ptype, "internet_exposure": "No"},
            "suppression_info": {"is_suppressed": False}}


WATCH_VULNS = [
    _wvuln("w1", "aid2", "LKH-SRV01", "closed", closed=1),
    _wvuln("w2", "aid7", "RVH-WEB01", "open", created=2),
    _wvuln("w3", "aid8", "RVH-WEB02", "open"),
    _wvuln("w4", "aid4", "MYSTERY", "open", ptype="Domain Controller"),
    _wvuln("w5", "aid12", "RVH-INTRA02", "reopen"),
    _wvuln("w6", "aid1", "RVH-WS01", "open", ptype="Workstation"),   # not a server: out of scope
]
# Spotlight installed patches (cve_watch asks for its servers by aid filter)
INSTALLED_PATCHES = [{"aid": "aid2", "hostname": "LKH-SRV01", "reboot_required": "Yes",
                      "installed_patches": [{"id": "KB5000001", "status": "active"}]}]   # a list, not our KB
DISCOVER_FAIL = False    # True: Discover applications answers 500 (collectors/server_roles.py partial run)
PATCHES_FAIL = False     # True: 400, as if the endpoint didn't accept the aid filter
CVE_WATCH_FAIL = False

# FortiManager JSON-RPC (/fmg/jsonrpc), API key "fk". Shapes from the documented API; the
# cases: published to any source, restricted source, disabled policy, unused VIP, internal
# interface, deny, VIP group with a range, load balance (one real server disabled), per-device
# dynamic mapping in a package inside a folder.
FMG_VIPS = [
    {"name": "vip-web04", "type": "static-nat", "extip": ["198.51.100.40"], "mappedip": [{"range": "10.1.5.40"}],
     "portforward": "enable", "extport": "443", "mappedport": "443", "protocol": "tcp"},
    {"name": "vip-web05", "type": "static-nat", "extip": "198.51.100.41", "mappedip": ["10.1.5.41"],
     "portforward": "disable"},
    {"name": "vip-off", "extip": "198.51.100.42", "mappedip": [{"range": "10.1.5.42"}]},
    {"name": "vip-unused", "extip": "198.51.100.43", "mappedip": [{"range": "10.1.5.43"}]},
    {"name": "vip-internal", "extip": "10.9.9.44", "mappedip": [{"range": "10.1.5.44"}]},
    {"name": "vip-range", "extip": "198.51.100.50-198.51.100.52", "mappedip": [{"range": "10.1.5.50-10.1.5.52"}]},
    {"name": "vip-lb", "type": 1, "extip": "198.51.100.60", "extport": "443",   # numeric type, as live
     "realservers": [{"ip": "10.1.5.70", "port": 8443, "status": "active"},
                     {"ip": "10.1.5.71", "port": 8443, "status": "disable"}]},
    {"name": "vip-dyn", "dynamic_mapping": [{"_scope": [{"name": "FGT-BR", "vdom": "root"}],
                                             "extip": "198.51.100.80", "mappedip": [{"range": "10.1.5.80"}]}]},
    {"name": "vip-negate", "extip": "198.51.100.90", "mappedip": [{"range": "10.1.5.90"}]},
    # RVH-WEB01's own (1:1) address, which the external scan also sees: the firewall confirms the inference
    {"name": "vip-web01", "extip": ["203.0.113.5"], "mappedip": [{"range": "10.1.5.20"}], "portforward": "enable",
     "extport": "443", "mappedport": "443"},
    {"name": "vip-sdn", "extip": "198.51.100.91", "mappedip": [{"range": "10.1.5.91"}]},
    # NAT rule health: a second VIP on vip-web05's external address to another server (conflict), and a VIP
    # only a deny policy uses (unused)
    {"name": "vip-dup", "extip": "198.51.100.41", "mappedip": [{"range": "10.1.5.46"}]},
    {"name": "vip-denied", "extip": "198.51.100.45", "mappedip": [{"range": "10.1.5.45"}]},
]
# source address objects: a partner /29 (strict), a country (geo), a /16-sized range (broad), a
# blocklist, an SDN connector address (type the collector doesn't classify -> broad)
# `type` as the live FortiManager returned it (2026-12-11): a NUMBER, verbose or not; the fields decide.
FMG_ADDRS = [
    {"name": "partner-net", "type": 0, "subnet": ["203.0.113.0", "255.255.255.248"]},
    {"name": "geo-au", "type": 4, "country": "AU"},
    {"name": "big-range", "type": 1, "start-ip": "100.64.0.0", "end-ip": "100.64.255.255"},
    {"name": "blocklist", "type": "ipmask", "subnet": "192.0.2.0 255.255.255.0"},
    {"name": "sdn-thing", "type": "dynamic"},
    {"name": "vendor-host", "type": 2, "fqdn": "updates.vendor.example"},
]
FMG_ADDRGRP = [{"name": "grp-au", "member": ["geo-au", "partner-net"]}]
# service objects: portrange as a string and as a list, dst:src ranges, a group, ALL (protocol IP / 0), ICMP
FMG_SERVICES = [
    {"name": "HTTPS", "protocol": 5, "tcp-portrange": "443"},
    {"name": "HTTP", "protocol": 5, "tcp-portrange": ["80"]},
    {"name": "RDP", "protocol": 5, "tcp-portrange": "3389"},
    {"name": "ALL", "protocol": "IP", "protocol-number": 0},
    {"name": "ALL_ICMP", "protocol": "ICMP"},
    {"name": "app-8000", "protocol": 5, "tcp-portrange": "8000-8010:1024-65535", "udp-portrange": "5000"},
]
FMG_SERVICE_GROUPS = [{"name": "web", "member": ["HTTP", "HTTPS"]}]
FMG_VIPGRP = [{"name": "grp-range", "member": ["vip-range"]}]
FMG_PKGS = [{"name": "default", "type": "pkg", "scope member": [{"name": "FGT-HQ", "vdom": "root"}]},
            {"name": "Branch", "type": "folder",
             "subobj": [{"name": "branch-pkg", "type": "pkg", "scope member": [{"name": "FGT-BR", "vdom": "root"}]}]}]


def _pol(pid, name, intf, src, dst, status="enable", action="accept", service=("HTTPS",)):
    return {"policyid": pid, "name": name, "status": status, "action": action, "srcintf": intf, "srcaddr": src,
            "dstaddr": dst, "srcaddr-negate": "disable", "internet-service-src": "disable", "service": list(service)}


FMG_POLICIES = {
    "default": [_pol(10, "Web in", ["wan1"], ["all"], ["vip-web04"]),
                _pol(11, "Partner", [{"name": "port1-internet"}], ["partner-net"], ["vip-web05"],
                     service=["web", "ALL_ICMP"]),
                _pol(12, "Off", ["wan1"], ["all"], ["vip-off"], status="disable"),
                _pol(13, "Inside", ["internal"], ["all"], ["vip-internal"]),
                _pol(14, "Range", ["wan1"], ["grp-au"], ["grp-range"]),
                dict(_pol(15, "LB", ["any"], [], ["vip-lb"]), **{"internet-service-src": "enable",
                                                                 "internet-service-src-name": ["Amazon-AWS"]}),
                _pol(16, "Deny", ["wan1"], ["all"], ["vip-web04"], action="deny"),
                dict(_pol(17, "Negate", ["wan1"], ["blocklist"], ["vip-negate"], service=["ALL"]),
                     **{"srcaddr-negate": "enable"}),
                _pol(18, "Portal", ["wan1"], ["all"], ["vip-web01"]),
                _pol(19, "Dup", [{"name": "port1-internet"}], ["partner-net"], ["vip-dup"]),
                _pol(22, "Blocked", ["wan1"], ["all"], ["vip-denied"], action="deny")],
    "Branch/branch-pkg": [_pol(20, "Dyn", ["wan1"], ["big-range"], ["vip-dyn"]),
                          _pol(21, "SDN", ["wan1"], ["sdn-thing"], ["vip-sdn"], service=["app-8000", "nope"])],
}
# tools/role_probe.py: Discover installed applications (host facet) and NG-SIEM role-process rows
DISCOVER_APPS = [
    {"id": "app1", "vendor": "Microsoft Corporation", "name": "Microsoft SQL Server 2019", "host": {"aid": "aid2"}},
    {"id": "app2", "vendor": "Microsoft Corporation", "name": "IIS URL Rewrite Module 2", "host": {"aid": "aid2"}},
    {"id": "app3", "vendor": "Microsoft Corporation", "name": "Microsoft Visual C++ 2015", "host": {"aid": "aid2"}},
    {"id": "app4", "vendor": "Microsoft Corporation", "name": "Microsoft SQL Server 2019", "host": {"aid": "aid1"}},
    # collectors/server_roles.py: IIS installed on a server LogicMonitor doesn't give the IIS category
    {"id": "app5", "vendor": "Microsoft Corporation", "name": "Internet Information Services", "host": {"aid": "aid4"}},
    # tools/role_probe.py --candidates: one product in two versions on two servers (one candidate), one on a
    # single server (too rare), one on a workstation only (not a server)
    {"id": "app6", "vendor": "Example Corp", "name": "Example Vault Server 12.1 (x64)", "host": {"aid": "aid2"}},
    {"id": "app7", "vendor": "Example Corp", "name": "Example Vault Server 11", "host": {"aid": "aid4"}},
    {"id": "app8", "vendor": "Example Corp", "name": "Example Rare Tool", "host": {"aid": "aid2"}},
    {"id": "app9", "vendor": "Example Corp", "name": "Example Desk App", "host": {"aid": "aid1"}},
]
# collectors/front_ends.py: NetScaler NITRO (/adc/nitro/v1/config/..., headers X-NITRO-USER u / X-NITRO-PASS p).
#   web-lb   10.1.5.50:443  UP, group web-sg: 10.1.5.40:443 UP (RVH-WEB04), 10.1.7.11:443 DOWN
#   app-lb   10.1.5.51:8080 UP (the firewall forwards 443: port not on the front end)
#   api-lb   10.1.5.70:8443 UP, group api-sg: 10.1.7.30:8443 DOWN (no live backend)
#   cs-front 10.1.5.80:443  DOWN, -> inner-lb (no address) service 10.1.7.20:8443 UP
#            and via policy pol2 -> cs action act2 -> inner2-lb (no address) service 10.1.7.21:8443 UP;
#            policy pol3 -> act3 picks its target by expression (not followed); orphan-lb (no address) unreached
#   spare-lb 10.1.8.1:443   UP, nothing bound, no firewall rule
#   gw       10.1.8.2:443   Gateway vserver UP (no backends: it ends the connection); gw-off has no address
NITRO = {
    "vpnvserver": [
        {"name": "gw", "ipv46": "10.1.8.2", "port": 443, "servicetype": "SSL", "curstate": "UP"},
        {"name": "gw-off", "ipv46": "0.0.0.0", "port": 0, "servicetype": "SSL", "curstate": "DOWN"},
    ],
    "lbvserver": [
        {"name": "web-lb", "ipv46": "10.1.5.50", "port": 443, "servicetype": "SSL", "curstate": "UP"},
        {"name": "app-lb", "ipv46": "10.1.5.51", "port": 8080, "servicetype": "HTTP", "curstate": "UP"},
        {"name": "api-lb", "ipv46": "10.1.5.70", "port": 8443, "servicetype": "SSL", "curstate": "UP"},
        {"name": "inner-lb", "ipv46": "0.0.0.0", "port": 0, "servicetype": "HTTP", "curstate": "UP"},
        {"name": "spare-lb", "ipv46": "10.1.8.1", "port": 443, "servicetype": "SSL", "curstate": "UP"},
        {"name": "inner2-lb", "ipv46": "0.0.0.0", "port": 0, "servicetype": "HTTP", "curstate": "UP"},
        {"name": "orphan-lb", "ipv46": "", "port": 0, "servicetype": "HTTP", "curstate": "DOWN"}],
    "csvserver": [{"name": "cs-front", "ipv46": "10.1.5.80", "port": 443, "servicetype": "SSL",
                   "curstate": "DOWN"}],
    "lbvserver_servicegroup_binding": [{"name": "web-lb", "servicegroupname": "web-sg"},
                                       {"name": "api-lb", "servicegroupname": "api-sg"}],
    "lbvserver_service_binding": [{"name": "inner-lb", "servicename": "svc-inner", "ipv46": "10.1.7.20",
                                   "port": 8443, "curstate": "UP"},
                                  {"name": "inner2-lb", "servicename": "svc-inner2", "ipv46": "10.1.7.21",
                                   "port": 8443, "curstate": "UP"}],
    "servicegroup_servicegroupmember_binding": [
        {"servicegroupname": "web-sg", "ip": "10.1.5.40", "port": 443, "svrstate": "UP"},
        {"servicegroupname": "web-sg", "ip": "10.1.7.11", "port": 443, "svrstate": "DOWN"},
        {"servicegroupname": "api-sg", "ip": "10.1.7.30", "port": 8443, "svrstate": "DOWN"}],
    "csvserver_cspolicy_binding": [{"name": "cs-front", "policyname": "pol1", "targetlbvserver": "inner-lb"},
                                   {"name": "cs-front", "policyname": "pol2", "priority": 110},
                                   {"name": "cs-front", "policyname": "pol3", "priority": 120}],
    "cspolicy": [{"policyname": "pol1", "rule": "true"}, {"policyname": "pol2", "action": "act2"},
                 {"policyname": "pol3", "action": "act3"}],
    "csaction": [{"name": "act2", "targetlbvserver": "inner2-lb"},
                 {"name": "act3", "targetvserverexpr": "HTTP.REQ.HOSTNAME"}],
}
# collectors/listening_ports.py: grouped NetworkListen / NetworkAccept rows (fields as the query groups them)
LISTEN_EVENTS = [
    {"aid": "aid13", "#event_simpleName": "NetworkListenIP4", "LocalPort": "443", "Protocol": "6", "events": "1"},
    {"aid": "aid14", "#event_simpleName": "NetworkAcceptIP4", "LocalPort": "443", "Protocol": "6", "events": "40"},
    {"aid": "aid14", "#event_simpleName": "NetworkAcceptIP6", "LocalPort": "443", "Protocol": "6", "events": "2"},
    {"aid": "aid14", "#event_simpleName": "NetworkListenIP4", "LocalPort": "135", "Protocol": "6", "events": "1"},
    {"aid": "aid1", "#event_simpleName": "NetworkListenIP4", "LocalPort": "80", "Protocol": "6", "events": "1"},
    {"aid": "aid13", "#event_simpleName": "NetworkListenIP4", "LocalPort": "", "Protocol": "1", "events": "1"},
]
# tools/role_probe.py --candidates: aid x FileName rows from the chunked process search
PROC_CAND_EVENTS = [{"aid": "aid2", "FileName": "examplevault.exe"}, {"aid": "aid4", "FileName": "examplevault.exe"},
                    {"aid": "aid2", "FileName": "w3wp.exe"}, {"aid": "aid4", "FileName": "w3wp.exe"},
                    {"aid": "aid1", "FileName": "examplevault.exe"}]   # aid1 is a workstation
PROC_EVENTS = [{"aid": "aid2", "FileName": "w3wp.exe", "_count": "12"},
               {"aid": "aid2", "FileName": "sqlservr.exe", "_count": "1"},
               {"aid": "aid1", "FileName": "w3wp.exe", "_count": "3"}]   # aid1 is a workstation: not counted
# Falcon host groups (GET combined, POST creates, PATCH updates): one ordinary group, one with a name the
# group sync would use but didn't create, one it manages with a stale rule, one it manages that's no longer needed
HOST_GROUPS = [
    {"id": "g1", "name": "RVH Workstations", "group_type": "static", "description": ""},
    {"id": "g2", "name": "Auto Exposure-Geo", "group_type": "dynamic", "description": "built by hand",
     "assignment_rule": "tags:'FalconGroupingTags/Exposure-Geo'"},
    {"id": "g3", "name": "Auto Exposure-Broad", "group_type": "dynamic", "assignment_rule": "tags:'old'",
     "description": "[secops-dash] old text"},
    {"id": "g4", "name": "Auto Role-Gone", "group_type": "dynamic", "assignment_rule": "tags:'x'",
     "description": "[secops-dash] hosts tagged x"},
]
FMG_MODE = "ok"   # "fail": HTTP 401; "empty": no VIPs at all   # True: the watch's Spotlight query gets a 403 (e.g. a scope removed)
# Discover's managed-host records for the internet-exposure filter
MANAGED_EXPOSED = [{"id": "m1", "aid": "aid2", "entity_type": "managed", "internet_exposure": "Yes"}]

CLOSED_VULNS = [
    _vuln("v5", "aid2", "CVE-2022-1111", "HIGH", 7.5, "closed", created=20, updated=3, closed=3),
]

IDENTITY_PAGES = [
    {"nodes": [
        {"entityId": "e1", "primaryDisplayName": "Svc Backup", "secondaryDisplayName": "svc_backup@rvh.local",
         "type": "USER", "riskScore": 0.81, "riskScoreSeverity": "HIGH",
         "riskFactors": [{"type": "STALE_ACCOUNT", "severity": "MEDIUM"}, {"type": "WEAK_PASSWORD", "severity": "HIGH"}],
         "accounts": [{"domain": "RVH.LOCAL", "samAccountName": "svc_backup", "ou": "rvh.local/Service Accounts",
                       "enabled": True, "creationTime": iso(2000), "passwordAttributes": {"lastChange": iso(900)},
                       "userAccountControlFlags": ["NORMAL_ACCOUNT", "DONT_EXPIRE_PASSWORD"]}]},
    ], "pageInfo": {"hasNextPage": True, "endCursor": "c1"}},
    {"nodes": [
        {"entityId": "e2", "primaryDisplayName": "Jo Nurse", "secondaryDisplayName": "jo@lakesidehealth.test",
         "type": "USER", "riskScore": 0.4, "riskScoreSeverity": "MEDIUM",
         "riskFactors": [{"type": "PASSWORD_NEVER_EXPIRES", "severity": "LOW"}],
         "accounts": [{"domain": "LKH.LOCAL", "samAccountName": "jnurse", "ou": "OU=Lakeside,DC=lkh,DC=local",
                       "enabled": True, "title": "Registered Nurse", "department": "Ward 3",
                       "expirationTime": iso(-90), "userAccountControlFlags": ["NORMAL_ACCOUNT"],
                       "mostRecentActivity": iso(2)}]},
        {"entityId": "e3", "primaryDisplayName": "Who Knows", "secondaryDisplayName": None, "type": "USER",
         "riskScore": 0.1, "riskScoreSeverity": "LOW", "riskFactors": [], "accounts": []},
        # a Riverside staff member's VPN-only account in the shared domain
        {"entityId": "e4", "primaryDisplayName": "Ann Nurse", "secondaryDisplayName": "ann@riversidehealth.test",
         "type": "USER", "riskScore": 0.2, "riskScoreSeverity": "LOW", "riskFactors": [],
         "accounts": [{"domain": "SHARED.LOCAL", "samAccountName": "ann.vpn", "ou": "shared.local/RVH/Users",
                       "enabled": True, "containingGroupEntities": [{"primaryDisplayName": "SSL-VPN-Standard-User"}]}]},
        # cloud-only (Entra) account, disabled there: no AD descriptor at all
        {"entityId": "e5", "primaryDisplayName": "Pat Cloud", "secondaryDisplayName": "pat@lakesidehealth.test",
         "type": "USER", "riskScore": 0.1, "riskScoreSeverity": "LOW", "riskFactors": [],
         "accounts": [{"__typename": "AzureSsoUserAccountDescriptor", "enabled": False,
                       "creationTime": iso(400), "mostRecentActivity": iso(120)}]},
    ], "pageInfo": {"hasNextPage": False, "endCursor": None}},
]

def _tag(name):
    return [{"tagId": f"t-{name}", "name": name, "tagAssignmentMethod": "Manual"}]


HADRIAN_ASSETS = [
    {"assetId": "a1", "value": "portal.riversidehealth.test", "platformAssetType": "Domain",
     "detectedOnUtc": iso(90), "lastSeenAtUtc": iso(0), "tags": _tag("RVH"),
     "services": [{"assetId": "svc1", "value": "portal.riversidehealth.test:443", "port": 443,
                   "ipAsset": {"assetId": "ip1", "value": "203.0.113.5"}}]},
    {"assetId": "a2", "value": "vpn.lakesidehealth.test", "platformAssetType": "Domain",
     "detectedOnUtc": iso(60), "lastSeenAtUtc": iso(0), "tags": [],   # untagged: site from apex domain
     "services": [{"assetId": "svc2", "value": "vpn.lakesidehealth.test:443", "port": 443,
                   "ipAsset": {"assetId": "ip2", "value": "198.51.100.7"}},
                  {"assetId": "svc3", "value": "vpn.lakesidehealth.test:10443", "port": 10443,
                   "ipAsset": {"assetId": "ip2", "value": "198.51.100.7"}}]},
    {"assetId": "a3", "value": "old.riversidehealth.test", "platformAssetType": "Domain",
     "detectedOnUtc": iso(400), "lastSeenAtUtc": iso(200), "tags": _tag("zzArchive")},   # archived: skipped
]
HADRIAN_RISKS = [
    {"id": "r1", "title": "Unpatched Apache Log4j - Actively Exploited", "riskSeverity": "Critical",
     "activityStatus": "Open", "status": "New", "riskType": "UnpatchedTechnology", "riskVisibility": "Visible",
     "primaryCategory": {"id": "unpatched-technology"}, "created": iso(5), "lastSeen": iso(0), "resolvedOn": None},
    {"id": "r2", "title": "Expired TLS certificate", "riskSeverity": "Medium", "activityStatus": "Closed",
     "status": "NotFound", "riskType": "Potential", "riskVisibility": "Visible", "primaryCategory": {"id": "tls-ssl"},
     "created": iso(40), "lastSeen": iso(2), "resolvedOn": iso(2)},
    {"id": "r3", "title": "Infostealer Infection: someone@riversidehealth.test compromised", "riskSeverity": "Low",
     "activityStatus": "Open", "status": "Reopened", "riskType": "InfectedDevice", "riskVisibility": "Visible",
     "primaryCategory": {"id": "leaked-credentials"}, "created": iso(12), "lastSeen": iso(0), "resolvedOn": None},
    {"id": "r4", "title": "Missing DMARC record", "riskSeverity": "Low", "activityStatus": "Open", "status": "New",
     "riskType": "Potential", "riskVisibility": "Visible", "primaryCategory": {"id": "email-security"},
     "created": iso(3), "lastSeen": iso(0), "resolvedOn": None},   # only on the archived asset: skipped
    # Ignored in the console because Hadrian can't validate the fix: it stays Visible with
    # activityStatus Ignored, and the rescan can set status NotFound + resolvedOn. r5's fix was
    # validated by hand (a "Validated:" comment); r6 only has a vendor's "patched" note.
    {"id": "r5", "title": "Unauthenticated RCE in PHP (version unverifiable)", "riskSeverity": "Critical",
     "activityStatus": "Ignored", "status": "NotFound", "riskType": "Verified", "riskVisibility": "Visible",
     "primaryCategory": {"id": "unpatched-technology"}, "created": iso(30), "lastSeen": iso(20),
     "resolvedOn": iso(18)},
    {"id": "r6", "title": "Unauthenticated RCE in PHP (version unverifiable)", "riskSeverity": "Critical",
     "activityStatus": "Ignored", "status": "NotFound", "riskType": "Verified", "riskVisibility": "Visible",
     "primaryCategory": {"id": "unpatched-technology"}, "created": iso(30), "lastSeen": iso(20),
     "resolvedOn": iso(18)},
]
# GET /risks/{id}: the list has no asset link, the detail's relatedAssets does
HADRIAN_RISK_ASSET = {"r1": "a1", "r2": "a2", "r3": "a1", "r4": "a3", "r5": "a2", "r6": "a2"}


def _comment(cid, rid, text, days_ago, mention=False):
    parts = ([{"type": "Mention", "userId": "u9"}] if mention else []) + [{"type": "Text", "text": text}]
    return {"id": cid, "resourceId": rid, "resourceType": "Risk", "commentParts": parts,
            "createdAt": iso(days_ago), "author": {"userId": "u1", "userIdType": "User", "name": "Analyst"},
            "mentionedUsers": []}


# GET /risks/{id}/comments (same {totalCount, offset(page index), pageSize, items} wrapper)
HADRIAN_COMMENTS = {
    "r5": [_comment("c1", "r5", "Reported as patched by vendor - validation required.", 25),
           _comment("c2", "r5", "validated: version checked on the host, ticket REQ-1", 15),
           _comment("c3", "r5", "Validated: rechecked after reboot", 10)],
    "r6": [_comment("c4", "r6", "Reported as patched by vendor - Validation required.", 25),
           _comment("c5", "r6", "Not validated: waiting on the vendor", 20)],
}

AD = ["Active Directory"]
PASSIVE = ["Falcon passive discovery"]
DISCOVER = [   # Discover "unmanaged" records, one per classify_unmanaged() class worth testing
    {"id": "u1", "hostname": None, "entity_type": "unmanaged", "current_local_ip": "10.1.5.5", "platform_name": "Linux",
     "data_providers": PASSIVE, "mac_addresses": ["a4:bb:6d:00:00:01"], "system_manufacturer": "Dell Inc.",
     "last_seen_timestamp": iso(1), "first_seen_timestamp": iso(10)},                                # network_device, site via CIDR
    {"id": "u2", "hostname": "RVH-WS99$", "entity_type": "unmanaged", "data_providers": AD, "machine_domain": "rvh.local",
     "ous": ["Workstations"], "os_version": "Windows 11", "ad_user_account_control": 4096, "account_enabled": "Yes",
     "creation_timestamp": iso(200), "last_seen_timestamp": iso(1), "descriptions": ["Dell Latitude"]},  # workstation_no_sensor
    {"id": "u3", "hostname": "RVHSQL_GMSA$", "entity_type": "unmanaged", "data_providers": AD,
     "machine_domain": "rvh.local", "ad_user_account_control": 4096, "account_enabled": "Yes",
     "last_seen_timestamp": iso(1)},                                                                  # service_account
    {"id": "u4", "hostname": "RVH-WS01$", "entity_type": "unmanaged", "data_providers": AD, "machine_domain": "rvh.local",
     "os_version": "Windows 11", "ad_user_account_control": 4096, "account_enabled": "Yes",
     "last_seen_timestamp": iso(0)},                                                                  # duplicate_of_managed (aid1)
    {"id": "u5", "hostname": None, "entity_type": "unmanaged", "data_providers": PASSIVE, "current_local_ip": "172.16.9.9",
     "mac_addresses": ["00:50:56:99:00:01"], "system_manufacturer": "VMware, Inc.", "discoverer_aids": ["aid2"],
     "last_seen_timestamp": iso(0)},                                                                  # vmware_nic, site via discoverer
    {"id": "u6", "hostname": "RVHAPP02$", "entity_type": "unmanaged", "data_providers": AD, "machine_domain": "rvh.local",
     "ous": ["Departed Service", "Servers"], "os_version": "Windows Server 2019", "ad_user_account_control": 4096,
     "account_enabled": "Yes", "last_seen_timestamp": iso(2)},                                        # out_of_scope
    {"id": "u7", "hostname": None, "entity_type": "unmanaged", "data_providers": PASSIVE, "current_local_ip": "10.1.9.9",
     "mac_addresses": ["00:50:56:AA:BB:01"], "system_manufacturer": "VMware, Inc.",
     "last_seen_timestamp": iso(0)},                                                                  # secondary_ip_of_managed (aid1's MAC)
    {"id": "u8", "hostname": "RANDOM01$", "entity_type": "unmanaged", "data_providers": AD, "machine_domain": "rvh.local",
     "os_version": "Windows 11", "ad_user_account_control": 4096, "account_enabled": "Yes",
     "last_seen_timestamp": iso(1)},      # duplicate_of_managed (aid3): logging on 19 days after its sensor went quiet
]

def _mail(rcpt, *, incoming=True, internal=False, scl="1", ap="clean", quarantined=False, restored=False, hours=3):
    return {"received": NOW - dt.timedelta(hours=hours), "entityPayload.origRecipient": rcpt,
            "entityPayload.isIncoming": incoming, "entityPayload.isInternal": internal,
            "entityPayload.saasSpamVerdict": scl, "entitySecurityResult.combinedVerdict.ap": ap,
            "entityPayload.isQuarantined": quarantined, "entityPayload.isRestored": restored,
            "entityPayload.isRestoreRequested": False, "entityPayload.isRestoreDeclined": False,
            "entityPayload.mode": "inline"}


# Emails for HEC entity search (/v1.0/search/query), which the funnel
# collector only ever counts (responseEnvelope.recordsNumber).
HEC_MAIL = [
    _mail("nurse@riversidehealth.test"),                                            # clean, delivered
    _mail("ward@riversidehealth.test", scl="5", ap="graymail", quarantined=True),     # MS junk, CP quarantined
    _mail("ed@riversidehealth.test", scl="9", ap="spam", quarantined=True),           # MS quarantined
    _mail("ed@riversidehealth.test", ap="phishing", quarantined=True, restored=True),  # phishing, later released
    _mail("jo@lakesidehealth.test"),
    _mail("jo@lakesidehealth.test", incoming=False, internal=True),                  # internal, counted separately
    _mail("someone@unmapped.test"),                                                  # no site -> Ungrouped
]


def hec_count(rd):
    f = rd.get("entityFilter") or {}
    lo, hi = dt.datetime.fromisoformat(f["startDate"].replace("Z", "+00:00")), \
        dt.datetime.fromisoformat(f["endDate"].replace("Z", "+00:00"))
    n = 0
    for m in HEC_MAIL:
        if not lo <= m["received"] <= hi:
            continue
        ok = True
        for x in rd.get("entityExtendedFilter") or []:
            v, want, op = m.get(x["saasAttrName"]), str(x["saasAttrValue"]).lower(), x["saasAttrOp"]
            v = str(v).lower()
            ok &= (v == want) if op == "is" else (v != want) if op == "isNot" else (want in v) if op == "contains" else False
        n += ok
    return n


HEC_PAGES = [
    [{"eventId": "h1", "type": "phishing", "severity": "4", "state": "remediated", "saas": "office365_emails",
      "eventCreated": iso(1), "senderAddress": "evil@bad.example",
      "description": "Phishing email sent from evil@bad.example to nurse@riversidehealth.test was quarantined",
      "actions": [{"actionType": "quarantine"}], "entityLink": "https://portal/e/h1"}],
    [{"eventId": "h2", "type": "malware", "severity": "5", "state": "detected", "saas": "office365_emails",
      "eventCreated": iso(0, 3), "senderAddress": "x@spam.example",
      "data": {"recipients": ["ward@lakesidehealth.test"]}, "actions": []}],
    [{"eventId": "h3", "type": "dlp", "severity": "3", "state": "detected", "saas": "office365_emails",
      "eventCreated": iso(0, 1), "senderAddress": "clerk@riversidehealth.test",
      "description": "Outbound DLP match: clerk@riversidehealth.test sent a file with sensitive customer "
                      "records to personal@gmail.com",
      "actions": [], "entityLink": "https://portal/e/h3"}],
]

DMARC_HITS = [
    {"date_begin": iso(1), "header_from": "riversidehealth.test", "source_ip_address": "40.107.1.1",
     "source_base_domain": "outlook.com", "source_name": "Microsoft", "message_count": 1000,
     "passed_dmarc": True, "spf_aligned": True, "dkim_aligned": True, "disposition": "none", "org_name": "google.com"},
    {"date_begin": iso(1), "header_from": "riversidehealth.test", "source_ip_address": "185.1.1.1",
     "source_base_domain": "spoofer.example", "message_count": 37, "passed_dmarc": False,
     "spf_aligned": False, "dkim_aligned": False, "disposition": "reject", "org_name": "Yahoo"},
    {"date_begin": iso(2), "header_from": "lakesidehealth.test", "source_ip_address": "40.107.1.2",
     "message_count": 500, "passed_dmarc": "true", "spf_aligned": "true", "dkim_aligned": "false",
     "disposition": "none", "org_name": "google.com"},
]

# ---- removable media (falcon_usb): NG-SIEM search rows, user lookup, ODS scans
def _local_ms(days_ago, hour):
    d = (dt.datetime.now().astimezone() - dt.timedelta(days=days_ago)).replace(hour=hour, minute=0, second=0,
                                                                                microsecond=0)
    return str(int(d.timestamp() * 1000))


def _usb(ts, aid, host, user, name, path, size, ftype, make="Kingston", model="DataTraveler", serial="SER1"):
    return {"@timestamp": ts, "aid": aid, "ComputerName": host, "UserName": user, "FileName": name,
            "FilePath": path, "Size": str(size), "writtenFileType": ftype, "ConnectionType": "USB",
            "DeviceManufacturer": make, "DeviceProduct": model, "DeviceSerialNumber": serial,
            "event_platform": "Win"}


USB_EVENTS = [
    _usb(_local_ms(1, 10), "aid1", "RVH-WS01", "RVH\\jnurse", "Patient list.xlsx",
         "\\Device\\HarddiskVolume5\\Ward\\Exports\\", 50000, "MS Xlsx File"),
    _usb(_local_ms(1, 10), "aid1", "RVH-WS01", "RVH\\jnurse", "~$Patient list.xlsx",
         "\\Device\\HarddiskVolume5\\Ward\\Exports\\", 165, "Generic File"),
    _usb(_local_ms(1, 11), "aid1", "RVH-WS01", "jnurse", "mail.pst", "\\Device\\HarddiskVolume5\\", 2147483648,
         "Generic File"),
    _usb(_local_ms(1, 12), "aid1", "RVH-WS01", "jnurse", "icon1.png",
         "\\Device\\HarddiskVolume5\\App\\Portable\\res\\", 3000, "Png File"),
    _usb(_local_ms(1, 12), "aid1", "RVH-WS01", "jnurse", "icon2.png",
         "\\Device\\HarddiskVolume5\\App\\Portable\\res\\", 4000, "Png File"),
    _usb(_local_ms(1, 13), "aid1", "RVH-WS01", "bsmith", "roster.docx", "\\Device\\HarddiskVolume5\\", 20000,
         "MS Docx File"),
    _usb(_local_ms(2, 9), "aid2", "LKH-SRV01", "--", "backup.zip", "\\Device\\HarddiskVolume3\\", 900000,
         "Zip File", make="NA", model="NA", serial="--"),
]
def _local_ms_at(days_ago, hour, minute, second=0):
    d = (dt.datetime.now().astimezone() - dt.timedelta(days=days_ago)).replace(hour=hour, minute=minute,
                                                                                second=second, microsecond=0)
    return str(int(d.timestamp() * 1000))


def _blk(ts, name, aid, instance, user=None, make="SanDisk", model="Cruzer Blade"):
    e = {"@timestamp": ts, "EventName": name, "aid": aid, "DeviceInstanceId": instance,
         "DeviceManufacturer": make, "DeviceProduct": model, "event_platform": "Win"}
    if user is not None:
        e["UserName"] = user
    return e


# Device Control events (usb_blocks.cql). jnurse's stick: two interface events in one minute, then a second
# plug-in -> 3 events, 2 attempts. A serial-less device (Windows-made instance id) on the same PC, monitor-only.
USB_BLOCK_EVENTS = [
    _blk(_local_ms_at(1, 9, 15, 5), "DcUsbDeviceBlocked", "aid1", "USB\\VID_0781&PID_5567\\BLK0001", "RVH\\jnurse"),
    _blk(_local_ms_at(1, 9, 15, 40), "DcUsbDeviceBlocked", "aid1", "USB\\VID_0781&PID_5567\\BLK0001", "RVH\\jnurse"),
    _blk(_local_ms_at(1, 9, 40), "DcUsbDeviceBlocked", "aid1", "USB\\VID_0781&PID_5567\\BLK0001", "jnurse"),
    _blk(_local_ms_at(1, 11, 0), "DcUsbDevicePolicyViolation", "aid1", "USB\\VID_1234&PID_ABCD&MI_00\\7&2a1b&0&0000",
         make="NA", model="NA"),
    _blk(_local_ms_at(2, 14, 0), "DcUsbDeviceBlocked", "aid2", "USB\\VID_0951&PID_1666\\BLK0002", "LKH\\bsmith",
         make="Kingston", model="DataTraveler"),
    _blk(_local_ms_at(2, 14, 1), "DcUsbDeviceConnected", "aid2", "USB\\VID_0951&PID_1666\\BLK0002"),  # not a block
]
USB_JOBS = {}
USER_LOOKUP_CSV = ("user.active_directory.samaccountname,user.full_name,user.title,user.department,"
                   "user.active_directory.is_enabled\n"
                   "jnurse,Jo Nurse,Registered Nurse,Ward 3,true\n"
                   "jnurse,Jo Nurse (old),,,false\n")
USB_SCANS = [
    {"id": "sc_usb1", "hosts": ["aid1"], "created_on": iso(1), "scan_completed_on": iso(1), "last_updated": iso(1),
     "status": "completed", "initiated_from": "auto_usb", "scan_inclusions": ["D:"],
     "filecount": {"traversed": 120, "scanned": 40, "malicious": 1, "quarantined": 1}},
    {"id": "sc_usb2", "hosts": ["aid2"], "created_on": iso(2), "last_updated": iso(2), "status": "incomplete",
     "initiated_from": "auto_usb", "scan_inclusions": ["E:"],
     "filecount": {"traversed": 10, "scanned": 0, "malicious": 0, "quarantined": 0}},
]

# LogicMonitor: /lm/santaba/rest/device/devices, LMv1-signed with access key "lk".
def _lmp(**kw):
    return [{"name": k.replace("__", "."), "value": v} for k, v in kw.items()]


LM_KEY = "lk"
LM_DEVICES = [
    {"id": 101, "displayName": "lkh-srv01.lakeside.test", "name": "10.9.0.4", "deviceType": 0, "hostStatus": "normal",
     "createdOn": 1700000000, "lastDataTime": 1790000000,
     "systemProperties": _lmp(system__hostname="10.9.0.4", system__sysname="LKH-SRV01", system__ips="10.9.0.4",
                              system__categories="MSSQL,WSFC_Node", system__model="Virtual Machine"),
     "autoProperties": _lmp(auto__os__version__description="Windows Server 2019 Standard"),
     "customProperties": _lmp(sccm__updateGroup="Servers (Tier 1)", sccm__deploymentStartRaw="11/11/2026 19:00:00",
                              sccm__deploymentDeadlineRaw="11/13/2026 07:00:00", org__class="Server Endpoints",
                              org__managedBy="Power BI"),
     "inheritedProperties": _lmp(wmi__pass="********", snmp__community="********")},
    {"id": 102, "displayName": "RVH-APP02", "name": "rvh-app02.rvh.local", "deviceType": 0, "hostStatus": "normal",
     "createdOn": 1700000000, "lastDataTime": 1790000000,
     "systemProperties": _lmp(system__hostname="rvh-app02.rvh.local", system__ips="10.1.5.6,10.1.5.7"),
     "autoProperties": _lmp(auto__os__domain="rvh.local"),
     "customProperties": _lmp(sccm__updateGroup="Regional Servers (Tier 2 - Group b)",
                              sccm__deploymentStartRaw="11/19/2026 20:00:00",
                              sccm__deploymentDeadlineRaw="not a date", snmp__community="********"),
     "inheritedProperties": _lmp(wmi__pass="********")},
    {"id": 103, "displayName": "192.0.2.10", "name": "192.0.2.10", "deviceType": 0, "hostStatus": "dead",
     "createdOn": 1700000000, "lastDataTime": 0,
     "systemProperties": _lmp(system__hostname="192.0.2.10", system__categories="snmp,Cisco"),
     "autoProperties": [], "customProperties": [], "inheritedProperties": []},
    {"id": 104, "displayName": "LKH-FS01", "name": "lkh-fs01", "deviceType": 0, "hostStatus": "normal",
     "systemProperties": _lmp(system__hostname="lkh-fs01"), "autoProperties": [],
     "customProperties": _lmp(sccm__updateGroup="File Servers", sccm__deploymentStartRaw="11/19/2026 20:00:00",
                              sccm__deploymentDeadlineRaw="11/24/2026 09:00:00"),
     "inheritedProperties": []},
    # the same server again (e.g. monitored by its cluster/IP entry): no SCCM group, two teams
    {"id": 105, "displayName": "LKH-SRV01", "name": "10.9.0.40", "deviceType": 0, "hostStatus": "normal",
     "systemProperties": _lmp(system__hostname="10.9.0.40"), "autoProperties": [],
     "customProperties": _lmp(org__managedBy="Systems, Cyber"), "inheritedProperties": []},
]


LM_GROUPS = [
    {"id": 1, "name": "", "fullPath": "", "numOfHosts": 5, "numOfDirectHosts": 0, "appliesTo": ""},
    {"id": 2, "name": "SQL", "fullPath": "Servers/SQL", "numOfHosts": 1, "numOfDirectHosts": 1,
     "appliesTo": 'hasCategory("MSSQL")'},
    {"id": 3, "name": "Empty", "fullPath": "Servers/Empty", "numOfHosts": 0, "numOfDirectHosts": 0, "appliesTo": ""},
]


def lm_signature_ok(header, method, resource, body=""):
    import base64, hashlib, hmac
    try:
        scheme, rest = header.split(" ", 1)
        access_id, sig, ts = rest.split(":")
    except ValueError:
        return False
    want = base64.b64encode(hmac.new(LM_KEY.encode(), (method + ts + body + resource).encode(),
                                     hashlib.sha256).hexdigest().encode()).decode()
    return scheme == "LMv1" and access_id == "lid" and hmac.compare_digest(sig, want)


CALLS = []
DENY = set()   # paths that get Falcon's 403 'scope not permitted' (an API client missing a scope)
HEC_EDGE_BLOCK = False   # True: answer HEC API calls the way Check Point's CDN does when it blocks an IP
# Spotlight cursor drops: a cursor page (`after=`) for a created_timestamp window wider than this many
# hours answers 404 "Search context expired" the way Falcon does part-way through a long pull. None = never.
SPOTLIGHT_DROP_WIDER_THAN_H = None
SPOTLIGHT_DROP_UPDATED_WIDER_THAN_H = None   # the same for updated_timestamp windows (incremental / closed pulls)
SPOTLIGHT_TOTAL_EXTRA = 0   # added to meta.pagination.total (a count the windows can't reach)
EDGE_PAGE = ("<!DOCTYPE HTML PUBLIC \"-//W3C//DTD HTML 4.01 Transitional//EN\">\n<HTML><HEAD><TITLE>ERROR: The request "
             "could not be satisfied</TITLE></HEAD><BODY><H1>403 ERROR</H1>Request blocked.<HR noshade size=\"1px\">"
             "<PRE>Generated by cloudfront (CloudFront)\nRequest ID: mockCfId123==</PRE></BODY></HTML>")


class H(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _send(self, obj, code=200):
        b = json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(b)))
        self.end_headers()
        self.wfile.write(b)

    def _send_text(self, text, code=200):
        b = text.encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/octet-stream")
        self.send_header("Content-Length", str(len(b)))
        self.end_headers()
        self.wfile.write(b)

    def _send_html(self, text, code):
        b = text.encode("latin-1")
        self.send_response(code)
        self.send_header("Content-Type", "text/html; charset=iso-8859-1")
        self.send_header("Content-Length", str(len(b)))
        self.end_headers()
        self.wfile.write(b)

    def _body(self):
        n = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(n) if n else b""
        try:
            return json.loads(raw or b"{}")
        except ValueError:
            return parse_qs(raw.decode())

    def _deny(self, p):
        if p not in DENY:
            return False
        self._send({"meta": {"trace_id": "t"}, "errors": [{"code": 403, "message": "access denied, scope not permitted"}]}, 403)
        return True

    def _auth_ok(self):
        if (self.headers.get("Authorization") or "").startswith(("Bearer ", "ApiKey ", "Basic ")):
            return True
        return bool(self.headers.get("X-Api-Key"))  # Hadrian's real auth scheme: bare key, no Authorization header

    def do_DELETE(self):
        self._send({"succeeded": True})

    def do_GET(self):
        u = urlparse(self.path)
        q = parse_qs(u.query)
        p = u.path
        CALLS.append(("GET", p, q))
        if p.startswith("/hc/"):   # dead-man's-switch pings carry no auth
            return self._send_text("OK")
        if p.startswith("/adc/nitro/v1/config/"):
            if self.headers.get("X-NITRO-USER") != "u" or self.headers.get("X-NITRO-PASS") != "p":
                return self._send({"errorcode": 354, "message": "Invalid username or password"}, 401)
            res = p.rsplit("/", 1)[1]
            if res.endswith("_binding"):
                assert q.get("bulkbindings") == ["yes"], q
            if res not in NITRO:
                return self._send({"errorcode": 258, "message": "No such resource"}, 404)
            return self._send({"errorcode": 0, "message": "Done", "severity": "NONE", res: NITRO[res]})
        if p.startswith("/lm/santaba/rest/"):
            if not lm_signature_ok(self.headers.get("Authorization") or "", "GET", p[len("/lm/santaba/rest"):]):
                return self._send({"errorMessage": "Authentication failed", "errorCode": 1401}, 401)
            if self.headers.get("X-Version") != "3":
                return self._send({"status": 1401, "errmsg": "v1 envelope", "data": None})
            if p == "/lm/santaba/rest/device/devices":
                size, off = int(q["size"][0]), int(q.get("offset", ["0"])[0])
                return self._send({"total": len(LM_DEVICES), "items": LM_DEVICES[off:off + size],
                                   "searchId": None, "isMin": False})
            if p == "/lm/santaba/rest/device/groups":
                size, off = int(q["size"][0]), int(q.get("offset", ["0"])[0])
                return self._send({"total": len(LM_GROUPS), "items": LM_GROUPS[off:off + size],
                                   "searchId": None, "isMin": False})
            return self._send({"errorMessage": "not found"}, 404)
        if not self._auth_ok():
            return self._send({"error": "no auth"}, 401)
        if self._deny(p):
            return
        # ---- Falcon
        if p == "/falcon/devices/queries/devices-scroll/v1":
            if "offset" not in q:
                return self._send({"resources": ["aid1", "aid2"], "meta": {"pagination": {"offset": "tok2"}}})
            return self._send({"resources": ["aid3", "aid4"], "meta": {"pagination": {"offset": ""}}})
        if p == "/falcon/devices/combined/host-groups/v1":
            return self._send({"resources": HOST_GROUPS, "meta": {"pagination": {"total": len(HOST_GROUPS)}}})
        if p == "/falcon/discover/queries/hosts/v1" and "entity_type:'managed'" in q.get("filter", [""])[0]:
            return self._send({"resources": [d["id"] for d in MANAGED_EXPOSED],
                               "meta": {"pagination": {"total": len(MANAGED_EXPOSED)}}})
        if p == "/falcon/discover/queries/hosts/v1":
            return self._send({"resources": [d["id"] for d in DISCOVER], "meta": {"pagination": {"total": len(DISCOVER)}}})
        if p == "/falcon/discover/entities/hosts/v1":
            want = set(q.get("ids", []))
            return self._send({"resources": [d for d in DISCOVER + MANAGED_EXPOSED if d["id"] in want]})
        if p == "/falcon/spotlight/combined/installed-patches/v1":
            if PATCHES_FAIL:
                return self._send({"errors": [{"code": 400, "message": "invalid filter"}]}, 400)
            want = set(re.findall(r"'([^']+)'", q.get("filter", [""])[0]))
            data = [r for r in INSTALLED_PATCHES if not want or r["aid"] in want]
            return self._send({"resources": data, "meta": {"pagination": {"after": ""}}})
        if p == "/falcon/spotlight/combined/vulnerabilities/v1":
            flt = q.get("filter", [""])[0]
            assert set(q.get("facet", [])) == {"cve", "host_info", "remediation"}, q
            if "cve.id:[" in flt:
                if CVE_WATCH_FAIL:
                    return self._send({"errors": [{"code": 403, "message": "access denied, authorization failed"}]},
                                      403)
                want = set(re.findall(r"'(CVE-[^']+)'", flt))
                data = [v for v in WATCH_VULNS if v["cve"]["id"] in want]
            else:
                data = CLOSED_VULNS if "closed" in flt else OPEN_VULNS
            # created_timestamp window, as the chunked full pull sends it: >='lo' and <'hi'
            lo = re.search(r"created_timestamp:>='([^']+)'", flt)
            hi = re.search(r"created_timestamp:<'([^']+)'", flt)
            if lo:
                data = [v for v in data if v["created_timestamp"] >= lo.group(1)]
            if hi:
                data = [v for v in data if v["created_timestamp"] < hi.group(1)]
            # updated_timestamp window, as the incremental and closed pulls send it
            ulo = re.search(r"updated_timestamp:>='([^']+)'", flt)
            uhi = re.search(r"updated_timestamp:<'([^']+)'", flt)
            if ulo:
                data = [v for v in data if v.get("updated_timestamp", "") >= ulo.group(1)]
            if uhi:
                data = [v for v in data if v.get("updated_timestamp", "") < uhi.group(1)]
            lim = int(q.get("limit", ["2"])[0])
            pag = {"limit": lim, "total": len(data) + SPOTLIGHT_TOTAL_EXTRA}
            if "after" not in q:
                return self._send({"resources": data[:lim],
                                   "meta": {"pagination": dict(pag, after="p2" if len(data) > lim else "")}})
            if SPOTLIGHT_DROP_WIDER_THAN_H is not None and lo and hi:
                width = (dt.datetime.strptime(hi.group(1), "%Y-%m-%dT%H:%M:%SZ")
                         - dt.datetime.strptime(lo.group(1), "%Y-%m-%dT%H:%M:%SZ"))
                if width > dt.timedelta(hours=SPOTLIGHT_DROP_WIDER_THAN_H):
                    return self._send({"meta": {"pagination": dict(pag, total=0, after="")}, "resources": [],
                                       "errors": [{"code": 404, "message":
                                                   "Search context expired, 'after' key no longer valid"}]}, 404)
            if SPOTLIGHT_DROP_UPDATED_WIDER_THAN_H is not None and ulo and uhi:
                width = (dt.datetime.strptime(uhi.group(1), "%Y-%m-%dT%H:%M:%SZ")
                         - dt.datetime.strptime(ulo.group(1), "%Y-%m-%dT%H:%M:%SZ"))
                if width > dt.timedelta(hours=SPOTLIGHT_DROP_UPDATED_WIDER_THAN_H):
                    return self._send({"meta": {"pagination": dict(pag, total=0, after="")}, "resources": [],
                                       "errors": [{"code": 404, "message":
                                                   "Search context expired, 'after' key no longer valid"}]}, 404)
            return self._send({"resources": data[lim:], "meta": {"pagination": dict(pag, after="")}})
        if p == "/falcon/discover/combined/applications/v1":
            assert "product_type_desc" in q["filter"][0], q
            if DISCOVER_FAIL:
                return self._send({"errors": [{"code": 500, "message": "internal error"}]}, 500)
            return self._send({"resources": DISCOVER_APPS, "meta": {"pagination": {"after": ""}}})
        if p == "/falcon/alerts/queries/alerts/v2":
            return self._send({"resources": ["al1", "al2", "al3"], "meta": {"pagination": {"total": 3}}})
        if p.startswith("/falcon/humio/api/v1/repositories/search-all/queryjobs/"):
            if USB_JOBS[p.rsplit("/", 1)[1]] == "proccand":
                return self._send({"done": True, "cancelled": False, "metaData": {}, "events": PROC_CAND_EVENTS})
            if USB_JOBS[p.rsplit("/", 1)[1]] == "proc":
                return self._send({"done": True, "cancelled": False, "metaData": {}, "events": PROC_EVENTS})
            if USB_JOBS[p.rsplit("/", 1)[1]] == "listen":
                return self._send({"done": True, "cancelled": False, "metaData": {}, "events": LISTEN_EVENTS})
            job = USB_JOBS[p.rsplit("/", 1)[1]]
            src = USB_BLOCK_EVENTS if job[0] == "blocks" else USB_EVENTS
            lo, hi = job[1:]
            return self._send({"done": True, "cancelled": False, "metaData": {},
                               "events": [e for e in src if lo <= int(e["@timestamp"]) < hi]})
        if p == "/falcon/humio/api/v1/repositories/search-all/files/falconUserIdentityContext.csv":
            assert self.headers.get("Accept") == "application/octet-stream"
            return self._send_text(USER_LOOKUP_CSV)
        if p == "/falcon/ods/queries/scans/v1":
            assert "initiated_from:'auto_usb'" in q.get("filter", [""])[0], q
            off, lim = int(q.get("offset", ["0"])[0]), int(q.get("limit", ["100"])[0])
            ids = [x["id"] for x in USB_SCANS]
            return self._send({"resources": ids[off:off + lim], "meta": {"pagination": {"total": len(ids)}}})
        if p == "/falcon/ods/entities/scans/v2":
            want = set(q.get("ids", []))
            return self._send({"resources": [x for x in USB_SCANS if x["id"] in want]})
        # ---- Hadrian (real contract: /organizations/{id}/assets|risks, offset is a
        # PAGE INDEX not a row offset, wrapper is {totalCount, offset, pageSize, items})
        if "/hadrian/organizations/" in p and p.endswith("/comments"):
            rid = p.rsplit("/", 2)[1]
            data = HADRIAN_COMMENTS.get(rid, [])
            offset = int(q.get("offset", ["0"])[0])
            size = int(q.get("pageSize", ["50"])[0])
            return self._send({"totalCount": len(data), "offset": offset, "pageSize": size,
                               "items": data[offset * size: (offset + 1) * size]})
        # assumed shapes (unverified, 2026-12-17): only tools/hadrian_probe.py calls these
        if "/hadrian/organizations/" in p and "/cves/" in p and p.endswith("/assets"):
            return self._send({"totalCount": 1, "offset": 0, "pageSize": 100,
                               "items": [{k: HADRIAN_ASSETS[0][k] for k in ("assetId", "value", "platformAssetType")}]})
        if "/hadrian/organizations/" in p and p.endswith("/cves"):
            return self._send({"totalCount": 2, "offset": 0, "pageSize": 100,
                               "items": [{"id": "CVE-2024-4577", "vendor": "php", "product": "php"},
                                         {"id": "CVE-2021-44228", "vendor": "apache", "product": "log4j"}]})
        if "/hadrian/organizations/" in p and "/assets/" in p:
            tech = {"a1": [{"name": "PHP", "version": "8.1.2"}, {"name": "nginx"}, {"name": "Node.js"}],
                    "a2": [{"name": "FortiGate"}]}
            a = next((x for x in HADRIAN_ASSETS if x["assetId"] == p.rsplit("/", 1)[1]), None)
            if a is None:
                return self._send({"title": "Not Found"}, 404)
            return self._send(dict(a, technologies=tech.get(a["assetId"], [])))
        if "/hadrian/organizations/" in p and "/risks/" in p:
            rid = p.rsplit("/", 1)[1]
            r = next((x for x in HADRIAN_RISKS if x["id"] == rid), None)
            if r is None:
                return self._send({"title": "Not Found"}, 404)
            a = next(x for x in HADRIAN_ASSETS if x["assetId"] == HADRIAN_RISK_ASSET[rid])
            return self._send(dict(r, description=f"{r['title']} detail", remediation="Fix it",
                                   relatedAssets=[{k: a[k] for k in ("assetId", "value", "platformAssetType", "tags")}],
                                   relatedIssues=[]))
        if p.endswith("/assets") or p.endswith("/risks"):
            data = HADRIAN_ASSETS if p.endswith("assets") else HADRIAN_RISKS
            offset = int(q.get("offset", ["0"])[0])
            size = int(q.get("pageSize", ["1"])[0])
            chunk = data[offset * size: (offset + 1) * size]
            return self._send({"totalCount": len(data), "offset": offset, "pageSize": size, "items": chunk})
        # ---- Graph
        if p == "/graph/identityProtection/riskyUsers":
            if q.get("skip"):
                return self._send({"value": [{"id": "u2", "userPrincipalName": "b@lakesidehealth.test",
                                              "riskLevel": "medium", "riskState": "atRisk"}]})
            host = f"http://{self.headers['Host']}"
            return self._send({"value": [{"id": "u1", "userPrincipalName": "a@riversidehealth.test",
                                          "riskLevel": "high", "riskState": "confirmedCompromised",
                                          "riskLastUpdatedDateTime": iso(1)}],
                               "@odata.nextLink": f"{host}/graph/identityProtection/riskyUsers?skip=1"})
        if p == "/graph/identityProtection/riskDetections":
            return self._send({"value": [{"id": "d1", "userPrincipalName": "a@riversidehealth.test",
                                          "riskEventType": "unfamiliarFeatures", "riskLevel": "high",
                                          "riskState": "atRisk", "detectedDateTime": iso(1),
                                          "ipAddress": "1.2.3.4",
                                          "location": {"city": "Lagos", "countryOrRegion": "NG"}}]})
        if p == "/graph/auditLogs/signIns":
            def si(i, upn, code=0, app="Browser", risk="none", ca="notApplied", hours=2):
                return {"id": f"s{i}", "createdDateTime": iso(0, hours), "userPrincipalName": upn,
                        "status": {"errorCode": code}, "clientAppUsed": app,
                        "riskLevelDuringSignIn": risk, "conditionalAccessStatus": ca}
            if q.get("skip"):
                return self._send({"value": [si(4, "b@lakesidehealth.test"),
                                             si(5, "a@riversidehealth.test", code=53003, ca="failure")]})
            host = f"http://{self.headers['Host']}"
            return self._send({"value": [si(1, "a@riversidehealth.test"),
                                         si(2, "a@riversidehealth.test", code=500121, risk="hidden"),
                                         si(3, "c@riversidehealth.test", app="IMAP4", risk="high")],
                               "@odata.nextLink": f"{host}/graph/auditLogs/signIns?skip=1"})
        if p == "/graph/reports/authenticationMethods/userRegistrationDetails":
            return self._send({"value": [
                {"id": "m1", "userPrincipalName": "a@riversidehealth.test", "userType": "member",
                 "isMfaRegistered": True, "isMfaCapable": True, "methodsRegistered": ["microsoftAuthenticatorPush"]},
                {"id": "m2", "userPrincipalName": "c@riversidehealth.test", "userType": "member",
                 "isMfaRegistered": False, "isMfaCapable": False, "methodsRegistered": []},
                {"id": "m3", "userPrincipalName": "guest_x#EXT#@rvh.onmicrosoft.com", "userType": "guest",
                 "isMfaRegistered": False}]})
        return self._send({"error": f"unmocked GET {p}"}, 404)

    def do_PATCH(self):
        u = urlparse(self.path)
        p = u.path
        body = self._body()
        CALLS.append(("PATCH", p, body))
        if not self._auth_ok():
            return self._send({"error": "no auth"}, 401)
        if self._deny(p):
            return
        if p == "/falcon/devices/entities/devices/tags/v1":
            assert body["action"] in ("add", "remove") and body["device_ids"] and body["tags"], body
            return self._send({"resources": [{"device_id": d, "code": 200, "updated": True}
                                             for d in body["device_ids"]], "errors": []})
        if p == "/falcon/devices/entities/host-groups/v1":
            out = []
            for r in body["resources"]:
                gr = next(x for x in HOST_GROUPS if x["id"] == r["id"])
                gr.update({k: v for k, v in r.items() if k != "id"})
                out.append(gr)
            return self._send({"resources": out, "errors": []})
        return self._send({"error": "not found"}, 404)

    def do_POST(self):
        u = urlparse(self.path)
        p = u.path
        body = self._body()
        CALLS.append(("POST", p, body))
        if self._deny(p):
            return
        if p == "/falcon/oauth2/token":
            return self._send({"access_token": "tok", "expires_in": 1799})
        if p == "/falcon/devices/entities/host-groups/v1":
            out = []
            for r in body["resources"]:
                assert r["group_type"] == "dynamic" and r["name"] and r["assignment_rule"], r
                gr = dict(r, id=f"g{len(HOST_GROUPS) + 1}")
                HOST_GROUPS.append(gr)
                out.append(gr)
            return self._send({"resources": out, "errors": []})
        if p == "/fmg/jsonrpc":
            if FMG_MODE == "fail" or self.headers.get("Authorization") != "Bearer fk":
                return self._send({"error": "unauthorized"}, 401)
            prm = body["params"][0]
            assert body["method"] == "get" and prm.get("verbose") == 1, body
            url = prm["url"]
            ok = lambda data: self._send({"id": body["id"], "result": [  # noqa: E731
                {"status": {"code": 0, "message": "OK"}, "url": url, "data": data}]})
            if url == "/pm/config/adom/root/obj/firewall/vip":
                return ok([] if FMG_MODE == "empty" else FMG_VIPS)
            if url == "/pm/config/adom/root/obj/firewall/vipgrp":
                return ok(FMG_VIPGRP)
            if url == "/pm/config/adom/root/obj/firewall/address":
                return ok(FMG_ADDRS)
            if url == "/pm/config/adom/root/obj/firewall/addrgrp":
                return ok(FMG_ADDRGRP)
            if url == "/pm/config/adom/root/obj/firewall/service/custom":
                return ok(FMG_SERVICES)
            if url == "/pm/config/adom/root/obj/firewall/service/group":
                return ok(FMG_SERVICE_GROUPS)
            if url == "/pm/pkg/adom/root":
                return ok(FMG_PKGS)
            m = re.match(r"^/pm/config/adom/root/pkg/(.+)/firewall/policy$", url)
            if m and m.group(1) in FMG_POLICIES:
                return ok(FMG_POLICIES[m.group(1)])
            return self._send({"id": body["id"], "result": [{"status": {"code": -3, "message": "Object does not exist"},
                                                             "url": url}]})
        if p == "/pushover/1/messages.json":   # auth is the token in the form body
            assert body.get("token") and body.get("user") and body.get("message"), body
            return self._send({"status": 1, "request": "r1"})
        if p.endswith("/oauth2/v2.0/token"):
            return self._send({"access_token": "aztok", "expires_in": 3599})
        if p == "/hec/auth/external":
            assert body.get("clientId") and body.get("accessKey"), body
            return self._send({"success": True, "data": {"token": "hectok", "expiresIn": 1800}})
        if not self._auth_ok():
            return self._send({"error": "no auth"}, 401)
        if p == "/falcon/devices/entities/devices/v2":
            return self._send({"resources": [HOSTS[i] for i in body["ids"] if i in HOSTS]})
        if p == "/falcon/alerts/entities/alerts/v2":
            return self._send({"resources": [
                {"composite_id": "al1", "created_timestamp": iso(0, 5), "updated_timestamp": iso(0, 4),
                 "severity": 90, "severity_name": "Critical", "status": "new", "display_name": "Ransomware",
                 "tactic": "Impact", "technique": "Data Encrypted for Impact", "product": "epp",
                 "device": {"device_id": "aid1", "hostname": "RVH-WS01"}},
                {"composite_id": "al2", "created_timestamp": iso(0, 30), "updated_timestamp": iso(0, 6),
                 "severity": 50, "severity_name": "Medium", "status": "closed", "resolution": "false_positive",
                 "name": "Credential spray", "product": "idp", "user_name": "jo@lakesidehealth.test"},
                {"composite_id": "al3", "created_timestamp": iso(1), "updated_timestamp": iso(1),
                 "severity": 30, "severity_name": "Low", "status": "new", "display_name": "OnDemandScanPupAdwareHash",
                 "product": "epp", "type": "ods", "scan_id": "sc_usb1", "filename": "setup.exe",
                 "filepath": "D:\\setup.exe", "quarantined": True,
                 "device": {"device_id": "aid1", "hostname": "RVH-WS01"}},
            ]})
        if p == "/falcon/humio/api/v1/repositories/search-all/queryjobs":
            jid = f"job{len(USB_JOBS) + 1}"
            if "Network(Listen|Accept)" in body["queryString"]:   # collectors/listening_ports.py
                assert "in(field=aid" in body["queryString"] and "groupBy([aid, #event_simpleName, LocalPort, " \
                    "Protocol]" in body["queryString"], body
                USB_JOBS[jid] = "listen"
                return self._send({"id": jid})
            if "ProcessRollup2" in body["queryString"] and "in(field=aid" in body["queryString"]:   # --candidates
                assert "groupBy([aid, FileName]" in body["queryString"] and '"aid2"' in body["queryString"] \
                    and '"aid1"' not in body["queryString"], body
                USB_JOBS[jid] = "proccand"
                return self._send({"id": jid})
            if "ProcessRollup2" in body["queryString"]:   # tools/role_probe.py: role processes
                assert "groupBy([aid, FileName]" in body["queryString"] and '"w3wp.exe"' in body["queryString"], body
                USB_JOBS[jid] = "proc"
                return self._send({"id": jid})
            if "DcUsbDeviceBlocked" in body["queryString"] and "IsOnRemovableDisk" not in body["queryString"]:
                assert "DcUsbDevicePolicyViolation" in body["queryString"] and "//" not in body["queryString"], body
                USB_JOBS[jid] = ("blocks", body["start"], body["end"])
                return self._send({"id": jid})
            assert "IsOnRemovableDisk=1" in body["queryString"] and "//" not in body["queryString"], body
            USB_JOBS[jid] = ("writes", body["start"], body["end"])
            return self._send({"id": jid})
        if p == "/falcon/identity-protection/combined/graphql/v1":
            assert "entities(" in body["query"] and "__TYPES__" not in body["query"], body
            page = 1 if (body.get("variables") or {}).get("after") == "c1" else 0
            return self._send({"data": {"entities": IDENTITY_PAGES[page]}})
        if HEC_EDGE_BLOCK and p.startswith("/hec/app/"):
            return self._send_html(EDGE_PAGE, 403)
        if p == "/hec/app/hec-api/v1.0/search/query":
            return self._send({"responseEnvelope": {"recordsNumber": hec_count(body["requestData"])},
                               "responseData": []})
        if p == "/hec/app/hec-api/v1.0/event/query":
            assert self.headers.get("x-av-req-id")
            rd = body["requestData"]
            assert rd.get("startDate") and rd.get("endDate"), rd
            scroll = rd.get("scrollId")
            i = (int(scroll[1:]) + 1) if scroll else 0
            next_scroll = f"s{i}" if i + 1 < len(HEC_PAGES) else None
            return self._send({"responseEnvelope": {"scrollId": next_scroll},
                               "responseData": HEC_PAGES[i]})
        if p.startswith("/la/workspaces/"):
            day = (NOW - dt.timedelta(days=1)).strftime("%Y-%m-%dT00:00:00Z")
            return self._send({"tables": [{"name": "PrimaryResult", "columns": [
                {"name": "day", "type": "datetime"}, {"name": "key", "type": "string"},
                {"name": "dimension", "type": "string"}, {"name": "value", "type": "long"}],
                "rows": [[day, "a@riversidehealth.test", "failure", 12],
                         [day, "b@riversidehealth.test", "failure", 3],
                         [day, "z@lakesidehealth.test", "success", 40]]}]})
        if p.startswith("/os/") and p.endswith("/_search"):
            return self._send({"_scroll_id": "sc1", "hits": {"hits": [{"_source": h} for h in DMARC_HITS[:2]]}})
        if p == "/os/_search/scroll":
            if body.get("scroll_id") == "sc1":
                return self._send({"_scroll_id": "sc2", "hits": {"hits": [{"_source": h} for h in DMARC_HITS[2:]]}})
            return self._send({"_scroll_id": "sc2", "hits": {"hits": []}})
        return self._send({"error": f"unmocked POST {p}"}, 404)


def start(port=8999):
    srv = ThreadingHTTPServer(("127.0.0.1", port), H)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    return srv
