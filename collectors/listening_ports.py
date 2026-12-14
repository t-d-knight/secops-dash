#!/usr/bin/env python3
"""
Listening ports -> server_listen_ports: which ports the servers the firewall publishes to actually listen on,
or accept connections on, from Falcon's network events in NG-SIEM (NAT rule health, stage 2; read by view
published_checks, db_schema.py).

Each run searches since the last good run (first run / --full: lookback_days) for
  NetworkListenIP4 / IP6   a process started listening (LocalPort, Protocol)
  NetworkAcceptIP4 / IP6   an inbound connection was accepted on LocalPort
on the managed Falcon hosts holding an internal address published_services points at, or a front end's
backend address (front_end_services) (nothing else is searched), leaving out listeners bound to loopback only. Rows accumulate: a port keeps its first_seen and
gets last_seen = this run. A listener is only logged when its service starts, so a service running since
before the search window shows only once it restarts or takes a connection; published_checks waits for 30
days of history before calling a port "not seen".

ASSUMED, unverified against a live tenant: event names, the fields LocalPort / Protocol (6 = TCP, 17 = UDP) /
LocalAddressIP4 / LocalAddressIP6, and that NG-SIEM keeps these events (the run's stats count each kind, so
zero accepts or listens after a full day says one of these is wrong).

Config (collectors.listening_ports):
  enabled: true
  repository: "search-all"
  lookback_days: 7
  search_timeout_s: 600
Uses the crowdstrike API client: NG-SIEM (Event streams / Humio) read.
"""
import collections
from typing import Any, Dict, List

from collectors.base import RunContext, upsert_rows
from collectors.falcon_client import FalconClient
from collectors.falcon_usb import _search_day

NAME = "listening_ports"
PROTOCOLS = {"6": "tcp", "17": "udp", "132": "sctp"}
EVENTS = {"NetworkListenIP4": "listen", "NetworkListenIP6": "listen",
          "NetworkAcceptIP4": "accept", "NetworkAcceptIP6": "accept"}


def targets(cur) -> List[str]:
    """aids of managed Falcon hosts (seen in 30 days) holding an internal address something is published to,
    directly or as a backend of a front end (front_end_services)."""
    cur.execute("""SELECT DISTINCT a.source_asset_id FROM assets a
                   WHERE a.source = 'falcon' AND NOT a.retired AND a.last_seen > now() - interval '30 days'
                     AND (EXISTS (SELECT 1 FROM published_services p WHERE NOT p.retired AND p.int_ip = ANY(a.ips))
                          OR EXISTS (SELECT 1 FROM front_end_services f
                                     WHERE NOT f.retired AND f.backend_ip = ANY(a.ips)))
                   ORDER BY 1""")
    return [r[0] for r in cur.fetchall()]


def build_query(aids: List[str]) -> str:
    return ("#repo=base_sensor #event_simpleName=/^Network(Listen|Accept)IP[46]$/\n"
            f"| in(field=aid, values=[{', '.join(chr(34) + a + chr(34) for a in aids)}])\n"
            "| not LocalAddressIP4=/^127\\./\n"
            "| not LocalAddressIP6=\"::1\"\n"
            "| groupBy([aid, #event_simpleName, LocalPort, Protocol], function=count(as=events), limit=max)")


def rows_from(events: List[Dict[str, Any]], aids: List[str], seen_at) -> (List[Dict[str, Any]], Dict[str, int]):
    want = set(aids)
    out: Dict[tuple, Dict[str, Any]] = {}
    skipped: collections.Counter = collections.Counter()
    for e in events:
        kind = EVENTS.get(str(e.get("#event_simpleName") or e.get("event_simpleName") or ""))
        proto = PROTOCOLS.get(str(e.get("Protocol") or "").strip())
        try:
            port = int(str(e.get("LocalPort") or "").strip())
        except ValueError:
            port = None
        if e.get("aid") not in want or not kind or not proto or not port or not 0 < port < 65536:
            skipped["unreadable" if e.get("aid") in want else "not a target"] += 1
            continue
        k = (e["aid"], proto, port, kind)
        r = out.setdefault(k, {"aid": e["aid"], "protocol": proto, "port": port, "kind": kind, "events": 0,
                               "last_seen": seen_at})
        try:
            r["events"] += int(float(e.get("events") or e.get("_count") or 0))
        except ValueError:
            pass
    return list(out.values()), dict(skipped)


def run(ctx: RunContext) -> Dict[str, Any]:
    cur = ctx.conn.cursor()
    aids = targets(cur)
    stats: Dict[str, Any] = {"targets": len(aids)}
    if not aids:
        ctx.log("no managed Falcon host behind a published service: nothing to search")
        return stats
    lo = ctx.since(NAME, int(ctx.ccfg.get("lookback_days", 7)), overlap_hours=24)
    hi = ctx.run_started
    fc = FalconClient(ctx.cfg, ctx.ccfg)
    events = _search_day(fc, ctx.ccfg.get("repository", "search-all"), build_query(aids), lo, hi,
                         int(ctx.ccfg.get("search_timeout_s", 600)))
    rows, skipped = rows_from(events, aids, hi)
    upsert_rows(ctx.conn, "server_listen_ports", rows, ["aid", "protocol", "port", "kind"])
    ctx.conn.commit()
    stats.update({
        "window_hours": round((hi - lo).total_seconds() / 3600, 1), "result_rows": len(events),
        "ports": len(rows), "hosts_with_ports": len({r["aid"] for r in rows}),
        "by_kind": dict(collections.Counter(r["kind"] for r in rows)),
        "by_protocol": dict(collections.Counter(r["protocol"] for r in rows)),
    })
    if skipped:
        stats["skipped"] = skipped
    ctx.log(str(stats))
    return stats
