#!/usr/bin/env python3
"""
Read-only check of the published-service sources (collectors.published_services):
runs each adapter, prints COUNTS only, writes nothing. Use it before enabling
the collector, and after changing a source's config.

  venv/bin/python3 tools/published_probe.py --config config.yaml
"""
import argparse
import collections
import ipaddress
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import config as config_mod  # noqa: E402
from collectors.published import ADAPTERS, REACHES, SCOPES, UNUSED_REASONS, Published, expand  # noqa: E402
from collectors.published_services import host_ip_map  # noqa: E402
from db import pg_connect  # noqa: E402
from http_client import make_session  # noqa: E402


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.strip().splitlines()[0])
    ap.add_argument("--config", default="config.yaml")
    args = ap.parse_args()
    cfg = config_mod.load_config(args.config)
    sources = ((cfg.get("collectors") or {}).get("published_services") or {}).get("sources") or []
    if not sources:
        print("no sources under collectors.published_services.sources")
        return 2
    cur = pg_connect(cfg).cursor()
    ip_map = host_ip_map(cur)
    cur.execute("SELECT DISTINCT unnest(ips) FROM external_assets WHERE NOT retired")
    scanned = {str(r[0]) for r in cur.fetchall()}
    rc = 0
    for src in sources:
        name = src.get("name") or src.get("type")
        adapter = ADAPTERS.get(str(src.get("type")))
        if adapter is None or not adapter.IMPLEMENTED:
            print(f"[{name}] type {src.get('type')!r}: {'unknown' if adapter is None else 'not built yet'}")
            rc = 1
            continue
        try:
            got = list(adapter.fetch(src, make_session(timeout=int(src.get("timeout", 120)),
                                                         verify=src.get("verify_tls", True)),
                                       lambda m: print(f"[{name}] {m}")))
        except Exception as e:
            print(f"[{name}] FAILED {type(e).__name__}: {str(e)[:400]}")
            rc = 1
            continue
        found = [p for p in got if isinstance(p, Published)]
        unused = collections.Counter(u.reason for u in got if not isinstance(u, Published))
        ips = {p.int_ip for p in found}
        by = collections.Counter(p.scope for p in found)
        print(f"[{name}] published services: {len(found)} ("
              + ", ".join(f"{sc} {by.get(sc, 0)}" for sc in SCOPES) + ")")
        hosts = collections.defaultdict(set)
        for p in found:
            if p.int_ip in ip_map:
                hosts[p.int_ip].add(SCOPES.index(p.scope))
        tags = collections.Counter(SCOPES[min(v)] for v in hosts.values())
        print(f"[{name}] matched addresses by broadest scope (what the Exposure- tags would say): "
              + ", ".join(f"{sc} {tags.get(sc, 0)}" for sc in SCOPES))
        by_reach = collections.Counter(p.reach for p in found)
        print(f"[{name}] by reach (interface the rule admits from): "
              + ", ".join(f"{r} {by_reach.get(r, 0)}" for r in REACHES))
        wan = [p for p in found if p.reach == "wan"]

        def _global(v):
            try:
                return any(ipaddress.ip_address(e).is_global for e in expand(v or ""))
            except ValueError:
                return False
        unseen = [p for p in wan if not any(e in scanned for e in expand(p.ext_ip or ""))]
        glob = sum(1 for p in unseen if _global(p.ext_ip))
        print(f"[{name}] WAN records: {len(wan)}; external address seen by the external scan (-> internet-facing): "
              f"{len(wan) - len(unseen)}; not seen (-> WAN available): {len(unseen)}, of which with a globally "
              f"routable external address: {glob}, private / none: {len(unseen) - glob}")
        print(f"[{name}] rules: {len({(p.container, p.rule_id) for p in found})}, "
              f"objects: {len({p.object_name for p in found})}, containers: {len({p.container for p in found})}")
        print(f"[{name}] internal addresses: {len(ips)}, matched to a known server: "
              f"{sum(1 for i in ips if i in ip_map)}, with a Falcon sensor: "
              f"{sum(1 for i in ips if (ip_map.get(i) or (None, None))[1])}")
        print(f"[{name}] NAT objects no enabled ACCEPT rule uses: {sum(unused.values())} ("
              + ", ".join(f"{r} {unused.get(r, 0)}" for r in UNUSED_REASONS) + ")")
        svc = collections.Counter(s.upper() for p in found for s in p.services)
        whole = sum(1 for p in found if not p.ext_port and not p.int_port and "ALL" in {s.upper() for s in p.services})
        print(f"[{name}] services read on {sum(1 for p in found if p.services)} of {len(found)} records; whole host "
              f"published (no port forward, service ALL): {whole}; commonest services: "
              + (", ".join(f"{s} {n}" for s, n in svc.most_common(8)) or "none"))
        allp = sum(1 for p in found if "all" in p.ports)
        print(f"[{name}] ports resolved (what the internal host should answer on): {sum(1 for p in found if p.ports and 'all' not in p.ports)}"
              f" of {len(found)} records; all ports: {allp}; unknown: {sum(1 for p in found if not p.ports)}")
        notes = collections.Counter(p.note for p in found if p.note)
        for n, k in notes.items():
            print(f"[{name}] note x{k}: {n}")
    return rc


if __name__ == "__main__":
    sys.exit(main())
