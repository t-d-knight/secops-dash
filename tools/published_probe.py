#!/usr/bin/env python3
"""
Read-only check of the published-service sources (collectors.published_services):
runs each adapter, prints COUNTS only, writes nothing. Use it before enabling
the collector, and after changing a source's config.

  venv/bin/python3 tools/published_probe.py --config config.yaml
"""
import argparse
import collections
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import config as config_mod  # noqa: E402
from collectors.published import ADAPTERS, SCOPES  # noqa: E402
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
    ip_map = host_ip_map(pg_connect(cfg).cursor())
    rc = 0
    for src in sources:
        name = src.get("name") or src.get("type")
        adapter = ADAPTERS.get(str(src.get("type")))
        if adapter is None or not adapter.IMPLEMENTED:
            print(f"[{name}] type {src.get('type')!r}: {'unknown' if adapter is None else 'not built yet'}")
            rc = 1
            continue
        try:
            found = list(adapter.fetch(src, make_session(timeout=int(src.get("timeout", 120)),
                                                         verify=src.get("verify_tls", True)),
                                       lambda m: print(f"[{name}] {m}")))
        except Exception as e:
            print(f"[{name}] FAILED {type(e).__name__}: {str(e)[:400]}")
            rc = 1
            continue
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
        print(f"[{name}] rules: {len({(p.container, p.rule_id) for p in found})}, "
              f"objects: {len({p.object_name for p in found})}, containers: {len({p.container for p in found})}")
        print(f"[{name}] internal addresses: {len(ips)}, matched to a known server: "
              f"{sum(1 for i in ips if i in ip_map)}, with a Falcon sensor: "
              f"{sum(1 for i in ips if (ip_map.get(i) or (None, None))[1])}")
        notes = collections.Counter(p.note for p in found if p.note)
        for n, k in notes.items():
            print(f"[{name}] note x{k}: {n}")
    return rc


if __name__ == "__main__":
    sys.exit(main())
