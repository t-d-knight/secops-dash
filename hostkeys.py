"""
Server keys across Falcon and LogicMonitor when a short hostname isn't unique.

Most of the code matches a Falcon sensor to a LogicMonitor device, and keys a server, by the short lower-case
hostname (lm_devices.host_key, lower(split_part(hostname, '.', 1))). Two machines in different AD domains can
share one (live, 2026-12-14): matched by short name they merge into one row, and one's evidence, team or patch
group lands on the other.

A short name CLASHES when Falcon sensors seen in the last 30 days carry it in more than one domain (a
reinstalled sensor or a server mid-migration doesn't count: same domain, or the old sensor gone quiet). For a
clashing name:
  - each Falcon host is keyed by its FQDN, short.domain (short.nodomain without one), not the short name
  - a LogicMonitor device with that short name belongs to the Falcon host it shares an IP address with; with
    none, it keeps the bare short name and matches no sensor
Everything else keeps the short name, exactly as before.
"""
import collections
from typing import Any, Dict, Iterable, Optional, Set, Tuple

CLASH_RECENT_DAYS = 30


def short_name(name: Optional[str]) -> Optional[str]:
    """Same rule as lm_devices.host_key / the SQL lower(split_part(hostname, '.', 1))."""
    if not name:
        return None
    k = str(name).strip().split(".")[0].lower()
    return k or None


class HostKeys:
    """Built once per run from the Falcon hosts; see the module docstring."""

    def __init__(self, cur):
        cur.execute(f"""SELECT source_asset_id, hostname, lower(coalesce(nullif(trim(domain), ''), '')), ips,
                                last_seen > now() - interval '{CLASH_RECENT_DAYS} days'
                         FROM assets WHERE source = 'falcon' AND NOT retired AND hostname IS NOT NULL""")
        rows = cur.fetchall()
        domains: Dict[str, Set[str]] = collections.defaultdict(set)
        for _aid, name, dom, _ips, recent in rows:
            if recent:
                domains[short_name(name)].add(dom)
        self.clashing: Set[str] = {s for s, d in domains.items() if s and len(d) > 1}
        self._by_aid: Dict[str, str] = {}
        self._ips: Dict[str, Set[Tuple[str, str]]] = collections.defaultdict(set)   # short -> {(ip, key)}
        for aid, name, dom, ips, _recent in rows:
            s = short_name(name)
            if not s:
                continue
            key = f"{s}.{dom or 'nodomain'}" if s in self.clashing else s
            self._by_aid[aid] = key
            if s in self.clashing:
                for ip in ips or []:
                    self._ips[s].add((str(ip), key))

    def falcon(self, aid: Optional[str], hostname: Optional[str] = None) -> Optional[str]:
        """The key for a Falcon host (by aid; a hostname alone gives the short name, or None when it clashes)."""
        if aid and aid in self._by_aid:
            return self._by_aid[aid]
        s = short_name(hostname)
        return None if s in self.clashing else s

    def lm(self, host_key: Optional[str], ips: Iterable[Any]) -> Optional[str]:
        """The key for a LogicMonitor device (its lm_devices.host_key and addresses)."""
        if not host_key or host_key not in self.clashing:
            return host_key
        mine = {str(ip) for ip in ips or []}
        keys = {k for ip, k in self._ips.get(host_key, ()) if ip in mine}
        return next(iter(keys)) if len(keys) == 1 else host_key

    def stats(self) -> Dict[str, int]:
        return {"clashing_short_names": len(self.clashing)}
