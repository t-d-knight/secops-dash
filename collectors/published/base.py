"""Shared record and helpers for published-service adapters (see collectors/published/__init__.py)."""
import ipaddress
from dataclasses import dataclass, field
from typing import List, Optional


@dataclass
class Published:
    source: str                     # adapter NAME
    container: str                  # e.g. ADOM/package, partition, access policy
    rule_id: str                    # the rule that allows it (policy id, virtual server name)
    rule_name: Optional[str]
    object_name: Optional[str]      # the NAT / VIP / virtual server object
    ext_ip: Optional[str]
    ext_port: Optional[str]         # "443", "8000-8010", None = all
    int_ip: str
    int_port: Optional[str]
    protocol: Optional[str]
    src_any: bool
    src_detail: Optional[str] = None
    device_scope: List[str] = field(default_factory=list)   # devices / VDOMs the rule is installed on
    note: Optional[str] = None
    scope: Optional[str] = None     # unrestricted | geo | broad | strict (see SCOPES); None -> from src_any
    reach: str = "internet"         # internet | wan (see REACHES): which side of the edge the rule admits from

    def __post_init__(self):
        if self.scope is None:
            self.scope = "unrestricted" if self.src_any else "strict"
        self.src_any = self.scope != "strict"


# Who can reach a published service, broadest first. Everything but strict is reachable from the
# general internet (src_any); strict = named hosts / FQDNs / small subnets.
SCOPES = ("unrestricted", "geo", "broad", "strict")
SCOPE_LABEL = {"unrestricted": "any source", "geo": "geo-restricted sources", "broad": "broad sources",
               "strict": "listed sources only"}


# Which side the rule admits traffic from (owner, 2026-12-12). "internet": an interface named for the internet
# (ISP, outside, untrust). "wan": a WAN interface / SD-WAN zone / "any" -- the inter-site WAN may be all it
# reaches, so it is NOT evidence of internet exposure on its own. A wan record counts as internet only when the
# external scan sees its external address (view published_exposure, used by cve_watch and the tag sync).
REACHES = ("internet", "wan")


MAX_RANGE = 256   # an internal range wider than this is stored once, unexpanded, and not matched to hosts


def expand(addr: str) -> List[str]:
    """'10.0.0.5' / '10.0.0.5-10.0.0.7' / '10.0.0.0/30' -> addresses; too wide -> [addr] unchanged."""
    a = str(addr or "").strip()
    if not a or a in ("0.0.0.0", "0.0.0.0/0"):
        return []
    try:
        if "-" in a:
            lo, hi = (ipaddress.ip_address(x.strip()) for x in a.split("-", 1))
            n = int(hi) - int(lo) + 1
            if 0 < n <= MAX_RANGE:
                return [str(ipaddress.ip_address(int(lo) + i)) for i in range(n)]
            return [a]
        if "/" in a:
            net = ipaddress.ip_network(a, strict=False)
            if net.num_addresses == 1:
                return [str(net.network_address)]
            if net.num_addresses <= MAX_RANGE:
                return [str(h) for h in net.hosts()]
            return [a]
        return [str(ipaddress.ip_address(a))]
    except ValueError:
        return [a]
