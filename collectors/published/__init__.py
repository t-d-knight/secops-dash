"""
Published-service sources: what the edge (firewall, load balancer, reverse
proxy) actually exposes to the internet, read from its management plane.
collectors/published_services.py runs every configured source and stores the
result in `published_services`; cve_watch.py and tools/falcon_tag_sync.py read
it from there.

One adapter per vendor product. The contract:

    NAME = "fortimanager"                      # the `type:` used in config
    IMPLEMENTED = True
    def fetch(src: dict, session, log) -> Iterator[Published]
        src      the source's config block, secrets merged in (config.py merges
                 lists of {name: ...} dicts by name)
        session  http_client.make_session(), with verify set from src
        log      callable(str)

An adapter yields one Published per (rule, internal address, internal port):
something on the internet side reaches `int_ip:int_port` through `ext_ip:ext_port`
because of `rule_id` in `container`. It must be read-only (GET, or the vendor's
read call), and only yield what is live: an enabled rule that allows traffic
from an internet-facing interface or zone. Anything it can't decide goes in
`note` rather than being guessed.

`scope` says who can reach it, broadest first (base.SCOPES): unrestricted
(anyone), geo (a country / region), broad (cloud-provider or other large
ranges, anything unclassified), strict (named hosts, FQDNs, small subnets).
`src_detail` says which. src_any = anything but strict. Exposure tiers and
Falcon tags follow the scope.

`reach` says which side the rule admits from: "internet" (an interface named
for the internet) or "wan" (a WAN interface or zone, or "any": possibly only
the inter-site WAN). A wan record is "WAN available" unless the external scan
sees its external address (view published_exposure); only then does it count
as internet-facing.

It may also yield `UnusedNat` records (base.py): NAT objects no enabled ACCEPT
rule uses, with `reason` from base.UNUSED_REASONS. They're stored apart, in
`published_unused`, and never count as exposure.

`services` lists the rule's service objects by name, unresolved ([] = not read).

Adding a vendor: copy one of the placeholders, fill in fetch(), set IMPLEMENTED,
add a mock and a test in tests/. Nothing else changes.
"""
from collectors.published import cisco_fmc, f5_bigip, fortimanager
from collectors.published.base import (MAX_RANGE, REACHES, SCOPE_LABEL, SCOPES, UNUSED_REASONS,  # noqa: F401
                                       Published, UnusedNat, expand)

ADAPTERS = {m.NAME: m for m in (fortimanager, f5_bigip, cisco_fmc)}
