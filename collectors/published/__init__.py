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

`src_any` says whether any internet source can reach it (True) or only listed
sources (False, with `src_detail` naming them). Exposure tiers and Falcon tags
treat the two differently.

Adding a vendor: copy one of the placeholders, fill in fetch(), set IMPLEMENTED,
add a mock and a test in tests/. Nothing else changes.
"""
from collectors.published import cisco_fmc, f5_bigip, fortimanager
from collectors.published.base import MAX_RANGE, Published, expand  # noqa: F401  (re-exported)

ADAPTERS = {m.NAME: m for m in (fortimanager, f5_bigip, cisco_fmc)}
