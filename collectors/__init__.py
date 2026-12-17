#!/usr/bin/env python3
"""
Collector registry. Order matters: falcon_hosts runs before the other Falcon
collectors because they reuse its per-host site resolution.
"""
from collectors import (
    asset_exposure,
    azure_log_analytics,
    checkpoint_hec,
    checkpoint_hec_flow,
    dmarc,
    entra,
    falcon_alerts,
    falcon_hosts,
    falcon_identity,
    falcon_patches,
    falcon_spotlight,
    falcon_usb,
    front_ends,
    hadrian,
    listening_ports,
    logicmonitor,
    published_services,
    server_roles,
)

REGISTRY = {m.NAME: m for m in (
    falcon_hosts,
    falcon_spotlight,
    falcon_patches,
    falcon_alerts,
    falcon_identity,
    falcon_usb,
    hadrian,
    logicmonitor,
    published_services,      # after falcon_hosts / logicmonitor: matches addresses to their hosts
    server_roles,            # after falcon_hosts / logicmonitor: reads their hosts and categories
    front_ends,              # load balancers the firewall publishes to: what they forward to
    asset_exposure,          # after hadrian / published_services / front_ends: exposure per host
    listening_ports,         # after published_services: searches only the servers it publishes to
    checkpoint_hec,
    checkpoint_hec_flow,
    entra,
    azure_log_analytics,
    dmarc,
)}
