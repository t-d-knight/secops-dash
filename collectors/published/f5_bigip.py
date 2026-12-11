"""
F5 BIG-IP (placeholder: not built yet). What it would read, iControl REST, GET only:

  /mgmt/tm/ltm/virtual?expandSubcollections=true    virtual servers: destination (ext ip:port),
                                                    enabled/disabled, pool, sourceAddressTranslation,
                                                    source (allowed source prefix, 0.0.0.0/0 = any)
  /mgmt/tm/ltm/pool/<pool>/members                  members: address:port = int_ip / int_port
  /mgmt/tm/security/firewall/policy (AFM, if used)  rules narrowing the source further

Published = an enabled virtual server on an internet-facing VLAN / route domain
(config `internet_vlans` regex over vlans / vlansEnabled) -> one record per
pool member. container = partition, rule_id = virtual server name.
Auth: a read-only (Guest / Auditor role) user; token via /mgmt/shared/authn/login.
"""
NAME = "f5_bigip"
IMPLEMENTED = False


def fetch(src, session, log):
    raise NotImplementedError("the F5 BIG-IP source isn't built yet (see collectors/published/f5_bigip.py)")
