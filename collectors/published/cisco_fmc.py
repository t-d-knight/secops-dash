"""
Cisco Secure Firewall Management Center (FMC, for FTD) (placeholder: not built yet).
What it would read, FMC REST API, GET only (domain UUID from the auth response):

  /api/fmc_config/v1/domain/{d}/policy/ftdnatpolicies                     NAT policies
  .../ftdnatpolicies/{id}/manualnatrules  and  .../autonatrules           static / port NAT:
        originalDestination / originalDestinationPort (ext), translatedDestination / -Port (int)
  /api/fmc_config/v1/domain/{d}/policy/accesspolicies/{id}/accessrules    enabled ALLOW rules from
        outside zones (config `internet_zones` regex) to the translated address = published
  /api/fmc_config/v1/domain/{d}/object/networks|hosts|ranges              object -> address

One record per translated address / port; container = NAT policy, rule_id = access rule id.
Auth: a read-only API user (FMC role "Security Analyzer (Read Only)"); token from
/api/fmc_platform/v1/auth/generatetoken. ASA without FMC (show nat / show access-list
over SSH or ASDM REST) would be a separate adapter.
"""
NAME = "cisco_fmc"
IMPLEMENTED = False


def fetch(src, session, log):
    raise NotImplementedError("the Cisco FMC source isn't built yet (see collectors/published/cisco_fmc.py)")
