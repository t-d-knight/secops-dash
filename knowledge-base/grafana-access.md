# Grafana access for remediation teams

**Status:** the database and dashboard side is built and tested (`remediation_access.py`,
`grafana/push_dashboards.py`). The Grafana and Entra side is configuration, set out in the rollout steps
below.

## Goal

Technicians in the applications, infrastructure and database teams use Grafana during the day to find and fix
what the reports point at, from data that's at most a night old. They sign in with Entra ID, and access
follows their role-based groups. The cyber team keeps the full view.

## Decisions

| Question | Decision |
| --- | --- |
| One org for remediation teams, or one per team? | **One "Remediation" org.** The teams need the same data; the Team filter and drill-downs narrow it down. |
| What the technicians' data covers | **Servers, domain controllers, cloud and external assets, and machines with no sensor.** Not managed workstations, so no workstation last-logon names. |
| Grafana version | **Upgrade before SSO.** 10.2.6 is out of support, and newer releases can assign orgs from Entra. |
| Groups | On-prem role groups are nested, and Entra app assignment doesn't follow nesting. See [Nested groups](#nested-groups). |

## Who sees what

| Audience | Grafana org | Dashboards | Can't reach |
| --- | --- | --- | --- |
| Cyber team | SecOps (main) | All | – |
| Infrastructure, applications, database | Remediation | Servers, Server patch compliance, Vulnerability Management | Identity risk, USB activity, email, alerts, action log, managed workstations |

## Why two orgs and a separate database login

In Grafana OSS, **dashboard and folder permissions don't protect data.** Any signed-in viewer can send any SQL
through any data source in their org (the query API, the panel inspector), and per-data-source permissions
are a Grafana Enterprise feature. So the control sits where Grafana can't get around it:

1. **A separate Grafana org.** Orgs have their own dashboards, folders and data sources. A technician isn't a
   member of the SecOps org, so its data source can't be reached.
2. **A Postgres login that can read only the `remediation` schema.** The Remediation org's data source uses it.
   The schema holds one view per table the three dashboards read, named like the table, with the login's
   `search_path` set to `remediation, public`. The dashboards' SQL runs unchanged, and nothing in `public` is
   granted. The `assets` view drops managed workstations.

`remediation_access.py` maintains the views. Every script's schema check sets them aside and rebuilds them
within one transaction, and the nightly `dash_*` rebuild swaps them with its tables. `tests/run_e2e.py`
runs every query of the three dashboards as a restricted role. It also checks that identity, alerts,
email, the action log and the raw `assets` table are refused, and that no managed workstation is visible.
If a dashboard starts reading a new table, that test fails until the table is added to
`remediation_access.OBJECTS`.

```
Entra ID                                 Grafana                                   PostgreSQL
--------                                 -------                                   ----------
Enterprise app "Grafana"                 Org: SecOps (cyber team)                  existing read login (everything)
  assignment required                      all dashboards, existing data source
  app roles Viewer / Editor / Admin      Org: Remediation (technicians)            grafana_remediation
  flat groups assigned (see below)         3 dashboards, data source ->              schema remediation only
                                           grafana_remediation
```

## Rollout

1. **Upgrade Grafana** to a supported release. Afterwards, re-test the drill-down links: Grafana 11+ changed
   the full-screen panel URL.
2. **Database (DBA):**
   ```sql
   CREATE ROLE grafana_remediation LOGIN PASSWORD '<new password>';
   GRANT CONNECT ON DATABASE secops_dashboard TO grafana_remediation;
   ALTER ROLE grafana_remediation SET search_path = remediation, public;
   ALTER ROLE grafana_remediation SET statement_timeout = '60s';
   REVOKE CREATE ON SCHEMA public FROM PUBLIC;   -- already the default from Postgres 15
   ```
   Then set `grafana.remediation_role: "grafana_remediation"` in `config.yaml`. The next script run creates the
   views. To check, run `ensure_schema` by hand: it's silent when the views were built, and prints a line if
   the role is missing or something failed.
3. **Grafana:** create the org **Remediation**. In it:
   - add a PostgreSQL data source that logs in as `grafana_remediation`;
   - create a service account with the Editor role, and put its token in `secrets.yaml` as
     `grafana.remediation_api_token`.

   Then run `grafana/push_dashboards.py --config config.yaml`. Lines tagged `[grafana:remediation]` show the
   three dashboards arriving, and `deploy.sh` keeps them up to date from then on.
4. **Entra:**
   - Create an app registration "Grafana", with redirect URI `https://<grafana-host>/login/azuread`.
   - Create app roles with the values `Viewer`, `Editor` and `Admin`; Grafana reads those names.
   - On its enterprise app, turn on **Assignment required** and assign the groups below to roles.
5. **Grafana config** (`grafana.ini`, placeholders):
   ```ini
   [server]
   root_url = https://<grafana-host>/

   [auth.azuread]
   enabled = true
   name = Entra ID
   allow_sign_up = true
   client_id = <application (client) id>
   client_secret = $__file{/etc/grafana/azuread.secret}
   scopes = openid email profile
   auth_url = https://login.microsoftonline.com/<tenant id>/oauth2/v2.0/authorize
   token_url = https://login.microsoftonline.com/<tenant id>/oauth2/v2.0/token
   role_attribute_strict = true          # no app role -> no access, instead of defaulting to Viewer
   use_pkce = true

   [users]
   auto_assign_org = true
   auto_assign_org_id = <Remediation org id>   # new users land in the least-privileged org
   auto_assign_org_role = Viewer
   ```
   Add cyber team members to the SecOps org by hand. They're few and rarely change. If the upgraded Grafana
   supports `org_mapping` for Entra, use that instead. Keep the local admin login until SSO is proven.
6. **Test with one technician:**
   - They sign in, land in Remediation, see three dashboards, and the drill-downs work.
   - The SecOps org isn't offered to them.
   - As the database login itself, `SELECT 1 FROM identity_entities` is refused.

   Then add the rest of the groups.

To withdraw the database access, unset `remediation_role` and run `DROP SCHEMA remediation CASCADE`.

## Guest org: CVE watch without signing in

**Status:** database and dashboard side built and tested (`remediation_access.PROFILES["guest"]`,
`tests/run_e2e.py` "guest access"). The Grafana side is the configuration below.

During an emergency patch the people fixing servers need the CVE watch dashboard without waiting for
accounts. Grafana's anonymous access gives that, but **an anonymous viewer is still a viewer**: they can
send any SQL through any data source in the org they land in. So anonymous visitors land in a separate
**Guest** org whose only data source logs in as a role that can read just the `guest` schema.

| Guests can see | Guests can't reach |
| --- | --- |
| `cve_watch_hosts`, `cve_watch_counts`, `cve_watch_cves` (server names, site, team, patch status, exposure tier and the evidence for it, external hostnames tied to each server), the site list, `cve_watch`'s own run history | Everything else: assets, vulnerabilities, Hadrian data, LogicMonitor, identity, USB, email, alerts, other feeds' run errors |

**Before turning it on:** anyone who can reach Grafana's address sees which servers are vulnerable and which
of them face the internet. Make sure Grafana isn't reachable from outside (it shouldn't be; check the
firewall/NAT, and that Hadrian doesn't list it), and turn guest access off again when the emergency is over.

1. **Database (DBA):**
   ```sql
   CREATE ROLE grafana_guest LOGIN PASSWORD '<new password>' CONNECTION LIMIT 10;
   GRANT CONNECT ON DATABASE secops_dashboard TO grafana_guest;
   ALTER ROLE grafana_guest SET search_path = guest, public;
   ALTER ROLE grafana_guest SET statement_timeout = '30s';
   ```
   Set `grafana.guest_role: "grafana_guest"` in `config.yaml`, then build the views:
   `venv/bin/python3 -c "import config, db_schema; db_schema.ensure_schema(config.load_config('config.yaml'))"`
   (silent when they built). Check as that login: `SELECT count(*) FROM cve_watch_hosts` works,
   `SELECT 1 FROM assets` is refused.
2. **Grafana:** create the org **Guest**. In it:
   - add a PostgreSQL data source logging in as `grafana_guest` (the only data source in the org);
   - create a service account with the Editor role; its token goes in `secrets.yaml` as
     `grafana.guest_api_token`;
   - run `grafana/push_dashboards.py --config config.yaml secops-cve-watch`. A `[grafana:guest]` line shows
     it arriving; `deploy.sh` keeps it current from then on;
   - Administration → Default preferences (in the Guest org): set the home dashboard to **SecOps CVE watch**,
     so the bare Grafana URL opens it.
3. **Grafana config** (`grafana.ini`), then restart Grafana:
   ```ini
   [auth.anonymous]
   enabled = true
   org_name = Guest          # must match the org's name exactly
   org_role = Viewer
   hide_version = true
   ```
   Signed-in users are unaffected: they still get their own orgs.
4. **Test** in a private browser window: the Grafana URL opens the CVE watch with no sign-in; the org switcher
   offers nothing else; Explore isn't offered. As a check of the database fence, the e2e test runs the
   dashboard's queries as a guest-only role and confirms the other tables are refused.

To withdraw: `enabled = false` under `[auth.anonymous]` and restart Grafana. To remove the database access
too, unset `guest_role` and `DROP SCHEMA guest CASCADE`.

## Nested groups

Entra Connect syncs on-prem groups and their membership, nested groups included. But **assigning a group to
an enterprise app only covers its direct members**: people who are in it only through a nested group don't
get access, and don't get the app role. Group claims in the token have their own nesting rules, and their
own limit when a user is in many groups. That's why this design uses app roles, not group claims.

Options, simplest first:

1. **One flat on-prem group per access level.** For example: remediation viewers, SecOps viewers, SecOps
   admins. A scheduled script fills each one with the *expanded* membership of the role groups that should
   have that access (`Get-ADGroupMember -Recursive`, then add and remove the difference), and Entra Connect
   syncs it. Assign those flat groups to the app. Access stays driven by the role groups, it's auditable in
   AD, and Entra sees only direct members.
2. **Entra dynamic groups** built from group membership (`memberOf` rules). They avoid the script, but check
   that the feature is available in the tenant and supports synced groups before relying on it.
3. **Cloud-only groups maintained by hand.** Fine for a pilot; it drifts once people change roles.

Whichever is chosen, test with a user who is in a role group only through nesting, before calling SSO done.
