#!/usr/bin/env python3
"""
Read-only probe: can Hadrian tell the CVE watch which external assets run a
technology (PHP first), and which of them a CVE affects? Answers the open
questions in knowledge-base/hadrian-api.md §5 before any watch code relies on them.

Prints field names, technology / product names and COUNTS only: never asset
names, IPs or ids, and risk titles have hostnames, addresses and emails masked.
GETs only; writes nothing anywhere.

Sections:
  database   Hadrian risks already collected (vuln_findings) whose title matches
             --tech: by title, state and risk type, with the CVEs Hadrian attached.
             How many of their assets look like a Falcon server by short name (rough:
             the CVE watch ties names to servers through internal DNS, this doesn't).
  asset      GET one asset at a time (--asset-path) for --sample assets from
             external_assets: the response's field names, every field whose name
             looks like technology / software / product, and the technology names
             found there with counts. --sample 500 to count PHP across the estate.
  cve        GET the org's assets "potentially affected" by --cve (default
             CVE-2024-4577, the 2024 PHP-CGI argument injection): status, wrapper and
             item field names, count. Then the first page of the org's potential CVEs,
             counting entries that mention --tech.

  venv/bin/python3 tools/hadrian_probe.py --config config.yaml
  venv/bin/python3 tools/hadrian_probe.py --config config.yaml --sample 500 --no-cve
  venv/bin/python3 tools/hadrian_probe.py --config config.yaml --cve CVE-2026-XXXXX   # once IDs are out

UNVERIFIED (2026-12-17): both API paths come from the endpoint index alone (no
response schema captured); the API key may lack the permission (cves:read for the
CVE paths). A 403 / 404 is reported and the probe carries on.
"""
import argparse
import collections
import os
import re
import sys
from concurrent.futures import ThreadPoolExecutor
from typing import Any, Dict, List, Tuple

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import config as config_mod  # noqa: E402
from db import pg_connect  # noqa: E402
from http_client import make_session  # noqa: E402

TECH_KEY = re.compile(r"(?i)(tech|software|product|component|fingerprint|framework|cpe|banner|server)")
NAME_KEYS = ("name", "product", "technology", "displayName", "title", "vendor")
VERSION_KEYS = ("version", "versions", "detectedVersion")
# masked in anything printed that came from the tenant
_MASKS = [
    (re.compile(r"[\w.+-]+@[\w-]+(\.[\w-]+)+"), "<email>"),
    (re.compile(r"https?://\S+"), "<url>"),
    (re.compile(r"\b\d{1,3}(\.\d{1,3}){3}\b"), "<ip>"),
    (re.compile(r"\b([a-z0-9-]+\.)+[a-z]{2,}\b", re.I), "<host>"),
]


def mask(s: Any, hosts: bool = True) -> str:
    """Tenant text (risk titles, errors): mask hostnames too. Catalogue names (technologies, CVE IDs) keep their
    dots (Node.js, ASP.NET) with hosts=False."""
    out = str(s or "")
    for rx, rep in _MASKS if hosts else _MASKS[:3]:
        out = rx.sub(rep, out)
    return out


def session(hcfg: Dict[str, Any]):
    key = hcfg.get("api_key")
    if not key:
        raise SystemExit("collectors.hadrian.api_key missing from secrets.yaml")
    s = make_session()
    scheme = hcfg.get("auth_scheme", "")
    s.headers[hcfg.get("auth_header", "X-Api-Key")] = f"{scheme} {key}".strip() if scheme else key
    s.headers["Accept"] = "application/json"
    return s


def get(s, url: str, params: Dict[str, Any] = None) -> Tuple[int, Any]:
    r = s.get(url, params=params or {})
    try:
        body = r.json()
    except ValueError:
        body = None
    return r.status_code, body


def err_text(code: int, body: Any) -> str:
    hint = {401: "key refused", 403: "the API key lacks the permission for this path",
            404: "path not found (or no such record)"}.get(code, "")
    detail = ""
    if isinstance(body, dict):
        detail = mask(body.get("title") or body.get("detail") or body.get("message") or "")[:200]
    return f"HTTP {code}" + (f" ({hint})" if hint else "") + (f": {detail}" if detail else "")


def walk(v: Any, path: str = ""):
    """Yield (path, value) for every node; list items share the path with [] appended."""
    yield path, v
    if isinstance(v, dict):
        for k, x in v.items():
            yield from walk(x, f"{path}.{k}" if path else k)
    elif isinstance(v, list):
        for x in v:
            yield from walk(x, f"{path}[]")


def tech_names(v: Any) -> List[Tuple[str, str]]:
    """(name, version or '') pairs from a technology-ish field: a list of strings, or of dicts."""
    out = []
    for x in v if isinstance(v, list) else [v]:
        if isinstance(x, str):
            out.append((x, ""))
        elif isinstance(x, dict):
            name = next((x[k] for k in NAME_KEYS if isinstance(x.get(k), str) and x[k]), None)
            ver = next((x[k] for k in VERSION_KEYS if x.get(k) not in (None, "", [])), "")
            if name:
                out.append((name, ", ".join(map(str, ver)) if isinstance(ver, list) else str(ver)))
    return out


def db_section(cfg, tech: re.Pattern) -> List[str]:
    print(f"== database: collected Hadrian risks whose title matches {tech.pattern!r}")
    conn = pg_connect(cfg)
    cur = conn.cursor()
    cur.execute("""SELECT f.title, f.state, coalesce(f.risk_type, '?'), count(*), count(DISTINCT f.source_asset_id),
                          array_remove(array_agg(DISTINCT c.cve), NULL)
                   FROM vuln_findings f LEFT JOIN vuln_finding_cves c ON c.finding_id = f.id
                   WHERE f.source = 'hadrian' AND f.title ~* %s
                   GROUP BY 1, 2, 3 ORDER BY 5 DESC, 1""", (tech.pattern,))
    rows = cur.fetchall()
    for title, state, rtype, n, assets, cves in rows:
        print(f"  {mask(title)[:110]} | {state} | {rtype}: {n} risks on {assets} assets"
              + (f" | CVEs: {', '.join(sorted(cves)[:8])}" + (" ..." if len(cves) > 8 else "") if cves else ""))
    if not rows:
        print("  none")
    cur.execute("""SELECT count(DISTINCT f.source_asset_id),
                          count(DISTINCT f.source_asset_id) FILTER (WHERE f.state IN ('OPEN', 'REOPENED')),
                          count(DISTINCT f.source_asset_id) FILTER (WHERE EXISTS (
                              SELECT 1 FROM assets a WHERE a.source = 'falcon' AND NOT a.retired
                                AND lower(split_part(a.hostname, '.', 1)) = lower(split_part(f.hostname, '.', 1))))
                   FROM vuln_findings f WHERE f.source = 'hadrian' AND f.title ~* %s""", (tech.pattern,))
    total, open_n, named = cur.fetchone()
    print(f"  assets with such a risk: {total} ({open_n} with one open); short name matches a Falcon sensor: "
          f"{named} (rough: external names rarely match server names, internal DNS is the real tie)")
    cur.execute("""SELECT count(*), count(*) FILTER (WHERE cardinality(technologies) > 0)
                   FROM external_assets WHERE source = 'hadrian' AND NOT retired""")
    n, with_tech = cur.fetchone()
    print(f"  external_assets: {n} current, {with_tech} with technologies stored (the list call carries none)")
    cur.execute("""SELECT asset_id FROM external_assets WHERE source = 'hadrian' AND NOT retired
                   ORDER BY cardinality(ports) DESC NULLS LAST, last_seen DESC NULLS LAST""")
    ids = [r[0] for r in cur.fetchall()]
    conn.close()
    return ids


def asset_section(s, base: str, org: str, path: str, ids: List[str], sample: int, workers: int,
                  tech: re.Pattern, top: int) -> None:
    ids = ids[:sample]
    print(f"\n== asset: GET {path} for {len(ids)} assets (most ports first)")
    if not ids:
        print("  no assets in external_assets: run the hadrian collector first")
        return
    url = base + path

    def one(aid):
        try:
            return get(s, url.format(organization_id=org, id=aid))
        except Exception as e:
            return -1, f"{type(e).__name__}: {str(e)[:150]}"

    with ThreadPoolExecutor(max_workers=workers) as ex:
        results = list(ex.map(one, ids))
    codes = collections.Counter(c for c, _ in results)
    print("  responses: " + ", ".join(f"{'error' if c == -1 else c}={n}" for c, n in sorted(codes.items())))
    bad = next(((c, b) for c, b in results if c != 200), None)
    if bad:
        print(f"  first failure: {err_text(*bad) if bad[0] != -1 else bad[1]}")
    ok = [b for c, b in results if c == 200 and isinstance(b, dict)]
    if not ok:
        return
    top_keys = collections.Counter(k for b in ok for k in b)
    print("  top-level fields (assets carrying it): "
          + ", ".join(f"{k}={n}" for k, n in sorted(top_keys.items())))
    tech_paths: Dict[str, collections.Counter] = collections.defaultdict(collections.Counter)
    names: collections.Counter = collections.Counter()
    versions: Dict[str, collections.Counter] = collections.defaultdict(collections.Counter)
    tech_assets = 0
    hit_assets = 0
    for b in ok:
        found, hit = False, False
        taken: List[str] = []      # names are read once, at the outermost technology-like field
        for p, v in walk(b):
            leaf = p.rsplit(".", 1)[-1].replace("[]", "")
            if not p or not TECH_KEY.search(leaf):
                continue
            kind = type(v).__name__ + (f"[{len(v)}]" if isinstance(v, list) else "")
            tech_paths[p][kind] += 1
            if any(p == t or p.startswith(t + ".") or p.startswith(t + "[]") for t in taken):
                continue
            taken.append(p)
            if isinstance(v, (list, dict)) or (isinstance(v, str) and not leaf.lower().endswith("id")):
                for name, ver in tech_names(v):
                    nm = mask(name, hosts=False)[:60]
                    names[nm] += 1
                    found = True
                    if tech.search(name):
                        hit = True
                        if ver:
                            versions[nm][mask(ver, hosts=False)[:30]] += 1
        tech_assets += found
        hit_assets += hit
    print("  technology-like fields (path: type=count): " + ("; ".join(
        f"{p}: " + ", ".join(f"{k}={n}" for k, n in c.items()) for p, c in sorted(tech_paths.items())) or "none"))
    print(f"  assets with technology names: {tech_assets} of {len(ok)}; matching {tech.pattern!r}: {hit_assets}")
    for nm, n in names.most_common(top):
        print(f"    {nm}: {n}" + (" <--" if tech.search(nm) else ""))
    for nm, vc in versions.items():
        print(f"  {nm} versions: " + ", ".join(f"{v}={n}" for v, n in vc.most_common(15)))


def cve_section(s, base: str, org: str, cve: str, tech: re.Pattern) -> None:
    path = f"/organizations/{org}/cves/{cve}/assets"
    print(f"\n== cve: GET /organizations/{{org}}/cves/{cve}/assets (first page)")
    try:
        code, body = get(s, base + path, {"offset": 0, "pageSize": 100})
    except Exception as e:
        print(f"  FAILED {type(e).__name__}: {str(e)[:200]}")
        code, body = None, None
    if code == 200:
        items = body if isinstance(body, list) else (body or {}).get("items") or []
        wrapper = sorted(body) if isinstance(body, dict) else ["(a bare list)"]
        print(f"  wrapper fields: {', '.join(wrapper)}; items on this page: {len(items)}"
              + (f"; totalCount: {body.get('totalCount')}" if isinstance(body, dict) and "totalCount" in body else ""))
        keys = collections.Counter(p for it in items for p, _ in walk(it) if p)
        print("  item fields (items carrying it): " + (", ".join(f"{k}={n}" for k, n in sorted(keys.items()))
                                                       or "no items"))
        types = collections.Counter(str(it.get("platformAssetType") or it.get("type") or "?")
                                    for it in items if isinstance(it, dict))
        if types:
            print("  item asset types: " + ", ".join(f"{k}={n}" for k, n in types.most_common()))
    elif code is not None:
        print(f"  {err_text(code, body)}")

    print("\n== cve: GET /organizations/{org}/cves (the org's potential CVEs, first page)")
    try:
        code, body = get(s, base + f"/organizations/{org}/cves", {"offset": 0, "pageSize": 100})
    except Exception as e:
        print(f"  FAILED {type(e).__name__}: {str(e)[:200]}")
        return
    if code != 200:
        print(f"  {err_text(code, body)}")
        return
    items = body if isinstance(body, list) else (body or {}).get("items") or []
    wrapper = sorted(body) if isinstance(body, dict) else ["(a bare list)"]
    print(f"  wrapper fields: {', '.join(wrapper)}; items on this page: {len(items)}"
          + (f"; totalCount: {body.get('totalCount')}" if isinstance(body, dict) and "totalCount" in body else ""))
    keys = collections.Counter(p for it in items for p, _ in walk(it) if p)
    print("  item fields: " + (", ".join(f"{k}={n}" for k, n in sorted(keys.items())) or "no items"))
    hits = [it for it in items if any(isinstance(v, str) and tech.search(v) for _, v in walk(it))]
    ids = sorted({str(it.get("id") or it.get("cveId") or "") for it in hits if isinstance(it, dict)} - {""})
    print(f"  entries mentioning {tech.pattern!r}: {len(hits)}"
          + (f" ({', '.join(mask(i, hosts=False) for i in ids[:15])})" if ids else ""))


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.strip().splitlines()[0])
    ap.add_argument("--config", default="config.yaml")
    ap.add_argument("--tech", default=r"(?i)\bphp", help="regex for the technology (default PHP)")
    ap.add_argument("--sample", type=int, default=5, help="assets to GET one at a time (default 5)")
    ap.add_argument("--asset-path", default="/organizations/{organization_id}/assets/{id}")
    ap.add_argument("--cve", default="CVE-2024-4577", help="CVE for the potentially-affected-assets call")
    ap.add_argument("--no-api", action="store_true", help="database section only")
    ap.add_argument("--no-cve", action="store_true", help="skip the CVE calls")
    ap.add_argument("--top", type=int, default=40, help="technology names listed")
    args = ap.parse_args()
    cfg = config_mod.load_config(args.config)
    hcfg = ((cfg.get("collectors") or {}).get("hadrian") or {})
    tech = re.compile(args.tech)
    ids = db_section(cfg, tech)
    if args.no_api:
        return 0
    base = str(hcfg.get("base_url") or "").rstrip("/")
    org = hcfg.get("organization_id")
    if not base or not org:
        print("\ncollectors.hadrian.base_url / organization_id not set: API sections skipped")
        return 1
    s = session(hcfg)
    asset_section(s, base, org, args.asset_path, ids, max(args.sample, 0), int(hcfg.get("detail_workers", 4)),
                  tech, args.top)
    if not args.no_cve:
        cve_section(s, base, org, args.cve.strip().upper(), tech)
    return 0


if __name__ == "__main__":
    sys.exit(main())
