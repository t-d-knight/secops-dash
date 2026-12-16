#!/usr/bin/env python3
"""
Pull CVSS v3.1 scores from NVD for every CVE ID found in a text file
(e.g. a pasted Dell DSA table) and flag the critical ones.

Usage:
    export NVD_API_KEY=xxxxxxxx      # optional but ~10x faster
    python3 nvd_score_check.py advisory.txt [out.csv]

Output CSV columns:
    cve, nvd_v31, nvd_vector, cna_v31, cna_source, cna_vector, max_v31, note
'max_v31' takes the highest of the NVD (Primary) and CNA (Secondary) scores.
Kernel CVEs are often unscored by NVD (backlog) and the kernel CNA does not
score at all, so expect a lot of blanks; those are listed as 'unscored'.
"""
import csv
import json
import os
import re
import sys
import time
import urllib.error
import urllib.request

API = "https://services.nvd.nist.gov/rest/json/cves/2.0?cveId={}"
KEY = os.environ.get("NVD_API_KEY")
DELAY = 0.7 if KEY else 6.5  # NVD limits: 50 req/30s with key, 5 req/30s without


def fetch(cve):
    req = urllib.request.Request(API.format(cve))
    if KEY:
        req.add_header("apiKey", KEY)
    for attempt in range(4):
        try:
            with urllib.request.urlopen(req, timeout=30) as r:
                return json.load(r)
        except urllib.error.HTTPError as e:
            if e.code in (403, 429, 503):
                time.sleep(30 * (attempt + 1))
                continue
            raise
        # A read timeout raises a bare TimeoutError, not URLError; retry both.
        except (urllib.error.URLError, TimeoutError, ConnectionError):
            time.sleep(10 * (attempt + 1))
    return None


def scores(data):
    nvd = cna = None
    vulns = (data or {}).get("vulnerabilities") or []
    if not vulns:
        return nvd, cna
    for m in vulns[0]["cve"].get("metrics", {}).get("cvssMetricV31", []):
        d = m["cvssData"]
        entry = (d["baseScore"], d["vectorString"], m.get("source", ""))
        if m.get("type") == "Primary":
            nvd = entry
        elif cna is None or entry[0] > cna[0]:
            cna = entry
    return nvd, cna


def main():
    src = sys.argv[1]
    out = sys.argv[2] if len(sys.argv) > 2 else "cvss_results.csv"
    text = open(src, encoding="utf-8", errors="ignore").read()
    cves = list(dict.fromkeys(re.findall(r"CVE-\d{4}-\d{4,7}", text)))
    print(f"{len(cves)} unique CVEs, ~{len(cves) * DELAY / 60:.0f} min at current rate limit")

    rows, tens, crit, unscored, missing, failed = [], [], [], [], [], []
    # Write each row as it lands, so a crash part-way keeps what was fetched.
    f = open(out, "w", newline="")
    w = csv.writer(f)
    w.writerow(["cve", "nvd_v31", "nvd_vector", "cna_v31", "cna_source",
                "cna_vector", "max_v31", "note"])
    for i, cve in enumerate(cves, 1):
        data = fetch(cve)
        if data is None:
            failed.append(cve)
            rows.append([cve, "", "", "", "", "", "", "fetch failed (retry later)"])
        elif not data.get("vulnerabilities"):
            missing.append(cve)
            rows.append([cve, "", "", "", "", "", "", "not found in NVD"])
        else:
            nvd, cna = scores(data)
            vals = [s[0] for s in (nvd, cna) if s]
            mx = max(vals) if vals else None
            note = "" if vals else "unscored"
            if mx == 10.0:
                tens.append(cve)
            elif mx is not None and mx >= 9.0:
                crit.append((cve, mx))
            if not vals:
                unscored.append(cve)
            rows.append([
                cve,
                nvd[0] if nvd else "", nvd[1] if nvd else "",
                cna[0] if cna else "", cna[2] if cna else "", cna[1] if cna else "",
                mx if mx is not None else "", note,
            ])
        w.writerow(rows[-1])
        f.flush()
        if i % 50 == 0:
            print(f"  {i}/{len(cves)}")
        time.sleep(DELAY)
    f.close()

    print(f"\nCVSS 3.1 = 10.0 : {len(tens)}  {tens}")
    print(f"CVSS 3.1 9.0-9.9: {len(crit)}  {sorted(crit, key=lambda x: -x[1])}")
    print(f"Unscored        : {len(unscored)}")
    print(f"Not in NVD      : {len(missing)}  {missing[:20]}{' ...' if len(missing) > 20 else ''}")
    print(f"Fetch failed    : {len(failed)}  {failed[:20]}{' ...' if len(failed) > 20 else ''}")
    print(f"Written: {out}")


if __name__ == "__main__":
    main()
