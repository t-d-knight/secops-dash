#!/usr/bin/env python3
"""
Shared CrowdStrike Falcon API client (OAuth2 client credentials). One API
client can serve every Falcon collector if it has all the scopes below;
splitting into per-collector clients also works -- each collector reads
`crowdstrike` credentials unless its own block overrides them.

Scopes (API client, READ unless noted):
  Hosts, Host groups              -> falcon_hosts
  Assets (Discover)               -> falcon_hosts (unmanaged assets, optional)
  Vulnerabilities                 -> falcon_spotlight
  Alerts                          -> falcon_alerts
  Identity Protection Entities,
  Identity Protection GraphQL (WRITE -- CrowdStrike's naming; it's read-only use)
                                  -> falcon_identity
  NGSIEM (READ + WRITE -- starting a search counts as a write; read-only use),
  NGSIEM Lookup Files, On-demand scans (ODS)
                                  -> falcon_usb
"""
import time
import requests
from urllib.parse import urlparse
from typing import Any, Dict, Iterator, List, Optional

from http_client import TokenCache, make_session, raise_for_status


def access_problem(e: BaseException, client: str, scopes: str) -> Optional[str]:
    """A plain-English line for a Falcon 401 / 403 (bad credentials, missing API scope), naming which API
    client was used and the scope it needs; None for any other error. For the writer tools."""
    r = getattr(e, "response", None)
    if not isinstance(e, requests.HTTPError) or r is None or r.status_code not in (401, 403):
        return None
    where = f"{r.request.method} {urlparse(r.url).path}" if r.request is not None else urlparse(r.url).path
    if "/oauth2/token" in where:
        return (f"Falcon rejected the {client} API client's credentials (HTTP {r.status_code} getting a token): "
                f"check its client_id / client_secret in secrets.yaml, and base_url for the right cloud.")
    if r.status_code == 401:
        return f"Falcon said HTTP 401 (not authorised) to {where} using the {client} API client."
    return (f"Falcon refused {where} (HTTP 403, scope not permitted) using the {client} API client. "
            f"It needs {scopes}: add that in the Falcon console (Support and resources > API clients and "
            f"keys > edit the client), then run this again.")


class CursorExpired(RuntimeError):
    """An `after` cursor stopped being accepted part-way through a pull."""


class FalconClient:
    def __init__(self, cfg: Dict[str, Any], ccfg: Optional[Dict[str, Any]] = None):
        cs = dict(cfg.get("crowdstrike") or {})
        cs.update({k: v for k, v in (ccfg or {}).items() if k in ("client_id", "client_secret", "base_url")})
        self.base = cs.get("base_url", "https://api.us-2.crowdstrike.com").rstrip("/")
        self._cid = cs.get("client_id")
        self._secret = cs.get("client_secret")
        if not self._cid or not self._secret:
            raise RuntimeError("crowdstrike.client_id / client_secret missing from secrets.yaml")
        self.s = make_session(timeout=int(cs.get("timeout", 120)))
        self._tok = TokenCache(self._fetch_token)
        self._group_names: Optional[Dict[str, str]] = None
        # seconds between retries of a 404'd cursor page (x1, x2, x3); tests set 0
        self.cursor_retry_wait = float((ccfg or {}).get("cursor_retry_wait", 30))

    def _fetch_token(self):
        r = self.s.post(f"{self.base}/oauth2/token",
                        data={"client_id": self._cid, "client_secret": self._secret})
        raise_for_status(r, "Falcon auth")
        j = r.json()
        return j["access_token"], j.get("expires_in", 1799)

    def _h(self) -> Dict[str, str]:
        return {"Authorization": f"Bearer {self._tok.get()}", "Accept": "application/json"}

    def get(self, path: str, params: Any = None) -> Dict[str, Any]:
        r = self.s.get(f"{self.base}{path}", headers=self._h(), params=params)
        if r.status_code == 401:
            self._tok.invalidate()
            r = self.s.get(f"{self.base}{path}", headers=self._h(), params=params)
        raise_for_status(r, "Falcon")
        return r.json()

    def post(self, path: str, body: Any, params: Any = None) -> Dict[str, Any]:
        r = self.s.post(f"{self.base}{path}", headers=self._h(), json=body, params=params)
        if r.status_code == 401:
            self._tok.invalidate()
            r = self.s.post(f"{self.base}{path}", headers=self._h(), json=body, params=params)
        raise_for_status(r, "Falcon")
        return r.json()

    def patch(self, path: str, body: Any) -> Dict[str, Any]:
        """Only the writer tools (tools/falcon_tag_sync.py, tools/falcon_group_sync.py) use this, each with a
        writer client. Collectors never write."""
        r = self.s.patch(f"{self.base}{path}", headers=self._h(), json=body)
        if r.status_code == 401:
            self._tok.invalidate()
            r = self.s.patch(f"{self.base}{path}", headers=self._h(), json=body)
        raise_for_status(r, "Falcon")
        return r.json()

    def download(self, path: str) -> str:
        """A file endpoint (e.g. an NG-SIEM lookup file), as text."""
        h = dict(self._h(), Accept="application/octet-stream")
        r = self.s.get(f"{self.base}{path}", headers=h)
        if r.status_code == 401:
            self._tok.invalidate()
            r = self.s.get(f"{self.base}{path}", headers=dict(self._h(), Accept="application/octet-stream"))
        raise_for_status(r, "Falcon")
        r.encoding = r.encoding or "utf-8"
        return r.text

    # ---- pagination helpers ---------------------------------------------
    def iter_offset_ids(self, path: str, params: Dict[str, Any], limit: int = 500) -> Iterator[str]:
        """Classic offset/total pagination over a /queries/ endpoint."""
        offset = 0
        while True:
            p = dict(params, limit=limit, offset=offset)
            j = self.get(path, p)
            ids = j.get("resources") or []
            yield from ids
            total = (j.get("meta", {}).get("pagination") or {}).get("total")
            offset += len(ids)
            if not ids or (total is not None and offset >= total):
                break

    def iter_scroll_ids(self, path: str, params: Dict[str, Any], limit: int = 5000) -> Iterator[str]:
        """String-offset ("scroll") pagination, e.g. devices-scroll -- no 10k cap."""
        offset: Optional[str] = None
        while True:
            p = dict(params, limit=limit)
            if offset:
                p["offset"] = offset
            j = self.get(path, p)
            ids = j.get("resources") or []
            yield from ids
            offset = (j.get("meta", {}).get("pagination") or {}).get("offset")
            if not ids or not offset:
                break

    def iter_after(self, path: str, params: Dict[str, Any]) -> Iterator[Dict[str, Any]]:
        """`after` cursor pagination (Spotlight combined endpoints). A 404 on a
        cursor page is retried a few times (Falcon has returned one mid-pull);
        if it persists the cursor is gone and CursorExpired says so, so the
        caller can restart the pull."""
        after: Optional[str] = None
        while True:
            p = dict(params)
            if after:
                p["after"] = after
            for attempt in range(4):
                try:
                    j = self.get(path, p)
                    break
                except requests.HTTPError as e:
                    if not after or getattr(e.response, "status_code", None) != 404:
                        raise
                    if attempt == 3:
                        raise CursorExpired(str(e)[:300]) from e
                    time.sleep(self.cursor_retry_wait * (attempt + 1))
            res = j.get("resources") or []
            yield from res
            after = (j.get("meta", {}).get("pagination") or {}).get("after")
            if not res or not after:
                break

    # ---- lookups -------------------------------------------------------
    def host_group_names(self) -> Dict[str, str]:
        """group id -> name. Hosts API returns group IDs only."""
        if self._group_names is None:
            names: Dict[str, str] = {}
            offset = 0
            while True:
                j = self.get("/devices/combined/host-groups/v1", {"limit": 500, "offset": offset})
                res = j.get("resources") or []
                for g in res:
                    names[g.get("id")] = g.get("name")
                offset += len(res)
                total = (j.get("meta", {}).get("pagination") or {}).get("total")
                if not res or (total is not None and offset >= total):
                    break
            self._group_names = names
        return self._group_names

    def group_labels(self, groups: List[Any]) -> List[str]:
        """Normalise a groups field that may be ids, names, or {id,name} dicts."""
        out = []
        names = None
        for g in groups or []:
            if isinstance(g, dict):
                if g.get("name"):
                    out.append(g["name"])
                    continue
                g = g.get("id")
            if not g:
                continue
            if names is None:
                try:
                    names = self.host_group_names()
                except Exception:
                    names = {}
            out.append(names.get(g, g))
        return out
