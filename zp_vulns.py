"""Known-vulnerability lookup for zportscanner.

Given a service fingerprint, query the public NVD (National Vulnerability
Database) 2.0 API for CVEs affecting that product and version, and build a
safe, read-only verification snippet for each finding.

Design notes
------------
* NVD matches on CPE version *ranges*, which are broad, so every CVE returned
  is treated as a *candidate*: the verification step re-reads the live version
  and checks it is the one reported. It never attempts exploitation.
* Only product and version strings leave the machine, sent to NVD. No host
  name, path or personal data is included, and the User-Agent is generic.
* Without an API key NVD allows ~5 requests per 30 s, so requests are
  throttled and results are cached per process.
"""

from __future__ import annotations

import json
import os
import re
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from typing import Dict, List, Optional

from zp_fingerprint import Fingerprint

NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
USER_AGENT = "zportscanner"
# Gap between requests when no API key is set (NVD: 5 requests / 30 s).
THROTTLE_NO_KEY = 6.5
THROTTLE_KEY = 0.7
PAGE_SIZE = 2000      # NVD's maximum results per page
MAX_PAGES = 4         # cap total results pulled for one product (~8000 CVEs)


@dataclass
class Vuln:
    cve_id: str
    cvss: Optional[float]
    severity: str
    description: str
    references: List[str] = field(default_factory=list)
    url: str = ""
    # "in-range": our version falls in a vulnerable range NVD lists.
    # "version-unconfirmed": NVD maps the product but not a version we could check.
    confidence: str = "version-unconfirmed"

    def to_dict(self) -> dict:
        return {
            "cve": self.cve_id,
            "cvss": self.cvss,
            "severity": self.severity,
            "confidence": self.confidence,
            "description": self.description,
            "references": self.references,
            "url": self.url,
        }


class LookupError_(Exception):
    """A vulnerability lookup failed (network, rate limit, bad response)."""


class NVDClient:
    def __init__(self, api_key: Optional[str] = None, timeout: float = 25.0):
        self.api_key = api_key or os.environ.get("NVD_API_KEY") or None
        self.timeout = timeout
        self._cache: Dict[str, List[Vuln]] = {}
        self._last_request = 0.0

    def _throttle(self) -> None:
        gap = THROTTLE_KEY if self.api_key else THROTTLE_NO_KEY
        wait = gap - (time.monotonic() - self._last_request)
        if wait > 0:
            time.sleep(wait)
        self._last_request = time.monotonic()

    def _get(self, params: dict) -> dict:
        url = f"{NVD_URL}?{urllib.parse.urlencode(params)}"
        headers = {"User-Agent": USER_AGENT}
        if self.api_key:
            headers["apiKey"] = self.api_key
        self._throttle()
        req = urllib.request.Request(url, headers=headers)
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                return json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as exc:
            if exc.code in (403, 429):
                raise LookupError_(
                    "NVD rate limit hit. Slow down, or set an API key "
                    "(--nvd-api-key / NVD_API_KEY)."
                ) from exc
            raise LookupError_(f"NVD returned HTTP {exc.code}.") from exc
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            raise LookupError_(f"could not reach NVD: {exc}") from exc
        except json.JSONDecodeError as exc:
            raise LookupError_("NVD sent a response that was not valid JSON.") from exc

    def _fetch_all(self, params: dict) -> dict:
        """Pull every page of a result set (capped at MAX_PAGES)."""
        params = dict(params)
        first = self._get(params)
        total = first.get("totalResults", 0)
        got = len(first.get("vulnerabilities", []))
        page = 1
        while got < total and page < MAX_PAGES:
            params["startIndex"] = got
            nxt = self._get(params)
            batch = nxt.get("vulnerabilities", [])
            if not batch:
                break
            first["vulnerabilities"].extend(batch)
            got += len(batch)
            page += 1
        return first

    def lookup(self, fp: Fingerprint, max_results: int = 8,
               min_cvss: float = 0.0) -> List[Vuln]:
        """Return candidate CVEs for a fingerprint, best (highest CVSS) first."""
        if not fp.identified:
            return []
        if fp.cpe:
            # Match on product+any-version; filter to our version client-side,
            # so a bare wildcard CPE finds range-based CVEs too.
            base = f"cpe:2.3:a:{fp.cpe_vendor}:{fp.cpe_product}"
            params = {"virtualMatchString": base, "resultsPerPage": PAGE_SIZE}
            key = f"cpe:{fp.cpe_vendor}:{fp.cpe_product}:{fp.version}"
        else:
            term = " ".join(x for x in (fp.product, fp.version) if x)
            params = {"keywordSearch": term, "resultsPerPage": PAGE_SIZE}
            key = f"kw:{term}"
        if key not in self._cache:
            data = self._fetch_all(params)
            self._cache[key] = _parse_vulns(data, fp.cpe_product, fp.version)
        vulns = [v for v in self._cache[key]
                 if v.cvss is None or v.cvss >= min_cvss]
        # In-range candidates first, then by CVSS (highest first), then id.
        vulns.sort(key=lambda v: (
            v.confidence != "in-range", v.cvss is None, -(v.cvss or 0), v.cve_id))
        return vulns[:max_results]


def _parse_vulns(data: dict, product: str = "", version: str = "") -> List[Vuln]:
    out: List[Vuln] = []
    for item in data.get("vulnerabilities", []):
        cve = item.get("cve", {})
        cve_id = cve.get("id", "")
        if not cve_id:
            continue
        applies, confidence = _version_applies(cve, product, version)
        if not applies:
            continue  # NVD lists this product but not our version: drop it.
        cvss, severity = _best_cvss(cve.get("metrics", {}))
        desc = ""
        for d in cve.get("descriptions", []):
            if d.get("lang") == "en":
                desc = d.get("value", "")
                break
        refs = [r["url"] for r in cve.get("references", []) if r.get("url")]
        # De-duplicate references, keep order.
        seen, uniq = set(), []
        for r in refs:
            if r not in seen:
                seen.add(r)
                uniq.append(r)
        out.append(Vuln(
            cve_id=cve_id, cvss=cvss, severity=severity, description=desc,
            references=uniq[:5], confidence=confidence,
            url=f"https://nvd.nist.gov/vuln/detail/{cve_id}",
        ))
    return out


def _ver_tuple(text: str):
    """Leading dotted-numeric part of a version, e.g. '8.2p1' -> (8, 2)."""
    m = re.match(r"\s*(\d+(?:\.\d+)*)", str(text))
    if not m:
        return ()
    return tuple(int(x) for x in m.group(1).split("."))


def _match_bounds(ours, match: dict):
    """Does our version satisfy a single cpeMatch? Returns True/False/None.

    None means the entry puts no usable version constraint on the product
    (wildcard), so it neither confirms nor rules out our version.
    """
    start_i = match.get("versionStartIncluding")
    start_e = match.get("versionStartExcluding")
    end_i = match.get("versionEndIncluding")
    end_e = match.get("versionEndExcluding")
    crit_version = match.get("criteria", "").split(":")[5:6]
    crit_version = crit_version[0] if crit_version else "*"

    if any((start_i, start_e, end_i, end_e)):
        if not ours:
            return None
        if start_i and ours < _ver_tuple(start_i):
            return False
        if start_e and ours <= _ver_tuple(start_e):
            return False
        if end_i and ours > _ver_tuple(end_i):
            return False
        if end_e and ours >= _ver_tuple(end_e):
            return False
        return True
    if crit_version not in ("*", "-", ""):
        if not ours:
            return None
        return _ver_tuple(crit_version) == ours
    return None


def _version_applies(cve: dict, product: str, version: str):
    """Decide whether a CVE applies to our product/version.

    Returns ``(applies, confidence)``. We inspect the vulnerable cpeMatch
    entries whose CPE names our product. If any confirms our version falls in
    range, the CVE is kept as "in-range". If the version cannot be checked
    (no product match, no version, or only wildcard entries), it is kept as
    "version-unconfirmed" so the operator can still review it. It is dropped
    only when every product entry that has a version constraint rules us out.
    """
    if not product:
        return True, "version-unconfirmed"
    ours = _ver_tuple(version)
    saw_product = False
    results = []
    for conf in cve.get("configurations", []):
        for node in conf.get("nodes", []):
            for match in node.get("cpeMatch", []):
                if not match.get("vulnerable"):
                    continue
                criteria = match.get("criteria", "")
                # cpe:2.3:a:<vendor>:<product>:...
                parts = criteria.split(":")
                if len(parts) < 5 or parts[4] != product:
                    continue
                saw_product = True
                results.append(_match_bounds(ours, match))
    if not saw_product:
        # Product not in the structured config (keyword hit, or odd CPE).
        return True, "version-unconfirmed"
    if any(r is True for r in results):
        return True, "in-range"
    if all(r is False for r in results):
        return False, ""  # every version-constrained entry rules us out
    return True, "version-unconfirmed"  # only wildcards / unknown version


def _best_cvss(metrics: dict):
    for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        entries = metrics.get(key)
        if entries:
            data = entries[0].get("cvssData", {})
            score = data.get("baseScore")
            severity = (data.get("baseSeverity")
                        or entries[0].get("baseSeverity") or "")
            if severity:
                return score, severity.upper()
            if score is not None:
                # CVSS v2 has no baseSeverity field; derive one.
                return score, _v2_severity(score)
    return None, ""


def _v2_severity(score: float) -> str:
    if score >= 7.0:
        return "HIGH"
    if score >= 4.0:
        return "MEDIUM"
    return "LOW"


# --------------------------------------------------------------------------- #
# Safe, read-only verification ("exposure PoC")
# --------------------------------------------------------------------------- #
def verification(host: str, port: int, fp: Fingerprint, vuln: Vuln) -> dict:
    """Describe how to confirm this finding WITHOUT exploiting it.

    Returns a dict with a human note and a runnable, non-destructive snippet
    that re-reads the live version/banner and checks it still matches what was
    fingerprinted. This proves *exposure by version*, not exploitability.
    """
    version = fp.version or "<unknown>"
    note = (
        f"{fp.product} reports version {version} on {host}:{port}. "
        f"{vuln.cve_id} is a candidate for this product/version range. "
        "Confirm the reported version is within the vulnerable range listed "
        f"at {vuln.url}, then test exploitability only manually and only with "
        "authorization. The snippet below is read-only: it re-reads the "
        "banner/version and asserts the match. It does not exploit anything."
    )
    snippet = _snippet(host, port, fp)
    return {
        "method": "version-exposure",
        "note": note,
        "snippet": snippet,
        "destructive": False,
    }


def _snippet(host: str, port: int, fp: Fingerprint) -> str:
    """A tiny, self-contained Python checker. Read-only by construction."""
    product = fp.product or ""
    version = fp.version or ""
    src = fp.source or "banner"
    if src == "http" or port in {80, 8080, 8000, 8888, 81, 8081, 9090}:
        return (
            f"# Read-only: re-read the HTTP Server header for {host}:{port}\n"
            f"curl -sI http://{host}:{port}/ | grep -i '^server:'\n"
            f"# Expect the Server header to name: {product} {version}".rstrip()
        )
    # Generic TCP banner re-read.
    return (
        "import socket\n"
        f"s = socket.create_connection(({host!r}, {port}), timeout=5)\n"
        "s.settimeout(5)\n"
        "banner = s.recv(1024).decode('utf-8', 'replace').strip()\n"
        "s.close()\n"
        "print('banner:', banner)\n"
        f"assert {version!r} in banner, 'version changed; re-fingerprint'\n"
        f"# Confirms {product} {version} is still exposed on {host}:{port}."
    ).rstrip()
