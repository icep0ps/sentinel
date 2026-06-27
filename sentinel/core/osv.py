from __future__ import annotations
import httpx
from sentinel.models import CVE
from sentinel.core import cache as _cache

_OSV_URL = "https://api.osv.dev/v1/query"
_NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"


def fetch_cvss(cve_id: str) -> float | None:
    """Fetch CVSS v3 base score from NVD."""
    key = f"nvd_{cve_id}"
    cached = _cache.get(key)
    if cached is not None:
        return cached  # type: ignore[return-value]
    try:
        resp = httpx.get(_NVD_URL, params={"cveId": cve_id}, timeout=10)
        resp.raise_for_status()
        items = resp.json().get("vulnerabilities", [])
        if not items:
            return None
        metrics = items[0]["cve"].get("metrics", {})
        for key_v in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
            if key_v in metrics:
                score = metrics[key_v][0]["cvssData"]["baseScore"]
                _cache.set(key, score)
                return float(score)
    except Exception:
        pass
    _cache.set(key, None)
    return None


def query_osv(package: str, version: str, ecosystem: str = "Linux") -> list[CVE]:
    key = f"osv_{package}_{version}"
    cached = _cache.get(key)
    if cached is not None:
        return [CVE(**c) for c in cached]

    try:
        resp = httpx.post(
            _OSV_URL,
            json={"package": {"name": package, "ecosystem": ecosystem}, "version": version},
            timeout=10,
        )
        resp.raise_for_status()
        vulns = resp.json().get("vulns", [])
    except Exception:
        return []

    cves: list[CVE] = []
    for v in vulns:
        cve_id = v.get("id", "")
        desc = v.get("summary", "")
        cvss: float | None = None
        for s in v.get("severity", []):
            if s.get("type") == "CVSS_V3":
                try:
                    cvss = float(s["score"].split("/")[0])
                except Exception:
                    pass
        cves.append(CVE(id=cve_id, description=desc, cvss=cvss))

    _cache.set(key, [{"id": c.id, "description": c.description, "cvss": c.cvss} for c in cves])
    return cves
