from __future__ import annotations
import httpx
from sentinel.core import cache as _cache

_NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"


def fetch_cvss(cve_id: str) -> float | None:
    """Fetch CVSS v3 base score from NVD."""
    key = f"nvd_{cve_id}"
    cached = _cache.get(key)
    if cached is not _cache.MISSING:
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
