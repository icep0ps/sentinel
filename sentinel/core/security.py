from __future__ import annotations
import json
from sentinel.utils.shell import run, available
from sentinel.models import CVE, AuditResult

_SEVERITY_MAP = {
    "critical": "CRITICAL",
    "high": "HIGH",
    "medium": "MEDIUM",
    "low": "LOW",
    "unknown": "UNKNOWN",
}
_ORDER = ["UNKNOWN", "LOW", "MEDIUM", "HIGH", "CRITICAL"]


def get_audit_map() -> dict[str, AuditResult]:
    """Return {package: AuditResult} for all packages arch-audit flags as vulnerable."""
    if not available("arch-audit"):
        return {}
    _, stdout, _ = run(["arch-audit", "--json"])
    if not stdout:
        return {}
    try:
        advisories = json.loads(stdout)
    except Exception:
        return {}

    pkg_map: dict[str, AuditResult] = {}
    for adv in advisories:
        severity = _SEVERITY_MAP.get(adv.get("severity", "").lower(), "UNKNOWN")
        cves = [CVE(id=c, description=adv.get("type", "")) for c in adv.get("issues", [])]
        fixed = adv.get("fixed") or "—"
        for pkg in adv.get("packages", []):
            if pkg not in pkg_map:
                pkg_map[pkg] = AuditResult(package=pkg, version=fixed, cves=[], risk="UNKNOWN")
            existing = pkg_map[pkg]
            existing.cves.extend(cves)
            if _ORDER.index(severity) > _ORDER.index(existing.risk):
                existing.risk = severity  # type: ignore[assignment]
            if existing.version == "—":
                existing.version = fixed

    # Fetch CVSS scores (best-effort, cached)
    from sentinel.core.osv import fetch_cvss
    for result in pkg_map.values():
        for cve in result.cves:
            cve.cvss = fetch_cvss(cve.id)

    return pkg_map


def run_arch_audit() -> list[AuditResult]:
    return list(get_audit_map().values())
