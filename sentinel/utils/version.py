from __future__ import annotations
from packaging.version import Version


def is_major_bump(old: str, new: str) -> bool:
    try:
        return Version(new).major > Version(old).major
    except Exception:
        return False


def is_minor_bump(old: str, new: str) -> bool:
    try:
        o, n = Version(old), Version(new)
        return n.major == o.major and n.minor > o.minor
    except Exception:
        return False


def calculate_risk(old: str, new: str, cves: list) -> str:
    """Derive risk from hard data: CVEs and version bump type."""
    if cves:
        max_cvss = max((c.cvss for c in cves if c.cvss is not None), default=None)
        if max_cvss is not None and max_cvss >= 7.0:
            return "HIGH"
        return "MEDIUM"
    if is_major_bump(old, new):
        return "MEDIUM"
    return "LOW"


def auto_summary(old: str, new: str, cves: list) -> str:
    """Rule-based summary with no AI."""
    if cves:
        return f"{len(cves)} CVE(s) fixed"
    if is_major_bump(old, new):
        return "Major release"
    if is_minor_bump(old, new):
        return "New features"
    # patch or pkgrel bump
    try:
        old_rel = old.rsplit("-", 1)[-1]
        new_rel = new.rsplit("-", 1)[-1]
        if old.rsplit("-", 1)[0] == new.rsplit("-", 1)[0] and old_rel != new_rel:
            return "Package rebuild"
    except Exception:
        pass
    return "Bug fixes"
