from __future__ import annotations
import re
import httpx
from sentinel.models import AURInfo
from sentinel.core import cache as _cache

_AUR_RPC = "https://aur.archlinux.org/rpc/v5/info"
_PKGBUILD_URL = "https://aur.archlinux.org/cgit/aur.git/plain/PKGBUILD?h={pkg}"


def get_aur_info(package: str) -> AURInfo | None:
    key = f"aur_{package}"
    cached = _cache.get(key)
    if cached is not _cache.MISSING:
        return AURInfo(**cached) if cached else None

    try:
        resp = httpx.get(_AUR_RPC, params={"arg[]": package}, timeout=10)
        resp.raise_for_status()
        results = resp.json().get("results", [])
        if not results:
            return None
        r = results[0]
    except Exception:
        return None

    import datetime
    ts = r.get("LastModified", 0)
    last_updated = datetime.datetime.fromtimestamp(ts).strftime("%Y-%m-%d") if ts else "unknown"

    info = AURInfo(
        name=r.get("Name", package),
        maintainer=r.get("Maintainer") or "orphan",
        last_updated=last_updated,
        votes=r.get("NumVotes", 0),
        popularity=round(r.get("Popularity", 0.0), 2),
        out_of_date=bool(r.get("OutOfDate")),
        pkgbuild_issues=_audit_pkgbuild(package),
    )
    _cache.set(key, {
        "name": info.name, "maintainer": info.maintainer, "last_updated": info.last_updated,
        "votes": info.votes, "popularity": info.popularity, "out_of_date": info.out_of_date,
        "pkgbuild_issues": info.pkgbuild_issues,
    })
    return info


def _audit_pkgbuild(package: str) -> list[str]:
    try:
        resp = httpx.get(_PKGBUILD_URL.format(pkg=package), timeout=10)
        if resp.status_code != 200:
            return []
        text = resp.text
    except Exception:
        return []

    issues: list[str] = []
    if re.search(r"curl\s.*\|\s*(ba)?sh", text):
        issues.append("curl | bash pattern detected")
    if re.search(r"http://", text):
        issues.append("non-HTTPS source URL")
    if not re.search(r"(md5|sha\d+)sums\s*=", text):
        issues.append("missing checksums")
    if re.search(r"install\s*=", text) and re.search(r"\.(install)", text):
        issues.append("install hook present — review manually")
    return issues
