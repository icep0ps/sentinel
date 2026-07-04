from __future__ import annotations
import httpx
from sentinel.config import GITHUB_TOKEN
from sentinel.core import cache as _cache

_HEADERS = {"Authorization": f"token {GITHUB_TOKEN}"} if GITHUB_TOKEN else {}


def get_release_notes(repo: str, tag: str) -> str:
    """Fetch GitHub release notes for owner/repo at a given tag."""
    key = f"gh_{repo}_{tag}".replace("/", "_")
    cached = _cache.get(key)
    if cached is not _cache.MISSING:
        return cached  # type: ignore[return-value]

    url = f"https://api.github.com/repos/{repo}/releases/tags/{tag}"
    try:
        resp = httpx.get(url, headers=_HEADERS, timeout=10)
        resp.raise_for_status()
        notes: str = resp.json().get("body", "")
    except Exception:
        notes = ""

    _cache.set(key, notes)
    return notes


def search_repo(package: str) -> str:
    """Try to find the GitHub repo slug for a package name. Returns 'owner/repo' or ''."""
    key = f"gh_search_{package}"
    cached = _cache.get(key)
    if cached is not _cache.MISSING:
        return cached  # type: ignore[return-value]

    try:
        resp = httpx.get(
            "https://api.github.com/search/repositories",
            params={"q": f"{package} arch linux", "per_page": 1},
            headers=_HEADERS,
            timeout=10,
        )
        resp.raise_for_status()
        items = resp.json().get("items", [])
        slug = items[0]["full_name"] if items else ""
    except Exception:
        slug = ""

    _cache.set(key, slug)
    return slug
