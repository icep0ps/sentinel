from __future__ import annotations
from sentinel.core.pacman import get_pending_updates, get_package_repos
from sentinel.models import PackageUpdate


def fetch_updates() -> list[PackageUpdate]:
    """Fetch pending updates and annotate with repo."""
    updates = get_pending_updates()
    repos = get_package_repos([u.name for u in updates])
    for u in updates:
        u.repo = repos[u.name]
    return updates
