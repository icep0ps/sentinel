from __future__ import annotations
from sentinel.core.pacman import get_pending_updates, get_package_repo
from sentinel.models import PackageUpdate


def fetch_updates() -> list[PackageUpdate]:
    """Fetch pending updates and annotate with repo."""
    updates = get_pending_updates()
    for u in updates:
        u.repo = get_package_repo(u.name)
    return updates
