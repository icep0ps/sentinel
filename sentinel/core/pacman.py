from __future__ import annotations
from sentinel.utils.shell import run
from sentinel.models import PackageUpdate


def get_pending_updates() -> list[PackageUpdate]:
    """Return pending updates from checkupdates."""
    code, stdout, _ = run(["checkupdates"])
    if code not in (0, 1) or not stdout:  # exit 2 = no updates
        return []
    updates: list[PackageUpdate] = []
    for line in stdout.splitlines():
        parts = line.split()
        if len(parts) >= 4:
            # format: name current_ver -> new_ver
            updates.append(PackageUpdate(
                name=parts[0],
                current=parts[1],
                available=parts[3],
            ))
    return updates


def get_installed_packages() -> list[tuple[str, str]]:
    """Return list of (name, version) for all installed packages."""
    _, stdout, _ = run(["pacman", "-Q"])
    result = []
    for line in stdout.splitlines():
        parts = line.split(None, 1)
        if len(parts) == 2:
            result.append((parts[0], parts[1]))
    return result


def get_package_repo(name: str) -> str:
    """Return the repo a package belongs to, or 'aur'."""
    code, stdout, _ = run(["pacman", "-Si", name])
    if code != 0:
        return "aur"
    for line in stdout.splitlines():
        if line.startswith("Repository"):
            return line.split(":", 1)[1].strip()
    return "aur"
