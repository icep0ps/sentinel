from __future__ import annotations
from sentinel.utils.logger import log
from sentinel.utils.shell import run
from sentinel.models import PackageUpdate

_CHECKUPDATES_NO_UPDATES = 2


def get_pending_updates() -> list[PackageUpdate]:
    """Return pending updates from checkupdates."""
    code, stdout, stderr = run(["checkupdates"])
    if code == _CHECKUPDATES_NO_UPDATES:
        return []
    if code not in (0, 1):
        log.warning("checkupdates failed (exit %d): %s", code, stderr or "no error output")
        return []
    if not stdout:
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
    return get_package_repos([name])[name]


def get_package_repos(names: list[str]) -> dict[str, str]:
    """Return {name: repo} for a batch of packages in a single pacman call, defaulting to 'aur'."""
    result = {name: "aur" for name in names}
    if not names:
        return result
    _, stdout, _ = run(["pacman", "-Si", *names])
    current: str | None = None
    for line in stdout.splitlines():
        if line.startswith("Repository"):
            current = line.split(":", 1)[1].strip()
        elif line.startswith("Name") and current is not None:
            pkg_name = line.split(":", 1)[1].strip()
            if pkg_name in result:
                result[pkg_name] = current
    return result
