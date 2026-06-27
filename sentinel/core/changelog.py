from __future__ import annotations
from sentinel.core.github import get_release_notes, search_repo

# Map well-known packages to their GitHub repos
_KNOWN: dict[str, str] = {
    "firefox": "mozilla/gecko-dev",
    "linux": "torvalds/linux",
    "chromium": "chromium/chromium",
    "sqlite": "sqlite/sqlite",
    "openssl": "openssl/openssl",
    "curl": "curl/curl",
    "git": "git/git",
    "vim": "vim/vim",
    "neovim": "neovim/neovim",
    "python": "python/cpython",
}


def get_changelog(package: str, version: str) -> str:
    repo = _KNOWN.get(package.lower()) or search_repo(package)
    if not repo:
        return ""
    for tag in (f"v{version}", version, f"FIREFOX_{version.replace('.', '_')}_RELEASE"):
        notes = get_release_notes(repo, tag)
        if notes:
            return notes
    return ""


def get_links(package: str, version: str, repo: str) -> list[str]:
    """Return relevant URLs for a package update."""
    links = [f"https://archlinux.org/packages/?q={package}"]
    gh_repo = _KNOWN.get(package.lower())
    if gh_repo:
        links.append(f"https://github.com/{gh_repo}/releases/tag/v{version}")
    return links
