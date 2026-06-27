from __future__ import annotations

RISK_COLORS = {
    "LOW": "green",
    "MEDIUM": "yellow",
    "HIGH": "red",
    "CRITICAL": "bold red",
    "UNKNOWN": "dim",
}

REPO_COLORS = {
    "core": "cyan",
    "extra": "blue",
    "multilib": "magenta",
    "aur": "yellow",
}


def risk_color(risk: str) -> str:
    return RISK_COLORS.get(risk.upper(), "dim")


def repo_color(repo: str) -> str:
    return REPO_COLORS.get(repo.lower(), "white")
