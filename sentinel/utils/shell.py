from __future__ import annotations
import shutil
import subprocess


def run(cmd: list[str], *, check: bool = False, interactive: bool = False) -> tuple[int, str, str]:
    """Run a command, return (returncode, stdout, stderr).

    With interactive=True, stdout/stderr/stdin are inherited from the parent
    so the user can see and respond to prompts (e.g. sudo password, pacman
    confirmation) instead of them being swallowed by captured pipes.
    """
    if interactive:
        result = subprocess.run(cmd)
        return result.returncode, "", ""
    result = subprocess.run(cmd, capture_output=True, text=True)
    if check and result.returncode != 0:
        raise RuntimeError(f"{' '.join(cmd)} failed: {result.stderr.strip()}")
    return result.returncode, result.stdout.strip(), result.stderr.strip()


def available(cmd: str) -> bool:
    """Check if a command exists on PATH."""
    return shutil.which(cmd) is not None
