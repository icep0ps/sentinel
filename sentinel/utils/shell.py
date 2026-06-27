from __future__ import annotations
import subprocess


def run(cmd: list[str], *, check: bool = False) -> tuple[int, str, str]:
    """Run a command, return (returncode, stdout, stderr)."""
    result = subprocess.run(cmd, capture_output=True, text=True)
    if check and result.returncode != 0:
        raise RuntimeError(f"{' '.join(cmd)} failed: {result.stderr.strip()}")
    return result.returncode, result.stdout.strip(), result.stderr.strip()


def available(cmd: str) -> bool:
    """Check if a command exists on PATH."""
    code, _, _ = run(["which", cmd])
    return code == 0
