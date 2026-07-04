from __future__ import annotations
import json
import time
from pathlib import Path
from sentinel.config import CACHE_DIR, CACHE_TTL

MISSING = object()  # sentinel distinguishing "no cache entry" from a cached None/falsy value


def _path(key: str) -> Path:
    return CACHE_DIR / f"{key}.json"


def get(key: str):
    p = _path(key)
    if not p.exists():
        return MISSING
    try:
        data = json.loads(p.read_text())
    except (json.JSONDecodeError, OSError):
        p.unlink(missing_ok=True)
        return MISSING
    if time.time() - data.get("_ts", 0) > CACHE_TTL:
        p.unlink(missing_ok=True)
        return MISSING
    return data.get("payload")


def set(key: str, payload: dict | list) -> None:  # noqa: A001
    _path(key).write_text(json.dumps({"_ts": time.time(), "payload": payload}))
