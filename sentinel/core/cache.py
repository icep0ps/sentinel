from __future__ import annotations
import json
import time
from pathlib import Path
from sentinel.config import CACHE_DIR, CACHE_TTL


def _path(key: str) -> Path:
    return CACHE_DIR / f"{key}.json"


def get(key: str) -> dict | list | None:
    p = _path(key)
    if not p.exists():
        return None
    data = json.loads(p.read_text())
    if time.time() - data.get("_ts", 0) > CACHE_TTL:
        p.unlink()
        return None
    return data.get("payload")


def set(key: str, payload: dict | list) -> None:  # noqa: A001
    _path(key).write_text(json.dumps({"_ts": time.time(), "payload": payload}))
