from __future__ import annotations
import os
from pathlib import Path
from dotenv import load_dotenv

load_dotenv()

GEMINI_API_KEY: str = os.getenv("GEMINI_API_KEY", "")
GEMINI_MODEL: str = os.getenv("GEMINI_MODEL", "gemini-2.5-flash")
GITHUB_TOKEN: str = os.getenv("GITHUB_TOKEN", "")
CACHE_TTL: int = int(os.getenv("CACHE_TTL", "3600"))
CACHE_DIR: Path = Path.home() / ".cache" / "sentinel"
CACHE_DIR.mkdir(parents=True, exist_ok=True)
