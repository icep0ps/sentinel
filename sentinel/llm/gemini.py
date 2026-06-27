from __future__ import annotations
import httpx
from sentinel.config import GEMINI_API_KEY, GEMINI_MODEL

_BASE = "https://generativelanguage.googleapis.com/v1beta/models/{model}:generateContent"
_FALLBACK = '{"summary":"No API key configured.","risk":"UNKNOWN","important_changes":[],"recommendation":"Set GEMINI_API_KEY in .env"}'


def generate(prompt: str) -> str:
    if not GEMINI_API_KEY:
        return _FALLBACK
    try:
        resp = httpx.post(
            _BASE.format(model=GEMINI_MODEL),
            params={"key": GEMINI_API_KEY},
            json={"contents": [{"parts": [{"text": prompt}]}]},
            timeout=30,
        )
        resp.raise_for_status()
        return resp.json()["candidates"][0]["content"]["parts"][0]["text"]
    except Exception as e:
        return f'{{"summary":"Gemini error: {e}","risk":"UNKNOWN","important_changes":[],"recommendation":"Check API key and connectivity."}}'
