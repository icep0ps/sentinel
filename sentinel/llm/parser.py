from __future__ import annotations
import json
import re
from sentinel.models import Analysis


def _extract_json(text: str) -> dict | list:
    # Try fenced code block first
    match = re.search(r"```(?:json)?\s*([\s\S]*?)```", text)
    if match:
        return json.loads(match.group(1).strip())
    # Try first [...] or {...} block
    match = re.search(r"(\[[\s\S]*\]|\{[\s\S]*\})", text)
    if match:
        return json.loads(match.group(0))
    return json.loads(text.strip())


def parse_batch(updates: list, text: str) -> list:
    """Parse a batch Gemini response into a list of Analysis objects."""
    try:
        items = _extract_json(text)
        if not isinstance(items, list):
            raise ValueError("not a list")
    except Exception as e:
        from sentinel.utils.logger import log
        log.debug("Batch parse error: %s | raw: %s", e, text)
        # Fall back: return UNKNOWN for every package
        return [
            Analysis(package=u.name, current=u.current, available=u.available,
                     risk="UNKNOWN", cves=[], summary="", important_changes=[],
                     recommendation="")
            for u in updates
        ]

    results = []
    item_map = {i.get("package", ""): i for i in items if isinstance(i, dict)}
    for u in updates:
        d = item_map.get(u.name, {})
        results.append(Analysis(
            package=u.name, current=u.current, available=u.available,
            risk=d.get("risk", "UNKNOWN"),  # type: ignore[arg-type]
            cves=[],
            summary=d.get("summary", ""),
            important_changes=d.get("important_changes", []),
            recommendation=d.get("recommendation", ""),
        ))
    return results


def parse_audit(text: str) -> dict:
    try:
        return _extract_json(text)  # type: ignore[return-value]
    except Exception:
        return {"summary": text[:200], "overall_risk": "UNKNOWN", "recommendations": []}
