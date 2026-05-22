import json
from pathlib import Path

import structlog

log = structlog.get_logger()

FINGERPRINTS_PATH = Path("/app/data/fingerprints.json")
_FINGERPRINTS: list[dict] | None = None


def load_fingerprints() -> list[dict]:
    global _FINGERPRINTS
    if _FINGERPRINTS is not None:
        return _FINGERPRINTS
    try:
        with open(FINGERPRINTS_PATH, encoding="utf-8") as handle:
            all_fingerprints = json.load(handle)
    except Exception as exc:
        log.warning("fingerprints_unavailable", path=str(FINGERPRINTS_PATH), error=str(exc))
        _FINGERPRINTS = []
        return _FINGERPRINTS
    _FINGERPRINTS = [fp for fp in all_fingerprints if fp.get("vulnerable", False)]
    log.info("fingerprints_loaded", count=len(_FINGERPRINTS))
    return _FINGERPRINTS


def find_matching_fingerprint(cname: str) -> dict | None:
    cname_lower = (cname or "").lower()
    if not cname_lower:
        return None
    for fingerprint in load_fingerprints():
        for pattern in fingerprint.get("cname", []) or []:
            if pattern.lower() in cname_lower:
                return fingerprint
    return None
