"""Keys set once in SWSuite's Settings and shared by its apps.

Inside SWSuite the portal's settings folder is mounted read-only at /run/swsuite. Its secrets.json
is read when a key is needed (re-read only when it changes), so a new key applies without a
restart. Standalone the folder isn't there and nothing changes.
"""
import json
import os

PATH = os.getenv("SWSUITE_KEYS_FILE", "/run/swsuite/secrets.json")
_cache: tuple[int | None, dict] = (None, {})


def managed() -> bool:
    """True inside SWSuite: keys are set in its Settings, not here."""
    return os.path.isdir(os.path.dirname(PATH))


def get(name: str) -> str:
    global _cache
    try:
        mtime = os.stat(PATH).st_mtime_ns
        if mtime != _cache[0]:
            with open(PATH, encoding="utf-8") as f:
                _cache = (mtime, json.load(f))
    except (OSError, ValueError):
        return ""
    value = _cache[1].get(name)
    return value if isinstance(value, str) else ""
