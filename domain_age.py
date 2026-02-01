from __future__ import annotations
from datetime import datetime, timezone
from typing import Optional, Dict, Any
import contextlib
import io
import socket
import json
import os

try:
    import whois  
except Exception:
    whois = None

CACHE_PATH = "whois_age_cache.json"
_DOMAIN_AGE_CACHE: Dict[str, Optional[int]] = {}


def load_cache() -> None:
    #Load cached domain age values from disk
    global _DOMAIN_AGE_CACHE

    if not os.path.exists(CACHE_PATH):
        return

    try:
        with open(CACHE_PATH, "r", encoding="utf-8") as f:
            raw = json.load(f)

        if isinstance(raw, dict):
            cleaned: Dict[str, Optional[int]] = {}
            for domain, value in raw.items():
                if isinstance(domain, str) and (value is None or isinstance(value, int)):
                    cleaned[domain] = value
            _DOMAIN_AGE_CACHE = cleaned

    except Exception:
        pass


def save_cache() -> None:
    #Persist domain age cache to disk.
    try:
        with open(CACHE_PATH, "w", encoding="utf-8") as f:
            json.dump(_DOMAIN_AGE_CACHE, f, ensure_ascii=False, indent=2)
    except Exception:
        pass


def _normalize_datetime(value: Any) -> Optional[datetime]:
    #Convert WHOIS creation_date field into a single datetime.
    if value is None:
        return None

    if isinstance(value, list):
        valid_dates = [v for v in value if isinstance(v, datetime)]
        return min(valid_dates) if valid_dates else None

    if isinstance(value, datetime):
        return value

    return None


def domain_age_days(registered_domain: str, timeout_seconds: int = 4) -> Optional[int]:
    #Retrieve domain age (in days) using WHOIS lookup.
    #Suppresses WHOIS output, uses persistent caching, returns None if age cannot be determined

    domain = (registered_domain or "").strip().lower()
    if not domain:
        return None

    if domain in _DOMAIN_AGE_CACHE:
        return _DOMAIN_AGE_CACHE[domain]

    if whois is None:
        _DOMAIN_AGE_CACHE[domain] = None
        return None

    previous_timeout = socket.getdefaulttimeout()
    socket.setdefaulttimeout(timeout_seconds)

    try:
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            record = whois.whois(domain)

        if isinstance(record, dict):
            created = record.get("creation_date")
        else:
            created = getattr(record, "creation_date", None)

        created_dt = _normalize_datetime(created)
        if created_dt is None:
            _DOMAIN_AGE_CACHE[domain] = None
            return None

        if created_dt.tzinfo is None:
            created_dt = created_dt.replace(tzinfo=timezone.utc)

        now = datetime.now(timezone.utc)
        age_days = (now - created_dt).days

        if age_days < 0:
            _DOMAIN_AGE_CACHE[domain] = None
            return None

        _DOMAIN_AGE_CACHE[domain] = age_days
        return age_days

    except Exception:
        _DOMAIN_AGE_CACHE[domain] = None
        return None

    finally:
        socket.setdefaulttimeout(previous_timeout)
