"""URL-only features. This module never fetches or opens the submitted URL."""

import ipaddress
import re
from urllib.parse import urlsplit

import pandas as pd

SUSPICIOUS_WORDS = (
    "login", "verify", "account", "update", "secure", "password", "signin",
    "confirm", "banking", "billing", "wallet", "recover", "urgent", "gift",
)


def extract_features(value: str) -> dict[str, float]:
    raw = str(value).strip()
    candidate = raw if "://" in raw else "//" + raw
    try:
        parsed = urlsplit(candidate)
        host = (parsed.hostname or "").lower()
        path = parsed.path or ""
        query = parsed.query or ""
        port = parsed.port
    except ValueError:
        host, path, query, port = "", "", "", None
    try:
        ipaddress.ip_address(host)
        has_ip = 1
    except ValueError:
        has_ip = 0
    host_core = host[4:] if host.startswith("www.") else host
    return {
        "url_length": len(raw), "host_length": len(host),
        "path_length": len(path), "query_length": len(query),
        "dot_count": raw.count("."), "hyphen_count": raw.count("-"),
        "at_count": raw.count("@"), "slash_count": raw.count("/"),
        "digit_count": sum(c.isdigit() for c in raw),
        "subdomain_count": max(0, len(host.split(".")) - 2),
        "has_ip": has_ip, "https": int(parsed.scheme.lower() == "https"),
        "has_port": int(port is not None),
        "has_punycode": int("xn--" in host_core),
        "suspicious_word_count": sum(word in raw.lower() for word in SUSPICIOUS_WORDS),
    }


def feature_frame(urls) -> pd.DataFrame:
    return pd.DataFrame([extract_features(url) for url in urls])


def validate_url(value: str) -> bool:
    raw = str(value).strip()
    parsed = urlsplit(raw if "://" in raw else "//" + raw)
    return bool(re.search(r"\.", parsed.hostname or ""))
