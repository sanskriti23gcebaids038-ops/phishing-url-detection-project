"""URL-only features. This module never fetches or opens the submitted URL."""

import ipaddress
import re
import unicodedata
from difflib import SequenceMatcher
from urllib.parse import urlsplit

import pandas as pd

SUSPICIOUS_WORDS = (
    "login", "verify", "account", "update", "secure", "password", "signin",
    "confirm", "banking", "billing", "wallet", "recover", "urgent", "gift",
)

# A small, explicit starter list. Extend it for a study using an authoritative,
# maintained source; this list is not a complete brand registry.
PROTECTED_BRANDS = {
    "paypal": ("PayPal", "paypal.com"),
    "google": ("Google", "google.com"),
    "microsoft": ("Microsoft", "microsoft.com"),
    "apple": ("Apple", "apple.com"),
    "amazon": ("Amazon", "amazon.com"),
    "netflix": ("Netflix", "netflix.com"),
    "instagram": ("Instagram", "instagram.com"),
    "linkedin": ("LinkedIn", "linkedin.com"),
    "github": ("GitHub", "github.com"),
    "bankofamerica": ("Bank of America", "bankofamerica.com"),
}

CONFUSABLES = str.maketrans({
    "а": "a", "ɑ": "a", "α": "a", "е": "e", "ε": "e", "ё": "e",
    "і": "i", "ι": "i", "ї": "i", "о": "o", "ο": "o", "р": "p",
    "ρ": "p", "с": "c", "ϲ": "c", "х": "x", "χ": "x", "у": "y",
    "γ": "y", "ј": "j", "κ": "k", "м": "m", "μ": "m", "т": "t",
    "τ": "t", "в": "b", "н": "h",
})


def _ascii_host(host: str) -> str:
    try:
        return host.encode("idna").decode("ascii").lower()
    except UnicodeError:
        return host.lower()


def _normalized_host(host: str) -> str:
    return unicodedata.normalize("NFKC", host).casefold().translate(CONFUSABLES)


def brand_impersonation(value: str) -> list[str]:
    """Return explainable warnings when a protected brand appears off-domain."""
    raw = str(value).strip()
    parsed = urlsplit(raw if "://" in raw else "//" + raw)
    host = (parsed.hostname or "").lower().rstrip(".")
    if not host:
        return []
    ascii_host = _ascii_host(host)
    normalized = _normalized_host(host)
    labels = normalized.split(".")
    alerts = []
    for token, (display, official_domain) in PROTECTED_BRANDS.items():
        # Legitimate subdomains are allowed only when the official domain is
        # the final hostname suffix (e.g. login.paypal.com).
        if ascii_host == official_domain or ascii_host.endswith("." + official_domain):
            continue
        exact_mention = token in normalized.replace(".", "")
        similarity = max(
            (SequenceMatcher(None, label.replace("-", ""), token).ratio() for label in labels),
            default=0.0,
        )
        if exact_mention or similarity >= 0.78:
            alerts.append(
                f"Possible {display} impersonation: this hostname is not under {official_domain}."
            )
    if host.startswith("xn--") or ".xn--" in host:
        alerts.append("Hostname contains an encoded internationalized domain (punycode).")
    elif host != ascii_host:
        alerts.append("Hostname contains non-ASCII characters; check for lookalike letters.")
    return list(dict.fromkeys(alerts))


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
    brand_alerts = brand_impersonation(raw)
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
        "brand_impersonation": int(any("impersonation" in x for x in brand_alerts)),
        "brand_alert_count": len(brand_alerts),
    }


def feature_frame(urls) -> pd.DataFrame:
    return pd.DataFrame([extract_features(url) for url in urls])


def validate_url(value: str) -> bool:
    raw = str(value).strip()
    parsed = urlsplit(raw if "://" in raw else "//" + raw)
    return bool(re.search(r"\.", parsed.hostname or ""))
