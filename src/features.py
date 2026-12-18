"""URL-only features. This module never fetches or opens the submitted URL."""

import ipaddress
import math
import re
import unicodedata
from collections import Counter
from difflib import SequenceMatcher
from urllib.parse import parse_qsl, urlsplit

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

URL_SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "is.gd", "cutt.ly", "rebrand.ly",
    "shorturl.at", "ow.ly", "buff.ly", "lnkd.in", "rb.gy",
}
SUSPICIOUS_TOKENS = {
    "login", "verify", "account", "update", "secure", "password", "signin",
    "confirm", "banking", "billing", "wallet", "recover", "urgent", "gift",
    "payment", "credential", "unlock", "suspended",
}
REDIRECT_KEYS = {"url", "redirect", "redirect_url", "next", "continue", "return", "returnto", "dest", "destination", "target"}
EXECUTABLE_EXTENSIONS = {".exe", ".scr", ".msi", ".bat", ".cmd", ".js", ".vbs", ".ps1", ".iso", ".img"}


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


def heuristic_assessment(value: str) -> dict:
    """Score visible URL risk signals and explain every contribution.

    This is a transparent screening heuristic, not a probability or a verdict.
    Points are capped to 100 so the UI can present a simple meter.
    """
    raw = str(value).strip()
    candidate = raw if "://" in raw else "//" + raw
    try:
        parsed = urlsplit(candidate)
        host = (parsed.hostname or "").lower().rstrip(".")
        port = parsed.port
    except ValueError:
        return {"score": 0, "level": "Invalid URL", "signals": ["Enter a syntactically valid URL with a hostname."]}
    if not host:
        return {"score": 0, "level": "Invalid URL", "signals": ["Enter a URL with a hostname."]}

    signals: list[tuple[int, str]] = []
    def add(points: int, reason: str) -> None:
        if points:
            signals.append((points, reason))

    ascii_host = _ascii_host(host)
    labels = host.split(".")
    host_labels = [label for label in labels if label and label != "www"]
    host_digits = sum(ch.isdigit() for ch in host)
    path_query = f"{parsed.path} {parsed.query}".lower()
    host_compact = _normalized_host(host).replace(".", "")
    suspicious_host_terms = sorted(token for token in SUSPICIOUS_TOKENS if token in host_compact)
    suspicious_url_terms = sorted(token for token in SUSPICIOUS_TOKENS if token in path_query)

    try:
        ipaddress.ip_address(host)
        add(24, "The hostname is an IP address rather than a recognizable domain.")
    except ValueError:
        pass
    if parsed.username is not None or parsed.password is not None:
        add(28, "The URL contains user-info before the @ sign, which can disguise the actual hostname.")
    if host.startswith("xn--") or ".xn--" in host:
        add(22, "The hostname contains punycode; inspect it for lookalike characters.")
    elif host != ascii_host:
        add(18, "The hostname contains non-ASCII characters that may resemble other letters.")

    brand_signals = [s for s in brand_impersonation(raw) if "impersonation" in s]
    for signal in brand_signals:
        add(28, signal)
    if ascii_host in URL_SHORTENERS or any(ascii_host.endswith("." + domain) for domain in URL_SHORTENERS):
        add(18, "A URL shortener hides the final destination until the link is expanded.")
    if len(raw) > 120:
        add(10, "The URL is unusually long.")
    elif len(raw) > 80:
        add(5, "The URL is longer than typical links.")
    if len(host_labels) > 4:
        add(10, "The hostname has many subdomain levels.")
    elif len(host_labels) > 3:
        add(5, "The hostname has several subdomain levels; read it from right to left.")
    if host.count("-") >= 3:
        add(9, "The hostname uses several hyphens.")
    elif host.count("-") >= 2:
        add(5, "The hostname contains multiple hyphens.")
    if len(host) >= 30:
        add(7, "The hostname is unusually long.")
    if host_digits >= 5 or (len(host) >= 12 and host_digits / max(1, len(host)) > 0.25):
        add(8, "The hostname contains an unusual number of digits.")

    tld = ascii_host.rsplit(".", 1)[-1]
    label = host_labels[-1] if host_labels else host
    entropy = 0.0
    if label:
        counts = Counter(label)
        entropy = -sum((n / len(label)) * math.log2(n / len(label)) for n in counts.values())
    if len(label) >= 16 and entropy >= 3.5:
        add(9, "The final hostname label is long and varied, which can indicate an automatically generated name.")
    if port is not None:
        add(8, f"The URL uses a nonstandard explicit port ({port}).")
    if parsed.scheme.lower() == "http":
        add(4, "The URL uses HTTP; this is a weak signal and does not by itself mean phishing.")
    if suspicious_host_terms:
        add(min(12, 4 + 2 * len(suspicious_host_terms)), "The hostname contains account or urgency wording: " + ", ".join(suspicious_host_terms) + ".")
    if suspicious_url_terms:
        add(min(6, 2 * len(suspicious_url_terms)), "The path or query asks for a sensitive action: " + ", ".join(suspicious_url_terms[:3]) + ".")
    redirect_targets = [v for k, v in parse_qsl(parsed.query, keep_blank_values=True) if k.lower().replace("-", "_") in REDIRECT_KEYS]
    if redirect_targets:
        if any(re.search(r"https?%3a|https?://|//", target, re.I) for target in redirect_targets):
            add(14, "A redirect parameter contains another URL, so the final destination may be hidden.")
        else:
            add(6, "The URL has a redirect-style parameter; inspect where it leads.")
    if any(parsed.path.lower().endswith(ext) for ext in EXECUTABLE_EXTENSIONS):
        add(10, "The URL points directly to a potentially executable or disk-image file.")

    points = min(100, sum(score for score, _ in signals))
    level = "High caution" if points >= 50 else "Review carefully" if points >= 25 else "Fewer warning signals"
    return {
        "score": points,
        "level": level,
        "signals": [f"+{score}: {reason}" for score, reason in signals] or ["No common warning patterns found; this does not prove the URL is safe."],
    }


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
    assessment = heuristic_assessment(raw)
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
        "heuristic_score": assessment["score"],
        "heuristic_signal_count": sum(signal.startswith("+") for signal in assessment["signals"]),
        "is_url_shortener": int(host in URL_SHORTENERS or any(host.endswith("." + domain) for domain in URL_SHORTENERS)),
        "has_redirect_parameter": int(any(k.lower().replace("-", "_") in REDIRECT_KEYS for k, _ in parse_qsl(query, keep_blank_values=True))),
        "executable_file_url": int(any((urlsplit(raw if "://" in raw else "//" + raw).path or "").lower().endswith(ext) for ext in EXECUTABLE_EXTENSIONS)),
    }


def feature_frame(urls) -> pd.DataFrame:
    return pd.DataFrame([extract_features(url) for url in urls])


def validate_url(value: str) -> bool:
    raw = str(value).strip()
    if not raw or len(raw) > 2048:
        return False
    try:
        parsed = urlsplit(raw if "://" in raw else "//" + raw)
        host = (parsed.hostname or "").rstrip(".")
        _ = parsed.port  # Accessing this validates the port syntax and range.
    except ValueError:
        return False
    if not host or (parsed.scheme and parsed.scheme.lower() not in {"http", "https"}):
        return False
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        pass
    try:
        ascii_host = host.encode("idna").decode("ascii").lower()
    except UnicodeError:
        return False
    labels = ascii_host.split(".")
    if len(labels) < 2 or len(ascii_host) > 253:
        return False
    label_pattern = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
    return all(label_pattern.fullmatch(label) for label in labels)
