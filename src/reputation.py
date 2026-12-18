"""Opt-in PhishTank URL lookup. Submitted URLs are sent only on explicit request."""

import json
from urllib.error import HTTPError, URLError
from urllib.parse import urlencode
from urllib.request import Request, urlopen


PHISHTANK_ENDPOINT = "https://checkurl.phishtank.com/checkurl/"
USER_AGENT = "PhishGuard/1.0 (educational phishing URL detector)"


class ReputationLookupError(RuntimeError):
    """Raised when a reputation provider cannot return a usable result."""


def lookup_phishtank(url: str, app_key: str | None = None) -> dict:
    """Query PhishTank for one URL; this transmits the complete URL to the provider."""
    data = {"url": url, "format": "json"}
    if app_key:
        data["app_key"] = app_key
    request = Request(
        PHISHTANK_ENDPOINT,
        data=urlencode(data).encode("utf-8"),
        headers={
            "User-Agent": USER_AGENT,
            "Content-Type": "application/x-www-form-urlencoded",
            "Accept": "application/json",
        },
        method="POST",
    )
    try:
        with urlopen(request, timeout=8) as response:
            payload = json.loads(response.read().decode("utf-8"))
    except HTTPError as exc:
        if exc.code == 509:
            raise ReputationLookupError("PhishTank rate limit reached. Try again later or configure an application key.") from exc
        raise ReputationLookupError(f"PhishTank returned HTTP {exc.code}.") from exc
    except (URLError, TimeoutError, OSError) as exc:
        raise ReputationLookupError("PhishTank could not be reached. Local analysis is still available.") from exc
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ReputationLookupError("PhishTank returned an unreadable response.") from exc

    if not isinstance(payload, dict):
        raise ReputationLookupError("PhishTank returned an unexpected response.")
    meta = payload.get("meta", {})
    if isinstance(meta, dict) and meta.get("status") not in (None, "success"):
        raise ReputationLookupError("PhishTank could not complete this lookup. Check the application key or try again later.")
    results = payload.get("results", {})
    if not isinstance(results, (dict, list)) or not results:
        raise ReputationLookupError("PhishTank did not return a URL result.")
    if isinstance(results, list):
        entry = results[0] if results else {}
    elif isinstance(results, dict):
        entry = results
    else:
        entry = {}
    if not isinstance(entry, dict) or "in_database" not in entry:
        raise ReputationLookupError("PhishTank returned an incomplete URL result.")
    def truthy(value):
        return value is True or str(value).strip().lower() in {"true", "yes", "y", "1"}

    return {
        "in_database": truthy(entry.get("in_database", False)),
        "verified": truthy(entry.get("verified", False)),
        "valid": truthy(entry.get("valid", False)),
        "phish_id": entry.get("phish_id"),
        "detail_url": entry.get("phish_detail_page") or entry.get("phish_detail_url"),
        "verified_at": entry.get("verified_at") or entry.get("verification_time"),
    }
