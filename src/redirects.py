"""Opt-in, bounded redirect tracing built on the safe single-request fetcher."""

from urllib.parse import urljoin, urlsplit

from src.cloaking import CloakingScanError, PERSONAS, _fetch
from src.features import validate_url

MAX_REDIRECT_HOPS = 6


class RedirectScanError(RuntimeError):
    """Raised when a redirect chain cannot be safely inspected."""


def trace_redirects(url: str, max_hops: int = MAX_REDIRECT_HOPS) -> dict:
    """Inspect response redirects one at a time, validating every destination."""
    current = url.strip()
    if len(current) > 2048 or not validate_url(current):
        raise RedirectScanError("Enter a valid HTTP(S) URL before tracing.")
    seen = set()
    hops = []

    for _ in range(max_hops):
        normalized = current.split("#", 1)[0]
        if normalized in seen:
            raise RedirectScanError("A redirect loop was detected.")
        seen.add(normalized)
        try:
            response = _fetch(current, PERSONAS["Browser-like"])
        except CloakingScanError as exc:
            raise RedirectScanError(str(exc)) from exc

        location = response["location"]
        next_url = urljoin(current, location) if location else None
        hops.append({"url": current, "status": response["status"], "location": next_url})
        if response["status"] not in {300, 301, 302, 303, 307, 308} or not next_url:
            return {"hops": hops, "final_url": current, "complete": True}
        if len(next_url) > 2048 or not validate_url(next_url):
            raise RedirectScanError("A redirect points to an unsupported URL; tracing stopped before contacting it.")
        destination = urlsplit(next_url)
        if destination.username or destination.password:
            raise RedirectScanError("A redirect contains username/password credentials; tracing stopped.")
        if len(hops) >= max_hops:
            return {"hops": hops, "final_url": current, "complete": False}
        current = next_url

    return {"hops": hops, "final_url": current, "complete": False}
