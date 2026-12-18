"""Safe, opt-in comparison of two HTTP response personas.

Only public HTTP(S) hosts on ports 80/443 are contacted. DNS is resolved and
pinned to a globally routable address, redirects are not followed, cookies and
scripts are never used, and response bodies are capped.
"""

import http.client
import ipaddress
import socket
import ssl
from difflib import SequenceMatcher
from html.parser import HTMLParser
from urllib.parse import urlsplit

from src.features import validate_url

MAX_BODY_BYTES = 512 * 1024
PERSONAS = {
    "Browser-like": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/131.0.0.0 Safari/537.36",
    "Crawler-like (simulated)": "PhishGuard-Crawler/1.0 (+educational comparison; not Googlebot)",
}


class CloakingScanError(RuntimeError):
    """Raised when a safe two-persona request cannot be completed."""


class _TextExtractor(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.hidden = 0
        self.in_title = False
        self.title_parts = []
        self.text_parts = []

    def handle_starttag(self, tag, attrs):
        tag = tag.lower()
        if tag in {"script", "style", "noscript", "svg", "template"}:
            self.hidden += 1
        if tag == "title":
            self.in_title = True

    def handle_endtag(self, tag):
        tag = tag.lower()
        if tag in {"script", "style", "noscript", "svg", "template"} and self.hidden:
            self.hidden -= 1
        if tag == "title":
            self.in_title = False

    def handle_data(self, data):
        if self.in_title:
            self.title_parts.append(data)
        if not self.hidden:
            self.text_parts.append(data)


def _public_ip_for(host: str, port: int) -> str:
    try:
        records = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        raise CloakingScanError("The hostname could not be resolved.") from exc
    addresses = list(dict.fromkeys(record[4][0] for record in records))
    if not addresses:
        raise CloakingScanError("The hostname did not resolve to an address.")
    parsed_ips = [ipaddress.ip_address(address) for address in addresses]
    if any(not address.is_global for address in parsed_ips):
        raise CloakingScanError("Private, local, and mixed public/private destinations are blocked.")
    return addresses[0]


class _PinnedHTTPConnection(http.client.HTTPConnection):
    def __init__(self, host, ip, port, timeout):
        super().__init__(host, port=port, timeout=timeout)
        self.pinned_ip = ip

    def connect(self):
        self.sock = socket.create_connection((self.pinned_ip, self.port), self.timeout)


class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    def __init__(self, host, ip, port, timeout):
        super().__init__(host, port=port, timeout=timeout, context=ssl.create_default_context())
        self.pinned_ip = ip

    def connect(self):
        sock = socket.create_connection((self.pinned_ip, self.port), self.timeout)
        self.sock = self._context.wrap_socket(sock, server_hostname=self.host)


def _fetch(url: str, persona: str) -> dict:
    parsed = urlsplit(url)
    if parsed.username or parsed.password:
        raise CloakingScanError("URLs containing username/password credentials are blocked.")
    scheme = parsed.scheme.lower()
    port = parsed.port or (443 if scheme == "https" else 80)
    expected_port = 443 if scheme == "https" else 80
    if scheme not in {"http", "https"} or port != expected_port:
        raise CloakingScanError("Only HTTP on port 80 and HTTPS on port 443 are allowed.")
    host = parsed.hostname
    if not host:
        raise CloakingScanError("The URL has no hostname.")
    try:
        ipaddress.ip_address(host)
    except ValueError:
        pass
    else:
        raise CloakingScanError("Direct IP-address destinations are blocked; use a public domain name.")
    pinned_ip = _public_ip_for(host, port)
    target = parsed.path or "/"
    if parsed.query:
        target += "?" + parsed.query
    connection_type = _PinnedHTTPSConnection if scheme == "https" else _PinnedHTTPConnection
    connection = connection_type(host, pinned_ip, port, timeout=5)
    try:
        connection.request(
            "GET",
            target,
            headers={
                "User-Agent": persona,
                "Accept": "text/html,application/xhtml+xml,text/plain;q=0.8,*/*;q=0.1",
                "Accept-Language": "en-US,en;q=0.8",
                "Connection": "close",
            },
        )
        response = connection.getresponse()
        content_type = response.headers.get("Content-Type", "").lower()
        location = response.headers.get("Location")
        body = response.read(MAX_BODY_BYTES + 1)
        if len(body) > MAX_BODY_BYTES:
            body = body[:MAX_BODY_BYTES]
        if not ("text/html" in content_type or "application/xhtml+xml" in content_type or "text/plain" in content_type):
            text = ""
            title = ""
        else:
            charset = response.headers.get_content_charset() or "utf-8"
            try:
                markup = body.decode(charset, errors="replace")
            except LookupError:
                markup = body.decode("utf-8", errors="replace")
            extractor = _TextExtractor()
            extractor.feed(markup)
            title = " ".join(" ".join(extractor.title_parts).split())[:250]
            text = " ".join(" ".join(extractor.text_parts).split())[:5000]
        return {
            "status": response.status,
            "content_type": content_type,
            "location": location,
            "title": title,
            "text": text,
        }
    except (OSError, http.client.HTTPException, ssl.SSLError, TimeoutError) as exc:
        raise CloakingScanError("The site did not return a comparable response within the safety timeout.") from exc
    finally:
        connection.close()


def scan_two_personas(url: str) -> dict:
    """Request one URL twice and report whether its responses materially differ."""
    if not validate_url(url):
        raise CloakingScanError("Enter a valid HTTP(S) URL before scanning.")
    if len(url) > 2048:
        raise CloakingScanError("URLs longer than 2,048 characters are not supported.")
    browser = _fetch(url, PERSONAS["Browser-like"])
    crawler = _fetch(url, PERSONAS["Crawler-like (simulated)"])
    left, right = browser["text"], crawler["text"]
    if left and right:
        # Bound comparison cost for unusually repetitive page text.
        similarity = SequenceMatcher(None, left[:1500].casefold(), right[:1500].casefold(), autojunk=False).ratio()
    else:
        similarity = None
    signals = []
    if browser["status"] != crawler["status"]:
        signals.append(f"HTTP status differed ({browser['status']} vs {crawler['status']}).")
    if browser["location"] != crawler["location"]:
        signals.append("Redirect destination differed between personas (redirects were not followed).")
    if browser["title"] != crawler["title"]:
        signals.append("Page title differed between personas.")
    if similarity is not None and similarity < 0.65:
        signals.append("Visible text differed substantially between personas.")
    if similarity is None:
        signals.append("Comparable HTML/text was not returned for both personas.")
    if not signals:
        signals.append("No major response difference was detected in this comparison.")
    return {
        "possible_cloaking": any(
            signal.startswith(("HTTP status differed", "Redirect destination differed", "Page title differed", "Visible text differed"))
            for signal in signals
        ),
        "similarity": similarity,
        "signals": signals,
        "browser": browser,
        "crawler": crawler,
    }
