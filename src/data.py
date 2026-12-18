"""Small, transparent starter dataset for the offline phishing URL demo.

These examples are illustrative, not a representative or current threat feed.
Replace them with a licensed, dated dataset before drawing performance claims.
"""

from pathlib import Path

import pandas as pd

PROJECT_ROOT = Path(__file__).resolve().parents[1]
DATA_PATH = PROJECT_ROOT / "data" / "processed" / "url_examples.csv"

EXAMPLES = [
    ("https://www.google.com/search?q=weather", 0),
    ("https://www.wikipedia.org/wiki/Computer_security", 0),
    ("https://github.com/openai", 0),
    ("https://www.microsoft.com/en-us/security", 0),
    ("https://support.apple.com/en-us", 0),
    ("https://www.amazon.com/gp/help/customer/display.html", 0),
    ("https://www.paypal.com/us/home", 0),
    ("https://www.bankofamerica.com/", 0),
    ("https://www.linkedin.com/feed/", 0),
    ("https://docs.python.org/3/", 0),
    ("https://www.mozilla.org/en-US/firefox/", 0),
    ("https://www.cloudflare.com/learning/", 0),
    ("https://www.nytimes.com/", 0),
    ("https://www.gov.uk/", 0),
    ("https://www.un.org/", 0),
    ("https://www.netflix.com/browse", 0),
    ("https://store.steampowered.com/", 0),
    ("https://www.adobe.com/acrobat.html", 0),
    ("https://www.dropbox.com/login", 0),
    ("https://www.instagram.com/", 0),
    ("http://paypal-account-security.example/login/verify", 1),
    ("http://secure-login-paypal.example/confirm", 1),
    ("https://appleid.verify-account.example/signin", 1),
    ("http://microsoft-password-reset.example/update", 1),
    ("http://bankofamerica.verify-user.example/session", 1),
    ("https://amazon-security-alert.example/login", 1),
    ("http://192.0.2.10/secure/account/login", 1),
    ("https://xn--pple-43d.example/signin", 1),
    ("http://login.example@evil.example/account", 1),
    ("https://account-update.example/confirm/credentials", 1),
    ("http://verify-identity.example/urgent/action", 1),
    ("https://secure-billing.example/payment/update", 1),
    ("http://free-gift-card.example/claim-now", 1),
    ("https://webmail-session-expired.example/auth", 1),
    ("http://signin-alert.example/validate/account", 1),
    ("https://paypal.com.login-check.example/", 1),
    ("http://support-microsoft.example/remote-help", 1),
    ("https://crypto-wallet-recovery.example/phrase", 1),
    ("http://delivery-fee-payment.example/track", 1),
    ("https://account-protection.example/password", 1),
]


def load_examples() -> pd.DataFrame:
    """Read an optional user CSV, otherwise return bundled illustrative examples."""
    if DATA_PATH.exists():
        return pd.read_csv(DATA_PATH)
    return pd.DataFrame(EXAMPLES, columns=["url", "label"])


if __name__ == "__main__":
    DATA_PATH.parent.mkdir(parents=True, exist_ok=True)
    pd.DataFrame(EXAMPLES, columns=["url", "label"]).to_csv(DATA_PATH, index=False)
    print(f"Wrote {len(EXAMPLES)} starter examples to {DATA_PATH}")
