
import re
import ipaddress
from urllib.parse import urlparse
import tldextract


SUSPICIOUS_KEYWORDS = [
    "login",
    "verify",
    "account",
    "secure",
    "update",
    "password",
    "signin",
    "banking",
    "confirm",
    "wallet"
]


def extract_features(url):
    """Extract security-related features from a URL."""

    if not isinstance(url, str) or not url.strip():
        raise ValueError("URL must be a non-empty string")

    url = url.strip()

    if not re.match(r"^https?://", url, re.IGNORECASE):
        url = "http://" + url

    parsed = urlparse(url)

    if not parsed.hostname:
        raise ValueError("Invalid URL: hostname not found")

    hostname = parsed.hostname.lower()

    try:
        ipaddress.ip_address(hostname)
        has_ip = 1
    except ValueError:
        has_ip = 0

    extracted = tldextract.TLDExtract(suffix_list_urls=())(hostname)

    full_domain = hostname
    domain_parts = hostname.split(".")

    features = {
        "url_length": len(url),
        "hostname_length": len(hostname),
        "path_length": len(parsed.path),
        "query_length": len(parsed.query),
        "dots_count": url.count("."),
        "hyphen_count": url.count("-"),
        "at_symbol": int("@" in url),
        "https": int(parsed.scheme == "https"),
        "has_ip": has_ip,
        "subdomain_count": len(extracted.subdomain.split("."))
            if extracted.subdomain else 0,
        "digit_count": sum(char.isdigit() for char in url),
        "suspicious_keyword_count": sum(
            keyword in url.lower()
            for keyword in SUSPICIOUS_KEYWORDS
        ),
        "has_punycode": int("xn--" in full_domain),
        "has_double_slash_path": int("//" in parsed.path),
        "special_character_count": sum(
            char in "@%_=&?-" for char in url
        )
    }

    return features


if __name__ == "__main__":
    test_url = "http://secure-login.example.com/verify-account"

    result = extract_features(test_url)

    print("\nPHISH-HUNTER URL ANALYSIS")
    print("=" * 40)
    print("URL:", test_url)
    print("-" * 40)

    for feature, value in result.items():
        print(f"{feature}: {value}")
