"""Domain-level features for a single URL: whois age and TLS certificate.

Kept in its own module (no Flask/collect imports) so the website, the CLI and the
collector can all compute the same domain features without a circular import.
"""

import contextlib
import os
import socket
import ssl
from datetime import datetime, timezone

import tldextract


@contextlib.contextmanager
def _quiet_stderr():
    """Silence the whois library's noisy "Error trying to connect" stderr.

    Redirects the stderr file descriptor so even the underlying whois subprocess
    stays quiet; the failure is still handled by returning no whois data.
    """
    devnull = os.open(os.devnull, os.O_WRONLY)
    saved = os.dup(2)
    try:
        os.dup2(devnull, 2)
        yield
    finally:
        os.dup2(saved, 2)
        os.close(devnull)
        os.close(saved)

# Offline tldextract (no network call for the suffix list), matching backend/.
_EXTRACT = tldextract.TLDExtract(suffix_list_urls=())

# Certificate authorities that issue free certificates (common with phishing).
FREE_CERT_ISSUERS = ("let's encrypt", "zerossl", "google trust services")


def registered_domain(host):
    """Return the registrable domain (e.g. sub.example.co.uk -> example.co.uk)."""
    return _EXTRACT(host).top_domain_under_public_suffix or host


def domain_age_days(domain):
    """Return (age_in_days, had_whois) from a whois lookup; (None, 0) on failure."""
    try:
        import whois
        with _quiet_stderr():
            data = whois.whois(domain)
        created = data.creation_date
        if isinstance(created, list):
            created = created[0]
        if not created:
            return None, 0
        if created.tzinfo is None:
            created = created.replace(tzinfo=timezone.utc)
        return (datetime.now(timezone.utc) - created).days, 1
    except Exception:
        return None, 0


def cert_info(host):
    """Return (issuer_org, days_to_expiry, has_valid_cert) from the TLS cert."""
    try:
        context = ssl.create_default_context()
        with socket.create_connection((host, 443), timeout=8) as sock:
            with context.wrap_socket(sock, server_hostname=host) as tls:
                cert = tls.getpeercert()
        issuer = dict(x[0] for x in cert.get("issuer", ()))
        org = issuer.get("organizationName", "")
        not_after = cert.get("notAfter")
        days = None
        if not_after:
            expiry = datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z")
            days = (expiry.replace(tzinfo=timezone.utc) - datetime.now(timezone.utc)).days
        return org, days, 1
    except Exception:
        return "", None, 0


def host_of(url):
    """Extract the lowercase hostname from a URL string."""
    return (url.split("//", 1)[-1].split("/", 1)[0]).split(":")[0].lower()


def domain_features(url):
    """Return the model's domain feature dict for a single URL (live lookups)."""
    host = host_of(url)
    registered = registered_domain(host)
    age, had_whois = domain_age_days(registered)
    issuer, expiry_days, has_cert = cert_info(host)
    issuer_l = (issuer or "").lower()
    return {
        "domain_age_days": age if age is not None else -1,
        "has_whois": had_whois,
        "has_valid_cert": has_cert,
        "cert_days_to_expiry": expiry_days if expiry_days is not None else -1,
        "cert_is_free": int(any(name in issuer_l for name in FREE_CERT_ISSUERS)),
    }
