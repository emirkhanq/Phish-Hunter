"""Collect raw data for the phishing classifier.

Run as a module with one of four sub-commands:

    python -m ml.collect phish  [--count 1000]   # build the phishing URL list
    python -m ml.collect legit  [--count 1000]   # build the legitimate URL list
    python -m ml.collect pages  [--round 1]      # safely download each page's HTML
    python -m ml.collect enrich                  # add domain features (whois, TLS)

Recommended order: ``phish`` and ``legit`` first (they only write URL lists),
then ``pages`` (the slow step that visits sites), then ``enrich``.

Safety
------
* Pages are fetched through ``app.fetch_html``, which validates every redirect
  hop and blocks private/non-public addresses (SSRF protection).
* We only ever issue GET requests. We never submit a form or send credentials.
* Requests are throttled to at most one per second.
* Raw HTML is written to ``data/raw/html/`` and is *not* meant to be opened by
  hand -- it is attacker-controlled phishing markup.
"""

import argparse
import csv
import hashlib
import os
import ssl
import socket
import time
from datetime import datetime, timedelta, timezone

import tldextract

from app import fetch_html, validate_url
from ml import sources

DATA_RAW = os.path.join("data", "raw")
HTML_DIR = os.path.join(DATA_RAW, "html")
PROCESSED = os.path.join("data", "processed")

PHISH_URLS = os.path.join(DATA_RAW, "phish_urls.csv")
LEGIT_URLS = os.path.join(DATA_RAW, "legit_urls.csv")
MANIFEST = os.path.join(DATA_RAW, "pages_manifest.csv")
DOMAIN_FEATURES = os.path.join(PROCESSED, "domain_features.csv")

THROTTLE_SECONDS = 1.0  # assignment rule: no more than 1 request per second

# tldextract without network calls (offline suffix handling), matching backend/.
_EXTRACT = tldextract.TLDExtract(suffix_list_urls=())


def _ensure_dirs():
    for path in (DATA_RAW, HTML_DIR, PROCESSED):
        os.makedirs(path, exist_ok=True)


def _write_url_csv(path, rows):
    """Write URL rows (url, first_seen, source) to a CSV."""
    with open(path, "w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=["url", "first_seen", "source"])
        writer.writeheader()
        writer.writerows(rows)


def _read_csv(path):
    if not os.path.exists(path):
        return []
    with open(path, newline="", encoding="utf-8") as handle:
        return list(csv.DictReader(handle))


# --------------------------------------------------------------------------- #
# phish: build the phishing URL list, with a first-seen date for drift testing
# --------------------------------------------------------------------------- #

def collect_phish(count):
    """Gather up to ``count`` unique phishing URLs, each tagged with a date.

    We start from the current OpenPhish feed, then walk back through the feed's
    git history to add older URLs. Each URL keeps the EARLIEST snapshot date it
    was seen in (``first_seen``) -- this date is what the drift test splits on.
    If OpenPhish alone is short, we top up from the Phishing.Database list.
    """
    _ensure_dirs()
    first_seen = {}   # url -> earliest ISO date string
    source_of = {}    # url -> source label
    now = datetime.now(timezone.utc)

    def add(urls, date_iso, source):
        for url in urls:
            if url not in first_seen or date_iso < first_seen[url]:
                first_seen[url] = date_iso
                source_of.setdefault(url, source)

    # Current snapshot.
    print("Fetching current OpenPhish feed ...")
    add(sources.fetch_openphish(), now.date().isoformat(), "openphish")
    print(f"  have {len(first_seen)} URLs")

    # Walk back through history for more URLs and older dates (for drift).
    try:
        for weeks_back in range(1, 9):               # up to ~2 months back
            if len(first_seen) >= count:
                break
            target = now - timedelta(weeks=weeks_back)
            sha, when = sources.openphish_commit_before(target)
            if not sha:
                break
            snap = sources.fetch_openphish(ref=sha)
            add(snap, when.date().isoformat(), "openphish")
            print(f"  snapshot {when.date()} (+{len(snap)}) -> total {len(first_seen)}")
            time.sleep(THROTTLE_SECONDS)
    except Exception as error:                        # network / API limit
        print(f"  history walk stopped: {error}")

    # Top up from the backup list if still short.
    if len(first_seen) < count:
        print("Topping up from Phishing.Database ...")
        try:
            add(sources.fetch_phishing_database(limit=count * 2),
                now.date().isoformat(), "phishing_database")
        except Exception as error:
            print(f"  backup fetch failed: {error}")

    rows = [{"url": url, "first_seen": first_seen[url], "source": source_of[url]}
            for url in list(first_seen)[:count]]
    _write_url_csv(PHISH_URLS, rows)
    print(f"Saved {len(rows)} phishing URLs to {PHISH_URLS}")


# --------------------------------------------------------------------------- #
# legit: build the legitimate URL list from Tranco
# --------------------------------------------------------------------------- #

def collect_legit(count):
    _ensure_dirs()
    today = datetime.now(timezone.utc).date().isoformat()
    print(f"Fetching top {count} Tranco domains ...")
    urls = sources.fetch_tranco(count)
    rows = [{"url": url, "first_seen": today, "source": "tranco"} for url in urls]
    _write_url_csv(LEGIT_URLS, rows)
    print(f"Saved {len(rows)} legitimate URLs to {LEGIT_URLS}")


# --------------------------------------------------------------------------- #
# pages: safely download the HTML for each collected URL
# --------------------------------------------------------------------------- #

def _manifest_index():
    """Return the set of URLs already present in the manifest (for resuming)."""
    return {row["url"] for row in _read_csv(MANIFEST)}


def _html_name(url):
    return hashlib.sha1(url.encode("utf-8")).hexdigest() + ".html"


def collect_pages(round_no):
    """Fetch HTML for every URL not yet in the manifest. GET only, 1 req/sec."""
    _ensure_dirs()
    done = _manifest_index()

    targets = []
    for path, label in ((PHISH_URLS, 1), (LEGIT_URLS, 0)):
        for row in _read_csv(path):
            if row["url"] not in done:
                targets.append((row["url"], label, row["first_seen"], row["source"]))

    if not targets:
        print("Nothing new to fetch (manifest already covers all URLs).")
        return

    print(f"Fetching {len(targets)} pages (round {round_no}, 1/sec, GET only) ...")
    new_file = not os.path.exists(MANIFEST)
    fields = ["url", "label", "source", "first_seen", "round",
              "fetched_ok", "final_url", "html_file", "error", "fetch_time"]

    with open(MANIFEST, "a", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=fields)
        if new_file:
            writer.writeheader()

        for i, (url, label, first_seen, source) in enumerate(targets, 1):
            record = {
                "url": url, "label": label, "source": source,
                "first_seen": first_seen, "round": round_no,
                "fetched_ok": 0, "final_url": "", "html_file": "",
                "error": "", "fetch_time": datetime.now(timezone.utc).isoformat(),
            }
            try:
                validate_url(url)                     # SSRF guard before anything
                html, final_url = fetch_html(url)     # validates every redirect
                name = _html_name(url)
                with open(os.path.join(HTML_DIR, name), "w", encoding="utf-8") as out:
                    out.write(html)
                record.update(fetched_ok=1, final_url=final_url, html_file=name)
            except Exception as error:
                record["error"] = str(error)[:200]

            writer.writerow(record)
            handle.flush()
            if i % 50 == 0 or i == len(targets):
                print(f"  {i}/{len(targets)} done")
            time.sleep(THROTTLE_SECONDS)

    print(f"Updated manifest: {MANIFEST}")


# --------------------------------------------------------------------------- #
# enrich: domain-level features (domain age via whois, TLS certificate issuer)
# --------------------------------------------------------------------------- #

def _domain_age_days(domain):
    """Return (age_in_days, had_whois) using a whois lookup; (None, 0) on failure."""
    try:
        import whois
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


def _cert_info(host):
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


def collect_enrich():
    """Add whois/TLS domain features for every URL in the manifest."""
    _ensure_dirs()
    rows = _read_csv(MANIFEST)
    if not rows:
        print("No manifest found -- run `pages` first.")
        return

    socket.setdefaulttimeout(3)    # keep a slow whois/TLS query from hanging the run
    # Hosts whose page never loaded are dead -- skip their TLS handshake (it would
    # only time out). These lookups are single, lightweight requests to registrars
    # and live hosts, not repeated scraping, so a short throttle is enough.
    alive = {row["url"] for row in rows if row.get("fetched_ok") == "1"}
    urls = sorted({row["url"] for row in rows})
    print(f"Enriching {len(urls)} domains (whois + TLS) ...")
    fields = ["url", "registered_domain", "domain_age_days", "has_whois",
              "cert_issuer", "cert_days_to_expiry", "has_valid_cert"]

    whois_cache = {}   # registered_domain -> (age_days, had_whois); many phishing
                       # URLs share one domain (e.g. pages.dev), so look it up once.

    with open(DOMAIN_FEATURES, "w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=fields)
        writer.writeheader()
        for i, url in enumerate(urls, 1):
            host = (url.split("//", 1)[-1].split("/", 1)[0]).split(":")[0].lower()
            registered = _EXTRACT(host).top_domain_under_public_suffix or host
            if registered not in whois_cache:
                whois_cache[registered] = _domain_age_days(registered)
                time.sleep(0.3)                # throttle only real whois lookups
            age, had_whois = whois_cache[registered]
            if url in alive:                   # only probe TLS on hosts that responded
                issuer, expiry_days, has_cert = _cert_info(host)
                time.sleep(0.3)
            else:
                issuer, expiry_days, has_cert = "", None, 0
            writer.writerow({
                "url": url,
                "registered_domain": registered,
                "domain_age_days": age if age is not None else "",
                "has_whois": had_whois,
                "cert_issuer": issuer,
                "cert_days_to_expiry": expiry_days if expiry_days is not None else "",
                "has_valid_cert": has_cert,
            })
            handle.flush()
            if i % 100 == 0 or i == len(urls):
                print(f"  {i}/{len(urls)} done")

    print(f"Saved domain features to {DOMAIN_FEATURES}")


def main():
    parser = argparse.ArgumentParser(description="Collect phishing-detection data.")
    sub = parser.add_subparsers(dest="command", required=True)

    p_phish = sub.add_parser("phish", help="build the phishing URL list")
    p_phish.add_argument("--count", type=int, default=1000)

    p_legit = sub.add_parser("legit", help="build the legitimate URL list")
    p_legit.add_argument("--count", type=int, default=1000)

    p_pages = sub.add_parser("pages", help="download HTML for collected URLs")
    p_pages.add_argument("--round", dest="round_no", type=int, default=1)

    sub.add_parser("enrich", help="add whois/TLS domain features")

    args = parser.parse_args()
    if args.command == "phish":
        collect_phish(args.count)
    elif args.command == "legit":
        collect_legit(args.count)
    elif args.command == "pages":
        collect_pages(args.round_no)
    elif args.command == "enrich":
        collect_enrich()


if __name__ == "__main__":
    main()
