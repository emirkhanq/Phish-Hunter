"""Download raw URL lists from public feeds.

This module only fetches *lists of addresses* (plain text / CSV) and the Tranco
top-sites list. It never opens a phishing page itself -- that happens later, in
a controlled way, in ``ml.collect``.

Sources
-------
* Phishing: the OpenPhish community feed, served from its GitHub mirror
  (``openphish/public_feed``). The mirror's git history gives dated snapshots,
  which we use as an honest substitute for waiting a real week (drift test).
* Phishing (backup, for volume): the ``mitchellkrogza/Phishing.Database`` list.
* Legitimate: the Tranco top-sites list (a research-grade, rank-stable list).
"""

import csv
import io
import zipfile
from datetime import datetime

import requests

# Raw feed on GitHub (openphish.com/feed.txt redirects here).
OPENPHISH_RAW = "https://raw.githubusercontent.com/openphish/public_feed/{ref}/feed.txt"
OPENPHISH_COMMITS_API = "https://api.github.com/repos/openphish/public_feed/commits"
PHISHING_DB_ACTIVE = (
    "https://raw.githubusercontent.com/mitchellkrogza/"
    "Phishing.Database/master/phishing-links-ACTIVE.txt"
)
TRANCO_LATEST_ZIP = "https://tranco-list.eu/top-1m.csv.zip"

TIMEOUT = 30
HEADERS = {"User-Agent": "Phish-Hunter-Research/1.0"}


def _session():
    """A requests session that ignores system proxies for predictable fetches."""
    session = requests.Session()
    session.trust_env = False
    session.headers.update(HEADERS)
    return session


def _fetch_lines(url):
    """GET a text resource and return its non-empty, stripped lines."""
    with _session() as session:
        response = session.get(url, timeout=TIMEOUT)
        response.raise_for_status()
    return [line.strip() for line in response.text.splitlines() if line.strip()]


def fetch_openphish(ref="refs/heads/main"):
    """Return the OpenPhish feed URLs at a given git ref (branch or commit SHA)."""
    urls = _fetch_lines(OPENPHISH_RAW.format(ref=ref))
    # The feed is already one URL per line; de-duplicate while keeping order.
    seen, result = set(), []
    for url in urls:
        if url.startswith(("http://", "https://")) and url not in seen:
            seen.add(url)
            result.append(url)
    return result


def openphish_commit_before(date):
    """Find the newest feed commit SHA strictly before ``date`` (a ``datetime``).

    Used for the drift test: it lets us pull an *older* snapshot of the feed so
    we can train on older phishing URLs and test on newer ones.
    Returns ``(sha, commit_datetime)`` or ``(None, None)`` if nothing is found.
    """
    params = {"path": "feed.txt", "per_page": 1, "until": date.isoformat()}
    with _session() as session:
        response = session.get(OPENPHISH_COMMITS_API, params=params, timeout=TIMEOUT)
        response.raise_for_status()
        commits = response.json()
    if not commits:
        return None, None
    sha = commits[0]["sha"]
    when = commits[0]["commit"]["committer"]["date"]
    return sha, datetime.fromisoformat(when.replace("Z", "+00:00"))


def fetch_phishing_database(limit=None):
    """Return phishing URLs from the Phishing.Database ACTIVE list (backup)."""
    urls = [u for u in _fetch_lines(PHISHING_DB_ACTIVE)
            if u.startswith(("http://", "https://"))]
    return urls[:limit] if limit else urls


def fetch_tranco(count=1000):
    """Return the top ``count`` Tranco domains as ``http://`` URLs.

    Downloads the latest Tranco ``top-1m.csv.zip`` and reads the first rows.
    Each CSV row is ``rank,domain``; we keep the domain column.
    """
    with _session() as session:
        response = session.get(TRANCO_LATEST_ZIP, timeout=TIMEOUT)
        response.raise_for_status()
    archive = zipfile.ZipFile(io.BytesIO(response.content))
    name = archive.namelist()[0]
    urls = []
    with archive.open(name) as handle:
        reader = csv.reader(io.TextIOWrapper(handle, encoding="utf-8"))
        for row in reader:
            if len(row) >= 2:
                urls.append("http://" + row[1].strip())
            if len(urls) >= count:
                break
    return urls


if __name__ == "__main__":
    # Quick manual smoke test (no pages are opened, just lists).
    phish = fetch_openphish()
    print(f"OpenPhish current feed: {len(phish)} URLs")
    print("example:", phish[0] if phish else "(empty)")
    legit = fetch_tranco(5)
    print("Tranco top 5:", legit)
