"""Turn collected raw data into numeric feature tables.

Two tables are produced, matching the "two models" design:

* ``dataset_full.csv``        -- URL + HTML + domain features, only for pages
                                 whose HTML we actually downloaded. Used for the
                                 main accuracy / precision / recall model.
* ``dataset_url_domain.csv``  -- URL + domain features for *every* collected URL
                                 (HTML not required), with the ``first_seen``
                                 date. Used for the temporal drift test, because
                                 these features survive even when a phishing page
                                 is already dead.

Feature extraction reuses the existing ``backend`` modules so the website, the
CLI and the training set all compute features the same way.
"""

import os

import pandas as pd

from backend.feature_extractor import extract_features
from backend.html_analyzer import analyze_html

DATA_RAW = os.path.join("data", "raw")
HTML_DIR = os.path.join(DATA_RAW, "html")
PROCESSED = os.path.join("data", "processed")

MANIFEST = os.path.join(DATA_RAW, "pages_manifest.csv")
DOMAIN_FEATURES = os.path.join(PROCESSED, "domain_features.csv")

DATASET_FULL = os.path.join(PROCESSED, "dataset_full.csv")
DATASET_URL_DOMAIN = os.path.join(PROCESSED, "dataset_url_domain.csv")

FREE_CERT_ISSUERS = ("let's encrypt", "zerossl", "google trust services")


def _load_domain_features():
    """Return a dict: url -> cleaned numeric domain features."""
    if not os.path.exists(DOMAIN_FEATURES):
        return {}
    frame = pd.read_csv(DOMAIN_FEATURES)
    table = {}
    for _, row in frame.iterrows():
        issuer = str(row.get("cert_issuer", "") or "").lower()
        table[row["url"]] = {
            "domain_age_days": int(row["domain_age_days"])
                if pd.notna(row.get("domain_age_days")) and row["domain_age_days"] != "" else -1,
            "has_whois": int(row.get("has_whois", 0) or 0),
            "has_valid_cert": int(row.get("has_valid_cert", 0) or 0),
            "cert_days_to_expiry": int(row["cert_days_to_expiry"])
                if pd.notna(row.get("cert_days_to_expiry")) and row["cert_days_to_expiry"] != "" else -1,
            "cert_is_free": int(any(name in issuer for name in FREE_CERT_ISSUERS)),
        }
    return table


def _empty_domain_features():
    return {"domain_age_days": -1, "has_whois": 0, "has_valid_cert": 0,
            "cert_days_to_expiry": -1, "cert_is_free": 0}


def _html_features(html, page_url):
    """Numeric HTML features derived from analyze_html()."""
    result = analyze_html(html, page_url)
    links = result["links_count"]
    return {
        "forms_count": result["forms_count"],
        "password_fields_count": result["password_fields_count"],
        "hidden_fields_count": result["hidden_fields_count"],
        "iframes_count": result["iframes_count"],
        "links_count": links,
        "external_links_count": result["external_links_count"],
        "external_form_actions_count": len(result["external_form_actions"]),
        "suspicious_text_count": len(result["suspicious_keywords"]),
        "external_link_ratio": round(result["external_links_count"] / links, 4) if links else 0.0,
    }


def build_url_domain_dataset():
    """URL + domain features for every collected URL (keeps first_seen date)."""
    manifest = pd.read_csv(MANIFEST)
    domain = _load_domain_features()
    rows = []
    for _, row in manifest.iterrows():
        try:
            feats = extract_features(row["url"])
        except ValueError:
            continue
        feats.update(domain.get(row["url"], _empty_domain_features()))
        feats["label"] = int(row["label"])
        feats["first_seen"] = row["first_seen"]
        feats["url"] = row["url"]
        rows.append(feats)
    frame = pd.DataFrame(rows)
    frame.to_csv(DATASET_URL_DOMAIN, index=False)
    print(f"Saved {len(frame)} rows to {DATASET_URL_DOMAIN}")
    return frame


def build_full_dataset():
    """URL + HTML + domain features for pages whose HTML we downloaded."""
    manifest = pd.read_csv(MANIFEST)
    domain = _load_domain_features()
    rows = []
    for _, row in manifest.iterrows():
        if int(row.get("fetched_ok", 0)) != 1 or not isinstance(row.get("html_file"), str):
            continue
        html_path = os.path.join(HTML_DIR, row["html_file"])
        if not os.path.exists(html_path):
            continue
        with open(html_path, encoding="utf-8") as handle:
            html = handle.read()
        try:
            feats = extract_features(row["url"])
            final_url = row["final_url"] if isinstance(row.get("final_url"), str) and row["final_url"] else row["url"]
            feats.update(_html_features(html, final_url))
        except ValueError:
            continue
        feats.update(domain.get(row["url"], _empty_domain_features()))
        feats["label"] = int(row["label"])
        feats["first_seen"] = row["first_seen"]
        feats["url"] = row["url"]
        rows.append(feats)
    frame = pd.DataFrame(rows)
    frame.to_csv(DATASET_FULL, index=False)
    print(f"Saved {len(frame)} rows to {DATASET_FULL}")
    return frame


# Columns that are identifiers / metadata, not model inputs.
NON_FEATURE_COLUMNS = ["label", "first_seen", "url"]

# Features deliberately excluded from the model (data-artifact guards).
#   https: legit URLs are stored as "http://domain", phishing as "https://..." --
#     an artifact of the lists, not a real signal; we use measured `has_valid_cert`.
#   Length/count features: our legit URLs are Tranco *homepages* (bare domains, no
#     path) while phishing URLs are deep links with long paths. That makes every
#     length-scaling feature a near-perfect but spurious separator (it drove a fake
#     100% accuracy). We drop them and keep length-independent signals: lexical URL
#     flags (IP, '@', punycode, keywords), HTML structure, and domain age/cert.
DROP_FEATURES = {
    "https",
    "url_length", "path_length", "hostname_length", "query_length",
    "subdomain_count", "dots_count", "digit_count", "hyphen_count",
    "special_character_count",
}


def feature_columns(frame):
    """Return the model-input column names for a built dataset."""
    return [c for c in frame.columns
            if c not in NON_FEATURE_COLUMNS and c not in DROP_FEATURES]


if __name__ == "__main__":
    build_full_dataset()
    build_url_domain_dataset()
