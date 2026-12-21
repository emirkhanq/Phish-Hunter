"""Command-line phishing URL checker.

    python cli.py <url> [--json]

It fetches the page safely (same SSRF-protected fetcher as the website),
computes the URL, HTML and domain features, and prints the trained model's
phishing probability with the features that matter most.

Safety: only GET requests, every redirect hop validated, no form is ever
submitted. Run it against live phishing URLs only from the lab VM.
"""

import argparse
import json
import sys

import joblib
import pandas as pd

from app import fetch_html, validate_url
from backend.feature_extractor import extract_features
from ml import features
from ml.collect import _EXTRACT, _cert_info, _domain_age_days

MODEL_PATH = "models/phish_model.joblib"


def _domain_features(url):
    host = (url.split("//", 1)[-1].split("/", 1)[0]).split(":")[0].lower()
    registered = _EXTRACT(host).top_domain_under_public_suffix or host
    age, had_whois = _domain_age_days(registered)
    issuer, expiry_days, has_cert = _cert_info(host)
    issuer_l = (issuer or "").lower()
    return {
        "domain_age_days": age if age is not None else -1,
        "has_whois": had_whois,
        "has_valid_cert": has_cert,
        "cert_days_to_expiry": expiry_days if expiry_days is not None else -1,
        "cert_is_free": int(any(n in issuer_l for n in features.FREE_CERT_ISSUERS)),
    }


def check(url):
    """Return (probability, label, feature_dict) for a single URL."""
    bundle = joblib.load(MODEL_PATH)
    model, cols = bundle["model"], bundle["features"]

    validate_url(url)
    row = extract_features(url)
    html, final_url = fetch_html(url)
    row.update(features._html_features(html, final_url))
    row.update(_domain_features(url))

    vector = pd.DataFrame([{c: row.get(c, 0) for c in cols}])[cols]
    proba = float(model.predict_proba(vector)[0][1])
    return proba, int(proba >= 0.5), row, cols, model


def main():
    parser = argparse.ArgumentParser(description="Check if a URL is phishing.")
    parser.add_argument("url")
    parser.add_argument("--json", action="store_true", help="machine-readable output")
    args = parser.parse_args()

    try:
        proba, label, row, cols, model = check(args.url)
    except Exception as error:
        message = f"Could not check URL: {error}"
        if args.json:
            print(json.dumps({"ok": False, "error": str(error)}))
        else:
            print(message, file=sys.stderr)
        sys.exit(1)

    verdict = "PHISHING" if label else "LEGITIMATE"

    if args.json:
        print(json.dumps({
            "ok": True, "url": args.url, "phishing_probability": round(proba, 4),
            "verdict": verdict,
        }))
        return

    print(f"\nURL:        {args.url}")
    print(f"Verdict:    {verdict}")
    print(f"Phishing probability: {proba:.1%}")

    # Show this URL's values for the features that matter most. If the model
    # exposes importances (e.g. Random Forest) rank by them; otherwise show a
    # fixed set of the most informative content/domain features.
    if hasattr(model, "feature_importances_"):
        names = [c for c, _ in sorted(zip(cols, model.feature_importances_),
                                      key=lambda x: x[1], reverse=True)[:6]]
    else:
        names = [c for c in ("links_count", "external_link_ratio",
                             "external_links_count", "domain_age_days",
                             "has_valid_cert", "password_fields_count")
                 if c in cols]
    print("\nKey features for this URL:")
    for name in names:
        print(f"  {name:28s} = {row.get(name, 0)}")


if __name__ == "__main__":
    main()
