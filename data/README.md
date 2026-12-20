# Data

The classifier is trained on URLs collected from public feeds. No dataset files
are committed to git (they are large and contain attacker-controlled content);
this directory only documents how to reproduce them.

## Sources

- **Phishing:** the OpenPhish community feed, via its GitHub mirror
  (`openphish/public_feed`). Its git history provides dated snapshots, used for
  the temporal drift test. Backup for volume: `mitchellkrogza/Phishing.Database`.
- **Legitimate:** the Tranco top-sites list (`tranco-list.eu`).

## How to reproduce

From the project root, with the virtual environment active:

    python -m ml.collect phish --count 1000   # data/raw/phish_urls.csv
    python -m ml.collect legit --count 1000   # data/raw/legit_urls.csv
    python -m ml.collect pages  --round 1     # downloads each page's HTML
    python -m ml.collect enrich               # whois + TLS domain features

Then build features and train with `python -m ml.train`.

## Layout

- `raw/phish_urls.csv`, `raw/legit_urls.csv` — collected URLs with a first-seen date.
- `raw/pages_manifest.csv` — one row per fetched page (status, HTML file, label).
- `raw/html/` — downloaded HTML. **Attacker-controlled; do not open by hand.**
- `processed/` — numeric feature tables produced by `ml/features.py`.

## Safety

Pages are fetched only with GET requests, through an SSRF-protected fetcher that
validates every redirect hop, throttled to one request per second. No form is
ever submitted and no credentials are ever sent. Collection is run from the lab
VM only.
