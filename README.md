# Phish-Hunter

A phishing-site detection project (course project P2, *Cyber Attacks and
Defences*). It collects phishing and legitimate URLs, extracts features from the
**URL, the page HTML and the domain**, trains a classifier, and serves it through
a website and a command-line checker.

On a held-out test set the gradient-boosting model reaches **~86% accuracy**
(0.85 cross-validation), well above a hand-written rule baseline (~60%).

## Quick start (Docker)

```bash
git clone https://github.com/emirkhanq/Phish-Hunter.git
cd Phish-Hunter
docker compose up --build
```

Open <http://localhost:5000>, paste a URL and scan it. If `models/phish_model.joblib`
is present the site shows the ML model's verdict; otherwise it falls back to the
rule-based score.

## Run locally (without Docker)

```bash
python -m venv venv && source venv/bin/activate
pip install -r requirements.txt
python app.py              # website at http://127.0.0.1:5000
python cli.py https://example.com   # command-line checker
```

## Rebuild the model from scratch

The small trained model (`models/phish_model.joblib`) is included so ML works
right after cloning; the dataset is not stored in git. To reproduce everything:

```bash
python -m ml.collect phish --count 1000   # phishing URLs (OpenPhish)
python -m ml.collect legit --count 1000   # legitimate URLs (Tranco)
python -m ml.collect pages  --round 1     # download each page's HTML (safe, 1/s)
python -m ml.collect enrich               # whois + TLS domain features
python -m ml.train                        # train + evaluate -> results/own_data/
```

## Project structure

- `app.py` — Flask website (safe fetch, rule score + ML verdict).
- `backend/` — URL and HTML feature extractors.
- `ml/` — data collection, features, training, domain lookups.
- `cli.py` — command-line URL checker.
- `data/` — collected URLs and HTML (git-ignored).
- `models/` — trained model.
- `results/own_data/` — evaluation metrics.
- `tests/` — offline feature tests (`python -m pytest`).
- `docs/` — scope statement, attack runbook, report draft, AI-use log.
- `old_experiments/` — earlier PhiUSIIL experiments (kept; they had a data leak).

## Team

- Emirkhan — data, features, model, CLI.
- Azimbay — lab, attack, security, website.

## Disclaimer

For educational and cybersecurity-research use only. Phishing URLs are fetched
read-only (GET, one request per second, no form ever submitted) and should only
be visited from an isolated lab VM.
