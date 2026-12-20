# Machine Learning Models

Trained models are generated locally and are **not** committed to git
(`*.joblib` is git-ignored).

## Deployed model

`phish_model.joblib` is produced by `python -m ml.train`. It stores a
dictionary `{"model": RandomForestClassifier, "features": [...]}` so the CLI and
the website use exactly the same feature order the model was trained on.

It is trained on URL + HTML + domain features (see `ml/features.py`). The raw
URL scheme (`https`) is deliberately excluded to avoid a collection artifact;
the measured TLS certificate (`has_valid_cert`) is used instead.

## Reproduce

    pip install -r requirements.txt
    python -m ml.collect phish --count 1000
    python -m ml.collect legit --count 1000
    python -m ml.collect pages --round 1
    python -m ml.collect enrich
    python -m ml.train

The earlier PhiUSIIL experiments (which had a data leak) are kept for the report
under `old_experiments/`.
