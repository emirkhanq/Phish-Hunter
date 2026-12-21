# Machine Learning Models

The small deployed model `phish_model.joblib` is committed so the project runs
with ML right after cloning. Any other `*.joblib` files are git-ignored.

## Deployed model

`phish_model.joblib` is produced by `python -m ml.train`. It stores a dictionary
`{"model": <best classifier>, "features": [...]}` so the CLI and the website use
exactly the same feature order the model was trained on. The best model on our
data is a gradient-boosting classifier (~0.86 accuracy, 0.85 cross-validation).

It is trained on URL + HTML + domain features (see `ml/features.py`). Two kinds of
features are deliberately excluded to avoid data artefacts: the raw URL scheme
(`https`, an artefact of how the URL lists were built) and URL-length features
(our legitimate URLs are homepages while phishing URLs are deep links, which made
length a fake separator). The measured TLS certificate and domain age are used
instead.

## Reproduce

    pip install -r requirements.txt
    python -m ml.collect phish --count 1000
    python -m ml.collect legit --count 1000
    python -m ml.collect pages --round 1
    python -m ml.collect enrich
    python -m ml.train

The earlier PhiUSIIL experiments (which had a data leak) are kept for the report
under `old_experiments/`.
