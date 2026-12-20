"""Train and evaluate the phishing classifiers.

    python -m ml.train

Produces, under ``results/own_data/``:
  * metrics.csv            -- accuracy/precision/recall/F1 for each model and the
                              rule-based baseline, on a held-out random split.
  * drift.csv              -- the temporal drift test: train on older phishing,
                              test on newer phishing (URL + domain features only).
  * feature_importance.csv -- Random Forest feature importances.
And saves the deployed model to ``models/phish_model.joblib`` for the CLI/website.

Honesty checks: if any metric is ~1.0 we print a loud warning, because on this
kind of data near-perfect scores usually mean a data artifact, not a good model.
"""

import os

import joblib
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import accuracy_score, f1_score, precision_score, recall_score
from sklearn.model_selection import train_test_split
from sklearn.pipeline import make_pipeline
from sklearn.preprocessing import StandardScaler

from app import calculate_risk
from ml import features

RESULTS = os.path.join("results", "own_data")
MODEL_PATH = os.path.join("models", "phish_model.joblib")

RANDOM_STATE = 42


def _metrics(name, y_true, y_pred):
    return {
        "model": name,
        "accuracy": round(accuracy_score(y_true, y_pred), 4),
        "precision": round(precision_score(y_true, y_pred, zero_division=0), 4),
        "recall": round(recall_score(y_true, y_pred, zero_division=0), 4),
        "f1": round(f1_score(y_true, y_pred, zero_division=0), 4),
    }


def _leakage_warning(rows):
    for row in rows:
        if row["accuracy"] >= 0.995 or row["recall"] >= 0.999:
            print("\n  !! WARNING: near-perfect score for "
                  f"{row['model']} (acc={row['accuracy']}). "
                  "On this data that usually means a data artifact/leak -- "
                  "investigate before trusting it.\n")
            break


def _rule_based_predictions(frame):
    """Predict with the website's hand-written rules, for a fair baseline."""
    preds = []
    for _, r in frame.iterrows():
        url_features = {
            "suspicious_keyword_count": int(r.get("suspicious_keyword_count", 0)),
            "has_ip": int(r.get("has_ip", 0)),
            "https": int(r.get("https", 0)),
            "has_punycode": int(r.get("has_punycode", 0)),
        }
        html_results = {
            "external_form_actions": [1] * int(r.get("external_form_actions_count", 0)),
            "password_fields_count": int(r.get("password_fields_count", 0)),
            "iframes_count": int(r.get("iframes_count", 0)),
            "external_links_count": int(r.get("external_links_count", 0)),
            "suspicious_keywords": [1] * int(r.get("suspicious_text_count", 0)),
        }
        score, *_ = calculate_risk(url_features, html_results)
        preds.append(1 if score >= 40 else 0)      # >=40 == "Suspicious" or worse
    return preds


def train_main_model():
    """Main model on URL + HTML + domain features (random held-out split)."""
    frame = features.build_full_dataset()
    cols = features.feature_columns(frame)
    X, y = frame[cols], frame["label"]

    X_train, X_test, y_train, y_test, idx_train, idx_test = train_test_split(
        X, y, frame.index, test_size=0.2, stratify=y, random_state=RANDOM_STATE)

    results = []

    logreg = make_pipeline(StandardScaler(), LogisticRegression(max_iter=1000))
    logreg.fit(X_train, y_train)
    results.append(_metrics("logistic_regression", y_test, logreg.predict(X_test)))

    forest = RandomForestClassifier(n_estimators=200, random_state=RANDOM_STATE)
    forest.fit(X_train, y_train)
    results.append(_metrics("random_forest", y_test, forest.predict(X_test)))

    # Rule-based baseline on the same held-out rows.
    rule_pred = _rule_based_predictions(frame.loc[idx_test])
    results.append(_metrics("rule_based_baseline", y_test, rule_pred))

    pd.DataFrame(results).to_csv(os.path.join(RESULTS, "metrics.csv"), index=False)
    print("\nMain model metrics (held-out 20%):")
    print(pd.DataFrame(results).to_string(index=False))
    _leakage_warning(results)

    # Feature importances from the Random Forest.
    importance = (pd.DataFrame({"feature": cols, "importance": forest.feature_importances_})
                  .sort_values("importance", ascending=False))
    importance.to_csv(os.path.join(RESULTS, "feature_importance.csv"), index=False)
    print("\nTop features:")
    print(importance.head(10).to_string(index=False))

    # Save the deployed model together with its feature order.
    joblib.dump({"model": forest, "features": cols}, MODEL_PATH)
    print(f"\nSaved deployed model -> {MODEL_PATH}")


def train_drift_test():
    """Temporal drift: train on older phishing, test on newer (URL+domain only)."""
    frame = features.build_url_domain_dataset()
    cols = features.feature_columns(frame)

    phish = frame[frame["label"] == 1]
    legit = frame[frame["label"] == 0]
    dates = sorted(phish["first_seen"].dropna().unique())
    if len(dates) < 2:
        print("\nDrift test skipped: phishing URLs span only one date. "
              "Collect more history (ml.collect phish --count 1000).")
        return

    newest = dates[-1]
    old_phish = phish[phish["first_seen"] < newest]
    new_phish = phish[phish["first_seen"] == newest]

    # Legit sites are stable over a week, so we split them 50/50 across periods.
    legit_shuffled = legit.sample(frac=1, random_state=RANDOM_STATE)
    half = len(legit_shuffled) // 2
    train = pd.concat([old_phish, legit_shuffled.iloc[:half]])
    test = pd.concat([new_phish, legit_shuffled.iloc[half:]])

    forest = RandomForestClassifier(n_estimators=200, random_state=RANDOM_STATE)
    forest.fit(train[cols], train["label"])
    drift = _metrics("temporal_split (train=old phish, test=new phish)",
                     test["label"], forest.predict(test[cols]))

    # Comparison: a random split of the same data (no time gap).
    Xtr, Xte, ytr, yte = train_test_split(
        frame[cols], frame["label"], test_size=0.3,
        stratify=frame["label"], random_state=RANDOM_STATE)
    forest2 = RandomForestClassifier(n_estimators=200, random_state=RANDOM_STATE)
    forest2.fit(Xtr, ytr)
    random_split = _metrics("random_split (same features, no time gap)",
                            yte, forest2.predict(Xte))

    out = pd.DataFrame([random_split, drift])
    out.to_csv(os.path.join(RESULTS, "drift.csv"), index=False)
    print(f"\nDrift test (older phishing dates: {dates[:-1]}, newest: {newest}):")
    print(f"  train phishing={len(old_phish)}, test phishing={len(new_phish)}")
    print(out.to_string(index=False))
    _leakage_warning([random_split, drift])


def main():
    os.makedirs(RESULTS, exist_ok=True)
    train_main_model()
    train_drift_test()


if __name__ == "__main__":
    main()
