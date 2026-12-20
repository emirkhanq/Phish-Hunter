import os
import time
import joblib
import pandas as pd

from sklearn.ensemble import RandomForestClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import StandardScaler

from sklearn.metrics import (
    accuracy_score,
    precision_score,
    recall_score,
    f1_score,
    roc_auc_score,
    confusion_matrix,
    classification_report
)

os.makedirs("models", exist_ok=True)
os.makedirs("results", exist_ok=True)

print("[*] Loading prepared dataset...")

X_train = pd.read_csv("data/processed/X_train.csv")
X_test = pd.read_csv("data/processed/X_test.csv")

y_train = pd.read_csv("data/processed/y_train.csv").iloc[:, 0]
y_test = pd.read_csv("data/processed/y_test.csv").iloc[:, 0]

# Dataset encoding: 0 = phishing, 1 = legitimate.
# Project encoding: 0 = legitimate, 1 = phishing.
y_train = (y_train == 0).astype(int)
y_test = (y_test == 0).astype(int)

models = {
    "Logistic Regression": Pipeline([
        ("scaler", StandardScaler()),
        ("classifier", LogisticRegression(
            max_iter=1000,
            class_weight="balanced"
        ))
    ]),

    "Random Forest": RandomForestClassifier(
        n_estimators=100,
        max_depth=20,
        min_samples_leaf=2,
        class_weight="balanced",
        random_state=42,
        n_jobs=-1
    )
}

results = []
best_model = None
best_f1 = -1

for name, model in models.items():

    print(f"\n[*] Training {name}...")

    start = time.time()
    model.fit(X_train, y_train)
    training_time = time.time() - start

    predictions = model.predict(X_test)

    probabilities = model.predict_proba(X_test)[:, 1]

    accuracy = accuracy_score(y_test, predictions)
    precision = precision_score(y_test, predictions)
    recall = recall_score(y_test, predictions)
    f1 = f1_score(y_test, predictions)
    auc = roc_auc_score(y_test, probabilities)

    print(f"\n--- {name} ---")
    print(f"Accuracy:  {accuracy:.4f}")
    print(f"Precision: {precision:.4f}")
    print(f"Recall:    {recall:.4f}")
    print(f"F1-score:  {f1:.4f}")
    print(f"ROC-AUC:   {auc:.4f}")
    print(f"Training time: {training_time:.2f} seconds")

    print("\nConfusion Matrix:")
    print(confusion_matrix(y_test, predictions))

    print("\nClassification Report:")
    print(classification_report(
        y_test,
        predictions,
        target_names=["Legitimate", "Phishing"]
    ))

    results.append({
        "Model": name,
        "Accuracy": accuracy,
        "Precision": precision,
        "Recall": recall,
        "F1-score": f1,
        "ROC-AUC": auc,
        "Training Time (s)": training_time
    })

    if f1 > best_f1:
        best_f1 = f1
        best_model = model
        best_name = name

    joblib.dump(model, f"models/{name.lower().replace(' ', '_')}.joblib")

results_df = pd.DataFrame(results)

results_df.to_csv("results/model_comparison.csv", index=False)

print("\n[*] Model comparison:")
print(results_df.to_string(index=False))

print(f"\n[+] Best model: {best_name}")

joblib.dump(best_model, "models/best_model.joblib")

print("[+] Models saved in models/")
print("[+] Metrics saved in results/model_comparison.csv")
