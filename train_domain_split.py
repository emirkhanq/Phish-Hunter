import os
import time
import pandas as pd
import tldextract

from sklearn.ensemble import RandomForestClassifier
from sklearn.model_selection import StratifiedGroupKFold
from sklearn.metrics import (
    accuracy_score,
    precision_score,
    recall_score,
    f1_score,
    roc_auc_score,
    confusion_matrix,
    classification_report
)

print("[*] Loading dataset...")

df = pd.read_csv("data/raw/phiusiil.csv")

# URL-based features only
features = [
    "URLLength",
    "DomainLength",
    "IsDomainIP",
    "TLDLength",
    "NoOfSubDomain",
    "HasObfuscation",
    "NoOfObfuscatedChar",
    "ObfuscationRatio",
    "NoOfLettersInURL",
    "LetterRatioInURL",
    "NoOfDegitsInURL",
    "DegitRatioInURL",
    "NoOfEqualsInURL",
    "NoOfQMarkInURL",
    "NoOfAmpersandInURL",
    "NoOfOtherSpecialCharsInURL",
    "SpacialCharRatioInURL",
    "IsHTTPS"
]

# Remove missing values in essential columns
df = df.dropna(subset=["URL", "Domain", "label"])

# Normalize URLs
df["URL"] = df["URL"].astype(str).str.strip().str.lower()

# Remove URLs with conflicting labels
conflicts = df.groupby("URL")["label"].nunique()
conflicting_urls = conflicts[conflicts > 1].index

print(f"Conflicting URLs: {len(conflicting_urls)}")

df = df[~df["URL"].isin(conflicting_urls)].copy()

# Remove duplicate URLs
before = len(df)
df = df.drop_duplicates(subset=["URL"])
print(f"Duplicate URLs removed: {before - len(df)}")

# Extract registered domains for grouping
extractor = tldextract.TLDExtract(suffix_list_urls=())

def get_registered_domain(domain):
    result = extractor(domain)

    if result.domain and result.suffix:
        return f"{result.domain}.{result.suffix}"

    return domain.lower().strip()

df["group"] = df["Domain"].apply(get_registered_domain)

# Select URL-only features
X = df[features].fillna(0)

# Original dataset: 1 = legitimate, 0 = phishing
# Project encoding: 0 = legitimate, 1 = phishing
y = (df["label"] == 0).astype(int)

groups = df["group"]

print(f"\nTotal samples: {len(df)}")
print(f"Unique domains: {groups.nunique()}")
print(f"Legitimate: {(y == 0).sum()}")
print(f"Phishing: {(y == 1).sum()}")

# Stratified split without domain overlap
splitter = StratifiedGroupKFold(
    n_splits=5,
    shuffle=True,
    random_state=42
)

train_idx, test_idx = next(splitter.split(X, y, groups))

X_train = X.iloc[train_idx]
X_test = X.iloc[test_idx]

y_train = y.iloc[train_idx]
y_test = y.iloc[test_idx]

train_domains = set(groups.iloc[train_idx])
test_domains = set(groups.iloc[test_idx])

print(f"\nTraining samples: {len(X_train)}")
print(f"Testing samples: {len(X_test)}")
print(f"Training domains: {len(train_domains)}")
print(f"Testing domains: {len(test_domains)}")
print(f"Domain overlap: {len(train_domains & test_domains)}")

# Train model
print("\n[*] Training Random Forest...")

model = RandomForestClassifier(
    n_estimators=100,
    max_depth=20,
    min_samples_leaf=2,
    class_weight="balanced",
    random_state=42,
    n_jobs=-1
)

start = time.time()
model.fit(X_train, y_train)
training_time = time.time() - start

# Evaluate
predictions = model.predict(X_test)
probabilities = model.predict_proba(X_test)[:, 1]

print("\n========== DOMAIN SPLIT RESULTS ==========")

print(f"Accuracy:  {accuracy_score(y_test, predictions):.4f}")
print(f"Precision: {precision_score(y_test, predictions):.4f}")
print(f"Recall:    {recall_score(y_test, predictions):.4f}")
print(f"F1-score:  {f1_score(y_test, predictions):.4f}")
print(f"ROC-AUC:   {roc_auc_score(y_test, probabilities):.4f}")

print("\nConfusion Matrix:")
print(confusion_matrix(y_test, predictions))

print("\nClassification Report:")
print(classification_report(
    y_test,
    predictions,
    target_names=["Legitimate", "Phishing"]
))

print(f"Training time: {training_time:.2f} seconds")

# Save model
os.makedirs("models", exist_ok=True)
import joblib
joblib.dump(model, "models/random_forest_domain_split.joblib")

print("\n[*] Model saved successfully.")
