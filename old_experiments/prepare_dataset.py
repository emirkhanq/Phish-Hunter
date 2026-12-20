import pandas as pd
from sklearn.model_selection import train_test_split

INPUT_FILE = "data/raw/phiusiil.csv"
OUTPUT_DIR = "data/processed"

print("[*] Loading dataset...")

df = pd.read_csv(INPUT_FILE)

print("[*] Removing non-numeric columns...")

# Target
y = df["label"]

# Keep numeric features only
X = df.drop(columns=["label"])

X = X.select_dtypes(include=["number"])

print("[*] Checking missing values...")

X = X.fillna(0)

print("[*] Splitting dataset...")

X_train, X_test, y_train, y_test = train_test_split(
    X,
    y,
    test_size=0.2,
    random_state=42,
    stratify=y
)

print("\n[+] Dataset prepared!")
print("Features:", X.shape[1])
print("Training samples:", len(X_train))
print("Testing samples:", len(X_test))

print("\n[*] Saving processed data...")

X_train.to_csv(f"{OUTPUT_DIR}/X_train.csv", index=False)
X_test.to_csv(f"{OUTPUT_DIR}/X_test.csv", index=False)

y_train.to_csv(f"{OUTPUT_DIR}/y_train.csv", index=False)
y_test.to_csv(f"{OUTPUT_DIR}/y_test.csv", index=False)

print("[+] All files saved successfully!")
