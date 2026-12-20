import pandas as pd
from ucimlrepo import fetch_ucirepo

print("[*] Downloading PhiUSIIL dataset...")

dataset = fetch_ucirepo(id=967)

features = dataset.data.features
targets = dataset.data.targets

df = pd.concat([features, targets], axis=1)

df.to_csv("data/raw/phiusiil.csv", index=False)

print("\n[+] Dataset downloaded successfully!")
print(f"[*] Dataset shape: {df.shape}")

print("\n[*] Columns:")
print(df.columns.tolist())

print("\n[*] Target distribution:")
print(targets.value_counts())

print("\n[*] First five records:")
print(df.head())

print("\n[+] Saved to data/raw/phiusiil.csv")
