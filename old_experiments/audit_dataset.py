import pandas as pd

df = pd.read_csv("data/raw/phiusiil.csv")

print("=== DATASET AUDIT ===")

print("\n1. Duplicate URLs:")
print(df["URL"].duplicated().sum())

print("\n2. Duplicate rows:")
print(df.duplicated().sum())

print("\n3. Features most correlated with label:")

numeric = df.select_dtypes(include="number")

correlations = numeric.corr()["label"].drop("label")

print(
    correlations.abs()
    .sort_values(ascending=False)
    .head(15)
)

print("\n4. Target distribution:")
print(df["label"].value_counts(normalize=True))

print("\n5. URL uniqueness:")
print("Unique URLs:", df["URL"].nunique())
print("Total URLs:", len(df))
