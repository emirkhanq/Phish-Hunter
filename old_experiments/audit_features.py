import pandas as pd

df = pd.read_csv("data/raw/phiusiil.csv")

print("=== URLSimilarityIndex ANALYSIS ===")

print("\nValues by class:")

print(
    df.groupby("label")["URLSimilarityIndex"]
    .agg(["min", "max", "mean", "std"])
)

print("\nPercentage of records with URLSimilarityIndex = 100:")

print(
    df.groupby("label")["URLSimilarityIndex"]
    .apply(lambda x: (x == 100).mean() * 100)
)

print("\n=== FEATURE GROUPS ===")

url_features = [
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

print("\nURL-only features:", len(url_features))

print("\nURL-only feature correlations:")

print(
    df[url_features + ["label"]]
    .corr()["label"]
    .drop("label")
    .abs()
    .sort_values(ascending=False)
)
