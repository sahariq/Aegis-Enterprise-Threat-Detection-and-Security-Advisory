import pandas as pd
import numpy as np

# Load attack dataset (what Stage 2 trains on)
df = pd.read_parquet('datasets/processed/Kitsune/attack_dataset.parquet')

print("="*70)
print("STAGE 2 TRAINING DATA ANALYSIS")
print("="*70)

print(f"\nTotal samples: {len(df)}")
print(f"\nAttack type distribution:")
print(df['attack_type'].value_counts().sort_index())

# Check if features are different between attack types
feature_cols = [c for c in df.columns if c.startswith('feature_')]
print(f"\nFeature count: {len(feature_cols)}")

# For each attack type, show mean of first 10 features
print("\n" + "="*70)
print("FEATURE MEANS BY ATTACK TYPE (first 10 features)")
print("="*70)

for attack_type in sorted(df['attack_type'].unique()):
    subset = df[df['attack_type'] == attack_type]
    means = subset[feature_cols[:10]].mean()
    print(f"\n{attack_type}:")
    for feat, val in means.items():
        print(f"  {feat}: {val:.4f}")

# Check if attack types are distinguishable
print("\n" + "="*70)
print("FEATURE VARIANCE ANALYSIS")
print("="*70)

# Calculate variance across attack types for each feature
import warnings
warnings.filterwarnings('ignore')

high_variance_features = []
for feat in feature_cols:
    means_by_type = df.groupby('attack_type')[feat].mean()
    variance = means_by_type.var()
    if variance > 0.01:  # Significant variance
        high_variance_features.append((feat, variance))

high_variance_features.sort(key=lambda x: x[1], reverse=True)
print(f"\nFeatures with high variance across attack types: {len(high_variance_features)}")
print("\nTop 20 most discriminative features:")
for feat, var in high_variance_features[:20]:
    print(f"  {feat}: variance={var:.6f}")

if len(high_variance_features) < 10:
    print("\n⚠️  WARNING: Very few discriminative features!")
    print("    Attack types may not be distinguishable in feature space")
