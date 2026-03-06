#!/usr/bin/env python3
"""Test Kitsune model predictions distribution"""
import sys
sys.path.append('backend')

import joblib
import pandas as pd
import numpy as np
from backend.ids.models.kitsune_model import KitsuneStackedModel

# Inject into __main__ for pickle compatibility
import __main__
__main__.KitsuneStackedModel = KitsuneStackedModel

print("Loading model and data...")
model = joblib.load('artifacts/Kitsune/stacked_kitsune.joblib')
scaler = joblib.load('artifacts/Kitsune/scaler.joblib')
label_encoder = joblib.load('artifacts/Kitsune/label_encoder.joblib')

df = pd.read_parquet('datasets/processed/Kitsune/test.parquet')
print(f"Loaded {len(df)} samples")

# Drop label columns
cols_to_drop = [c for c in ['label', 'is_malicious'] if c in df.columns]
X = df.drop(cols_to_drop, axis=1).values
print(f"Feature count: {X.shape[1]}")

# Scale features
X_scaled = scaler.transform(X)

# Get predictions
print("\nGenerating predictions...")
is_malicious, attack_types = model.predict(X_scaled)

# Convert to labels
attack_labels = []
for i in range(len(is_malicious)):
    if is_malicious[i] == 1:
        attack_labels.append(label_encoder.inverse_transform([attack_types[i]])[0])
    else:
        attack_labels.append('Benign')

# Count distribution
unique, counts = np.unique(attack_labels, return_counts=True)

print("\n" + "="*60)
print("PREDICTED ATTACK DISTRIBUTION")
print("="*60)
for label, count in zip(unique, counts):
    pct = count/len(attack_labels)*100
    print(f"{label:25s}: {count:6d} ({pct:6.2f}%)")
print("="*60)

print("\n" + "="*60)
print("TRUE LABEL DISTRIBUTION (Ground Truth)")
print("="*60)
true_labels = df['label'].value_counts()
for label, count in true_labels.items():
    pct = count/len(df)*100
    print(f"{label:25s}: {count:6d} ({pct:6.2f}%)")
print("="*60)
