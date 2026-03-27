#!/usr/bin/env python3
"""Test what Kitsune model actually predicts"""
import sys
sys.path.append('backend')
sys.path.append('backend/ids/models')

import joblib
import pandas as pd
from backend.ids.models.kitsune_model import KitsuneStackedModel

# Inject into multiple namespaces for pickle compatibility
import __main__
__main__.KitsuneStackedModel = KitsuneStackedModel

# Also inject as kitsune_model module for training script compatibility  
import sys
import backend.ids.models.kitsune_model as kitsune_model_module
sys.modules['kitsune_model'] = kitsune_model_module

print("Loading model...")
model = joblib.load('artifacts/Kitsune/stacked_kitsune.joblib')
df = pd.read_parquet('datasets/processed/Kitsune/test.parquet')

# Get first 20 samples
cols_to_drop = [c for c in ['label', 'is_malicious'] if c in df.columns]
X = df.drop(cols_to_drop, axis=1).iloc[:20].values

print(f"Testing {len(X)} samples...")
print(f"True labels: {df['label'].iloc[:20].tolist()}\n")

# Predict
is_mal, attack_types = model.predict(X)

print("Predictions:")
for i in range(len(X)):
    true_label = df['label'].iloc[i]
    pred_is_mal = is_mal[i]
    pred_attack = attack_types[i]
    print(f"{i:2d}. True: {true_label:20s} | Predicted: is_mal={pred_is_mal}, attack_type='{pred_attack}'")
    
print("\nUnique predicted attack types:")
print(set(attack_types))
