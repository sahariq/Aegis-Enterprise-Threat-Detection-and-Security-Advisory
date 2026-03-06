#!/usr/bin/env python3
"""Debug Stage 2 predictions"""
import sys
sys.path.append('backend')

import joblib
import pandas as pd
import numpy as np
from backend.ids.models.kitsune_model import KitsuneStackedModel
import __main__
__main__.KitsuneStackedModel = KitsuneStackedModel

print("Loading model...")
model = joblib.load('artifacts/Kitsune/stacked_kitsune.joblib')
df = pd.read_parquet('datasets/processed/Kitsune/test.parquet')

# Get 20 samples  
cols_to_drop = [c for c in ['label', 'is_malicious'] if c in df.columns]
X = df.drop(cols_to_drop, axis=1).iloc[:20].values

print(f"Label encoder classes: {model.label_encoder.classes_}")
print(f"Label encoder dtype: {model.label_encoder.classes_.dtype}")

# Manual prediction to debug
X_scaled = model.scaler.transform(X)
X_s1 = model.selector_stage1.transform(X_scaled) if model.selector_stage1 else X_scaled

# Stage 1
is_malicious = model.stage1_model.predict(X_s1)
print(f"\nStage 1 predictions (is_malicious): {is_malicious}")

# Stage 2  
mal_mask = is_malicious == 1
X_malicious = X_scaled[mal_mask]
print(f"\n{np.sum(mal_mask)} malicious samples for Stage 2")

if np.sum(mal_mask) > 0:
    X_s2 = model.selector_stage2.transform(X_malicious) if model.selector_stage2 else X_malicious
    
    # Raw numeric predictions from stage 2
    attack_codes = model.stage2_model.predict(X_s2)
    print(f"Stage 2 raw predictions (numeric): {attack_codes}")
    print(f"Attack codes dtype: {attack_codes.dtype}")
    
    # Try inverse transform
    attack_labels = model.label_encoder.inverse_transform(attack_codes)
    print(f"After inverse_transform: {attack_labels}")
    print(f"Attack labels dtype: {attack_labels.dtype}")
    
    # Check each label
    for i, label in enumerate(attack_labels):
        print(f"  Label {i}: '{label}' (len={len(label)}, type={type(label)})")
