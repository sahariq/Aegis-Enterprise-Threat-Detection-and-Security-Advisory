import sys
sys.path.insert(0, 'backend/ids/models')
import kitsune_model
sys.modules['kitsune_model'] = kitsune_model

import joblib
import pandas as pd
import numpy as np
from sklearn.model_selection import train_test_split
from sklearn.preprocessing import LabelEncoder

# Load model
model = joblib.load('artifacts/Kitsune/stacked_kitsune.joblib')

# Load data EXACTLY as in training
attack_df = pd.read_parquet('datasets/processed/Kitsune/attack_dataset.parquet')
feature_cols = [c for c in attack_df.columns if c.startswith('feature_')]

X_attack = attack_df[feature_cols].values
y_attack_raw = attack_df['attack_type'].values

# Encode EXACTLY as in training script
label_encoder = LabelEncoder()
y_attack = label_encoder.fit_transform(y_attack_raw)

print("="*70)
print("INVESTIGATING 100% ACCURACY CLAIM")
print("="*70)

print(f"\nLabel encoding:")
for i, cls in enumerate(label_encoder.classes_):
    print(f"  {i}: {cls}")

# EXACT split from training (test_size=0.3, random_state=42)
X_train_s2, X_test_s2, y_train_s2, y_test_s2 = train_test_split(
    X_attack, y_attack,
    test_size=0.3,  # CONFIG['test_size']
    random_state=42,  # CONFIG['random_state']
    stratify=y_attack
)

print(f"\nTest set: {len(X_test_s2)} samples")

# Predict WITHOUT scaler (since selector_stage2 is None, maybe scaler isn't used either?)
print("\n" + "="*70)
print("TEST 1: Direct prediction on X_test_s2 (no scaling)")
print("="*70)

y_pred_raw = model.stage2_model.predict(X_test_s2)
acc_raw = (y_pred_raw == y_test_s2).mean()
print(f"Accuracy (no scaling): {acc_raw:.4f}")
print(f"Unique predictions: {np.unique(y_pred_raw)}")

# Predict WITH scaler
print("\n" + "="*70)
print("TEST 2: Prediction with scaler")
print("="*70)

X_test_scaled = model.scaler.transform(X_test_s2)
y_pred_scaled = model.stage2_model.predict(X_test_scaled)
acc_scaled = (y_pred_scaled == y_test_s2).mean()
print(f"Accuracy (with scaling): {acc_scaled:.4f}")
print(f"Unique predictions: {np.unique(y_pred_scaled)}")

# Check if maybe the training mistakenly trained on test set
print("\n" + "="*70)
print("TEST 3: Prediction on TRAIN set (checking if trained on test)")
print("="*70)

X_train_scaled = model.scaler.transform(X_train_s2)
y_pred_train = model.stage2_model.predict(X_train_scaled)
acc_train = (y_pred_train == y_train_s2).mean()
print(f"Accuracy on train set: {acc_train:.4f}")
print(f"Unique predictions: {np.unique(y_pred_train)}")

# Show distribution
print(f"\nTrain set predictions by class:")
for i, cls in enumerate(label_encoder.classes_):
    count = (y_pred_train == i).sum()
    pct = count / len(y_pred_train) * 100
    print(f"  {cls}: {count} ({pct:.1f}%)")
