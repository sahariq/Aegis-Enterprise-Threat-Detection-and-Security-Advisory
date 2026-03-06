import sys
sys.path.insert(0, 'backend/ids/models')
import kitsune_model
sys.modules['kitsune_model'] = kitsune_model

import joblib
import pandas as pd
import numpy as np
from sklearn.model_selection import train_test_split
from sklearn.metrics import accuracy_score, f1_score

# Load model
model = joblib.load('artifacts/Kitsune/stacked_kitsune.joblib')

# Load attack dataset (what was used for training Stage 2)
attack_df = pd.read_parquet('datasets/processed/Kitsune/attack_dataset.parquet')

# Replicate EXACT split from training script
feature_cols = [c for c in attack_df.columns if c.startswith('feature_')]
X_attack = attack_df[feature_cols].values
y_attack = attack_df['attack_type'].values

# Encode labels EXACTLY like training
from sklearn.preprocessing import LabelEncoder
label_encoder = LabelEncoder()
y_attack_encoded = label_encoder.fit_transform(y_attack)

print("Label encoding:")
for i, class_name in enumerate(label_encoder.classes_):
    print(f"  {i}: {class_name}")

# EXACT split from training (test_size=0.3, random_state=42)
X_train, X_test, y_train, y_test = train_test_split(
    X_attack, y_attack_encoded,
    test_size=0.3,
    random_state=42,
    stratify=y_attack_encoded
)

print(f"\nTest set size: {len(X_test)}")
print(f"Test set distribution:")
unique, counts = np.unique(y_test, return_counts=True)
for u, c in zip(unique, counts):
    print(f"  {label_encoder.inverse_transform([u])[0]}: {c}")

# Predict using Stage 2 model directly (bypass Stage 1)
# Data is already scaled, scaler is None
X_test_scaled = model.scaler.transform(X_test) if model.scaler else X_test
y_pred = model.stage2_model.predict(X_test_scaled)

print(f"\nPredictions:")
print(f"  Unique predictions: {np.unique(y_pred)}")
for u in np.unique(y_pred):
    count = (y_pred == u).sum()
    print(f"    {label_encoder.inverse_transform([u])[0]}: {count}")

# Calculate metrics
acc = accuracy_score(y_test, y_pred)
f1 = f1_score(y_test, y_pred, average='weighted')

print(f"\nMetrics on training test set:")
print(f"  Accuracy: {acc:.4f}")
print(f"  F1 Weighted: {f1:.4f}")

# Show confusion
from sklearn.metrics import confusion_matrix
cm = confusion_matrix(y_test, y_pred)
print(f"\nConfusion Matrix:")
print(f"          Predicted:")
print(f"          AR  OS  SSL")
for i, row in enumerate(cm):
    label = label_encoder.inverse_transform([i])[0][:3]
    print(f"True {label}:  {row[0]:4d} {row[1]:4d} {row[2]:4d}")
