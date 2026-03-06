import sys
sys.path.insert(0, 'backend/ids/models')
import kitsune_model
sys.modules['kitsune_model'] = kitsune_model

import joblib
import numpy as np
import pandas as pd

# Load selector and data
selector = joblib.load('artifacts/Kitsune/selector_stage2.joblib')
support = selector.get_support()
scores = selector.scores_

print(f"Features selected: {support.sum()} out of 115")
print(f"\nTop 15 feature scores:")
top_indices = np.argsort(scores)[-15:]
for idx in reversed(top_indices):
    print(f"  Feature {idx}: score={scores[idx]:.2f}")

# Load test data and check Stage 2 actual performance
print("\n" + "="*70)
print("TESTING STAGE 2 MODEL DIRECTLY")
print("="*70)

df = pd.read_parquet('datasets/processed/Kitsune/test.parquet')
df_mal = df[df['is_malicious'] == 1].copy()
print(f"\nMalicious samples in test set: {len(df_mal)}")

# Check actual label distribution
print("\nTrue label distribution:")
print(df_mal['label'].value_counts().sort_index())

# Load model and scaler
model = joblib.load('artifacts/Kitsune/stacked_kitsune.joblib')
scaler = model.scaler

# Get features
X = df_mal.drop(columns=['label', 'is_malicious']).values
X_scaled = scaler.transform(X)

# Apply selector
X_s2 = selector.transform(X_scaled)
print(f"\nFeature shape after selection: {X_s2.shape}")

# Predict with Stage 2
stage2_preds = model.stage2_model.predict(X_s2)
print(f"\nStage 2 numeric predictions (first 30): {stage2_preds[:30]}")
print(f"Unique numeric predictions: {np.unique(stage2_preds)}")

# Decode
attack_labels = model.label_encoder.inverse_transform(stage2_preds)
print(f"\nDecoded predictions (first 30): {attack_labels[:30]}")
print(f"Unique decoded predictions: {np.unique(attack_labels)}")

# Confusion analysis
print("\n" + "="*70)
print("PREDICTION DISTRIBUTION")
print("="*70)
pred_df = pd.DataFrame({
    'true': df_mal['label'].values,
    'predicted': attack_labels
})
print("\nPrediction counts:")
print(pred_df['predicted'].value_counts())

print("\nCross-tabulation (True vs Predicted):")
print(pd.crosstab(pred_df['true'], pred_df['predicted']))
