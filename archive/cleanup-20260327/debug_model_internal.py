import sys
sys.path.insert(0, 'backend/ids/models')
import kitsune_model
sys.modules['kitsune_model'] = kitsune_model

import joblib
import numpy as np

# Load model
model = joblib.load('artifacts/Kitsune/stacked_kitsune.joblib')

print("="*70)
print("STAGE 2 MODEL INSPECTION")
print("="*70)

s2_model = model.stage2_model
print(f"\nModel type: {type(s2_model).__name__}")
print(f"Number of estimators: {s2_model.n_estimators if hasattr(s2_model, 'n_estimators') else 'N/A'}")
print(f"Classes: {s2_model.classes_}")
print(f"Number of classes: {len(s2_model.classes_)}")
print(f"Number of features: {s2_model.n_features_in_}")
print(f"Number of outputs: {s2_model.n_outputs_}")

# Check if model has predict_proba
print(f"\nHas predict_proba: {hasattr(s2_model, 'predict_proba')}")

# Load test data
import pandas as pd
df = pd.read_parquet('datasets/processed/Kitsune/test.parquet')
df_mal = df[df['is_malicious'] == 1].head(100)

X = df_mal.drop(columns=['label', 'is_malicious']).values
X_scaled = model.scaler.transform(X)

# Apply selector if exists
if model.selector_stage2 is not None:
    X_s2 = model.selector_stage2.transform(X_scaled)
else:
    X_s2 = X_scaled

# Predict probabilities
proba = s2_model.predict_proba(X_s2)
print(f"\nProbabilities shape: {proba.shape}")
print(f"\nFirst 10 samples - class probabilities:")
print("  [Class 0 (ARP_MitM), Class 1 (OS_Scan), Class 2 (SSL_Renegotiation)]")
for i in range(10):
    print(f"  Sample {i}: {proba[i]}")
    
# Check which class always wins
predictions = proba.argmax(axis=1)
print(f"\nPredictions from argmax: {predictions[:20]}")
print(f"Unique predictions: {np.unique(predictions)}")

# Check if all probabilities are the same
print(f"\n Probability statistics:")
print(f"  Class 0 (ARP_MitM) - min: {proba[:, 0].min():.4f}, max: {proba[:, 0].max():.4f}, mean: {proba[:, 0].mean():.4f}")
print(f"  Class 1 (OS_Scan) - min: {proba[:, 1].min():.4f}, max: {proba[:, 1].max():.4f}, mean: {proba[:, 1].mean():.4f}") 
print(f"  Class 2 (SSL_Renegotiation) - min: {proba[:, 2].min():.4f}, max: {proba[:, 2].max():.4f}, mean: {proba[:, 2].mean():.4f}")
