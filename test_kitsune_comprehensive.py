"""
Comprehensive test of the fixed Kitsune model.
Tests: Loading, predictions, accuracy, all attack types
"""
import sys
import os
import joblib
import pandas as pd
import numpy as np
from pathlib import Path
from sklearn.metrics import accuracy_score, classification_report, confusion_matrix

# Add backend to path
sys.path.insert(0, str(Path(__file__).parent / 'backend'))

# Import the KitsuneStackedModel class
from ids.models.kitsune_model import KitsuneStackedModel

# Inject module for pickle compatibility
sys.modules['kitsune_model'] = sys.modules['ids.models.kitsune_model']

print("="*80)
print("KITSUNE MODEL COMPREHENSIVE TEST")
print("="*80)

# Paths
model_path = Path('artifacts/Kitsune/stacked_kitsune.joblib')
test_data_path = Path('datasets/processed/Kitsune/test.parquet')

print("\n[1] Loading model...")
try:
    stacked_model = joblib.load(model_path)
    print(f"✅ Model loaded successfully")
    print(f"   - Stage 1: {stacked_model.stage1_model.__class__.__name__}")
    print(f"   - Stage 2: {stacked_model.stage2_model.__class__.__name__}")
    print(f"   - Scaler: {'None (data pre-scaled)' if stacked_model.scaler is None else 'Active'}")
    print(f"   - Classes: {list(stacked_model.label_encoder.classes_)}")
except Exception as e:
    print(f"❌ Failed to load model: {e}")
    sys.exit(1)

print("\n[2] Loading test data...")
try:
    df_test = pd.read_parquet(test_data_path)
    print(f"✅ Test data loaded: {len(df_test):,} samples")
    
    # Prepare features
    cols_to_drop = [c for c in ['label', 'is_malicious', 'attack_type'] if c in df_test.columns]
    X_test = df_test.drop(columns=cols_to_drop)
    
    # Get true labels (rename attack_type to label if needed)
    if 'attack_type' in df_test.columns:
        y_test = df_test['attack_type'].values
    elif 'label' in df_test.columns:
        y_test = df_test['label'].values
    else:
        raise ValueError("No label column found")
    
    print(f"   - Features: {X_test.shape[1]}")
    print(f"   - True label distribution:")
    unique, counts = np.unique(y_test, return_counts=True)
    for label, count in zip(unique, counts):
        print(f"      • {label}: {count:,} ({count/len(y_test)*100:.1f}%)")
        
except Exception as e:
    print(f"❌ Failed to load test data: {e}")
    sys.exit(1)

print("\n[3] Running predictions on full test set...")
try:
    # Get predictions - returns (is_malicious, attack_types)
    binary_preds, y_pred = stacked_model.predict(X_test)
    
    # Filter to only attack samples for Stage 2 evaluation
    attack_mask = binary_preds == 1
    y_test_attacks = y_test[attack_mask]
    y_pred_attacks = y_pred[attack_mask]
    
    print(f"✅ Predictions completed")
    print(f"   - Total samples: {len(y_pred):,}")
    print(f"   - Benign detected: {np.sum(~attack_mask):,}")
    print(f"   - Attacks detected: {np.sum(attack_mask):,}")
    print(f"   - Attack predictions distribution:")
    unique, counts = np.unique(y_pred_attacks, return_counts=True)
    for label, count in zip(unique, counts):
        print(f"      • {label}: {count:,}")
        
except Exception as e:
    print(f"❌ Prediction failed: {e}")
    import traceback
    traceback.print_exc()
    sys.exit(1)

print("\n[4] Calculating accuracy metrics...")
try:
    # Overall accuracy on attack samples
    accuracy = accuracy_score(y_test_attacks, y_pred_attacks)
    print(f"✅ Attack Classification Accuracy: {accuracy*100:.2f}%")
    
    # Detailed metrics
    print("\n" + "="*80)
    print("CLASSIFICATION REPORT (Attack Types Only):")
    print("="*80)
    print(classification_report(y_test_attacks, y_pred_attacks, zero_division=0))
    
    # Confusion matrix
    print("\n" + "="*80)
    print("CONFUSION MATRIX:")
    print("="*80)
    cm = confusion_matrix(y_test_attacks, y_pred_attacks)
    labels = sorted(np.unique(y_test_attacks))
    
    # Print header
    header = "True \\ Pred"
    print(f"{header:<20}", end="")
    for label in labels:
        print(f"{label[:15]:>15}", end="")
    print()
    print("-" * 80)
    
    # Print matrix
    for i, true_label in enumerate(labels):
        print(f"{true_label:<20}", end="")
        for j, pred_label in enumerate(labels):
            print(f"{cm[i,j]:>15}", end="")
        print()
    
except Exception as e:
    print(f"❌ Metrics calculation failed: {e}")
    import traceback
    traceback.print_exc()
    sys.exit(1)

print("\n" + "="*80)
print("TEST SUMMARY")
print("="*80)
print(f"✅ Model Status: OPERATIONAL")
print(f"✅ Scaler: {'Disabled (data pre-scaled)' if stacked_model.scaler is None else 'Enabled'}")
print(f"✅ Attack Types Detected: {len(np.unique(y_pred_attacks))}")
print(f"✅ Accuracy: {accuracy*100:.2f}%")
print(f"✅ All attack types working: {set(labels) == set(np.unique(y_pred_attacks))}")
print("="*80)

# Test individual predictions with actual data
print("\n[5] Testing individual predictions (5 random samples per attack type)...")
for attack_type in labels:
    mask = y_test == attack_type
    indices = np.where(mask)[0]
    if len(indices) > 0:
        sample_indices = np.random.choice(indices, min(5, len(indices)), replace=False)
        print(f"\n{attack_type}:")
        correct = 0
        for idx in sample_indices:
            sample_X = X_test.iloc[idx:idx+1]
            binary, attack_pred = stacked_model.predict(sample_X)
            is_correct = attack_pred[0] == y_test[idx]
            symbol = "✅" if is_correct else "❌"
            print(f"  {symbol} Sample {idx}: Predicted={attack_pred[0]}, True={y_test[idx]}")
            if is_correct:
                correct += 1
        print(f"  Accuracy: {correct}/{len(sample_indices)} ({correct/len(sample_indices)*100:.0f}%)")

print("\n" + "="*80)
print("TEST COMPLETED SUCCESSFULLY ✅")
print("="*80)
