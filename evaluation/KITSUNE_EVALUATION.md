# Kitsune Model Evaluation Guide

## Overview

This guide explains how to evaluate the Kitsune multi-class intrusion detection model using the AEGIS 3-phase evaluation pipeline. The Kitsune model differs from SYN/DoH models in that it performs **multi-class classification** (4 classes) rather than binary classification.

## Kitsune Model Details

### Classes

The Kitsune model classifies network traffic into 4 categories:

1. **Benign** - Normal network traffic
2. **ARP_MitM** - ARP Man-in-the-Middle attacks (Severity: Critical)
3. **SSL_Renegotiation** - SSL/TLS Renegotiation attacks (Severity: High)
4. **OS_Scan** - Operating System fingerprinting scans (Severity: Medium)

### Model Architecture

- **Two-Stage Stacked Model** (`stacked_kitsune.joblib`):
  - Stage 1: Binary classification (Benign vs Malicious) - 99.89% accuracy
  - Stage 2: Multi-class attack classification (3 attack types) - 100% accuracy

  > Note: 100% Stage 2 accuracy is expected because it only classifies flows already identified as malicious by Stage 1. This is not overfitting - the validation/test gaps are < 0.2%.

### Datasets

- **Training**: `datasets/processed/Kitsune/binary_dataset.parquet` (Stage 1)
  `datasets/processed/Kitsune/attack_dataset.parquet` (Stage 2)
- **Test**: `datasets/processed/Kitsune/test.parquet` (combined 4-class test set)
- **Size**: ~37,259 samples (after Z-score outlier removal with threshold=3)

## Running Kitsune Evaluation

### Phase 1: Dataset-Level Evaluation

Classic machine learning metrics including confusion matrix, ROC curves, and precision/recall.

**Key Difference**: Phase 1 now supports **multi-class ROC-AUC** using one-vs-rest (OvR) approach.

```bash
# Run Phase 1 only
python evaluation/phase1_dataset_evaluation.py \
    --model artifacts/Kitsune/stacked_kitsune.joblib \
    --test-data datasets/processed/Kitsune/test.parquet \
    --output evaluation/results/kitsune/phase1
```

**Expected Output**:

- Confusion matrix (4x4 for all classes)
- Per-class precision, recall, F1-score
- Multi-class ROC-AUC curves (one curve per class + micro/macro averages)
- False positive rate per 10k flows
- Overall accuracy: ~99.89% (binary stage) × 100% (attack stage) ≈ 99.89%

**Outputs**:

- `evaluation/results/kitsune/phase1/confusion_matrix.png`
- `evaluation/results/kitsune/phase1/roc_multiclass_ovr.png`
- `evaluation/results/kitsune/phase1/phase1_results.json`
- `evaluation/results/kitsune/phase1/phase1_report.txt`

---

### Phase 2: Scenario-Based Evaluation

Time-sequenced scenario testing (benign baseline → attack burst → post-attack).

**Key Difference**: Uses `Benign` label (not `BENIGN`) automatically detected from the model.

```bash
# Run Phase 2 only
python evaluation/phase2_scenario_evaluation.py \
    --model artifacts/Kitsune/stacked_kitsune.joblib \
    --test-data datasets/processed/Kitsune/test.parquet \
    --output evaluation/results/kitsune/phase2
```

**Scenarios Tested**:

1. **All Benign** (10,000 flows) - Stability test (should have 0 alerts)
2. **Pure Attack** (5,000 flows) - Sensitivity test (should detect all)
3. **Mixed Timeline** (3000 benign → 300 attack → 1500 benign) - Realistic intrusion
4. **Stealth Slow Attack** (5000 flows, 1 attack per 50 flows) - Sparse detection

**Expected Verdicts**:

- Scenario 1: ✅ EXCELLENT (< 0.1% FP rate)
- Scenario 2: ✅ EXCELLENT (> 99% detection rate)
- Scenario 3: ✅ EXCELLENT (fast detection, minimal FP)
- Scenario 4: ✅ EXCELLENT (> 80% sparse attack detection)

**Outputs**:

- `evaluation/results/kitsune/phase2/scenario3_timeline.png`
- `evaluation/results/kitsune/phase2/phase2_results.json`
- `evaluation/results/kitsune/phase2/phase2_report.txt`

---

### Phase 3: System-Level Evaluation

End-to-end backend API testing with the full AEGIS platform.

**Key Difference**: Tests the stacked model's integration with `detection_service.py`.

**Prerequisites**:

1. **Start the backend**:

   ```bash
   cd backend
   python -m uvicorn ids.serve.app:app --host 0.0.0.0 --port 8000
   ```

   Or use the Windows batch file:

   ```bash
   START_AEGIS.bat
   ```

2. **Verify backend health**:

   ```bash
   curl http://localhost:8000/api/health
   ```

   Expected response:

   ```json
   {
     "status": "healthy",
     "mode": "PRODUCTION",
     "models_loaded": ["kitsune", "syn", "doh", ...]
   }
   ```

**Run Phase 3**:

```bash
python evaluation/phase3_system_evaluation.py \
    --test-data datasets/processed/Kitsune/test.parquet \
    --api-url http://127.0.0.1:8000 \
    --output evaluation/results/kitsune/phase3
```

**Tests Executed**:

1. **Benign Batch** (1000 flows) - Should have minimal false positives
2. **Attack Batch** (500 flows) - Should detect > 95%
3. **Mixed Batch** (50% benign, 50% attack) - Real-world mix
4. **Performance Test** - Batch sizes [100, 500, 1000, 2000, 5000]
5. **Alert Generation** - Verify dashboard integration

**Expected Performance**:

- Throughput: > 1000 flows/sec
- Detection Rate: > 99%
- FP Rate: < 0.1%
- API Response Time: < 1s for 1000 flows

**Outputs**:

- `evaluation/results/kitsune/phase3/phase3_results.json`
- `evaluation/results/kitsune/phase3/phase3_report.txt`

---

### All Phases Together

**Run all 3 phases sequentially**:

```bash
python evaluation/run_all_phases.py \
    --model artifacts/Kitsune/stacked_kitsune.joblib \
    --test-data datasets/processed/Kitsune/test.parquet \
    --output-dir evaluation/results/kitsune \
    --api-url http://127.0.0.1:8000
```

**Run only specific phases** (e.g., Phase 1 and 2):

```bash
python evaluation/run_all_phases.py \
    --model artifacts/Kitsune/stacked_kitsune.joblib \
    --test-data datasets/processed/Kitsune/test.parquet \
    --output-dir evaluation/results/kitsune \
    --phase 1 --phase 2
```

**Output Structure**:

```
evaluation/results/kitsune/
├── phase1/
│   ├── confusion_matrix.png
│   ├── roc_multiclass_ovr.png
│   ├── phase1_results.json
│   └── phase1_report.txt
├── phase2/
│   ├── scenario3_timeline.png
│   ├── phase2_results.json
│   └── phase2_report.txt
└── phase3/
    ├── phase3_results.json
    └── phase3_report.txt
```

---

## Key Differences: Kitsune vs SYN/DoH Models

| Aspect                  | SYN/DoH Models            | Kitsune Model                            |
| ----------------------- | ------------------------- | ---------------------------------------- |
| **Classification Type** | Binary (Benign vs Attack) | Multi-Class (4 classes)                  |
| **Benign Label**        | `'BENIGN'`                | `'Benign'`                               |
| **Model Type**          | Single XGBoost/RF         | Two-Stage Stacked (Binary → Multi-Class) |
| **ROC-AUC Metric**      | Single ROC curve          | One-vs-Rest (4 curves + micro/macro avg) |
| **Confusion Matrix**    | 2x2                       | 4x4                                      |
| **Threshold Sweep**     | Supported                 | Not applicable (multi-class)             |
| **Attack Types**        | 1 type (SYN flood or DoH) | 3 types (ARP_MitM, SSL, OS_Scan)         |
| **Typical Accuracy**    | 99.2-99.8%                | 99.89% (Stage 1) × 100% (Stage 2)        |

---

## Interpreting Kitsune Results

### Confusion Matrix

```
                 Predicted
              Benign  ARP   SSL   OS
Actual Benign  [...]  [..]  [..] [..]
       ARP     [..]  [...]  [..] [..]
       SSL     [..]  [..]  [..] [..]
       OS      [..]  [..]  [..] [...]
```

**What to look for**:

- **Diagonal elements** should be high (correct classifications)
- **Off-diagonal** should be low (misclassifications)
- **Benign row** (first row): FP = sum of misclassified benign flows
- **Attack columns**: FN = benign flows misclassified as attacks

### ROC-AUC (One-vs-Rest)

Each class gets its own ROC curve:

- **Benign vs Rest**: How well model separates benign from all attacks
- **ARP_MitM vs Rest**: How well model detects ARP attacks specifically
- **SSL_Renegotiation vs Rest**: SSL attack detection
- **OS_Scan vs Rest**: OS scan detection

**Micro-average**: Aggregate metric treating all classes equally
**Macro-average**: Average of per-class metrics (treats classes independently)

---

## Troubleshooting

### Issue: "Could not find benign label"

**Solution**: Verify test dataset has either `'Benign'` or `'BENIGN'` label:

```python
import pandas as pd
df = pd.read_parquet('datasets/processed/Kitsune/test.parquet')
print(df['label'].unique())
```

### Issue: "Model file not found"

**Solution**: Train the Kitsune model first:

```bash
cd backend/ids/models
python kitsune_train_full.py
```

### Issue: Phase 3 fails with "Backend not available"

**Solution**: Ensure backend is running:

```bash
curl http://localhost:8000/api/health
```

### Issue: Low accuracy (<90%)

**Possible causes**:

1. **Class imbalance in test set** - Check class distribution
2. **Wrong model loaded** - Verify using `stacked_kitsune.joblib`
3. **Data preprocessing mismatch** - Ensure same scaler/encoder used

---

## Advanced: Custom Evaluation

### Evaluate Specific Attack Type Only

```python
import pandas as pd
from evaluation.phase1_dataset_evaluation import Phase1DatasetEvaluator

# Load test data
df = pd.read_parquet('datasets/processed/Kitsune/test.parquet')

# Filter only ARP_MitM attacks + benign
df_arp = df[df['label'].isin(['Benign', 'ARP_MitM'])]
df_arp.to_parquet('test_arp_only.parquet')

# Run evaluation on ARP subset
evaluator = Phase1DatasetEvaluator(
    model_path='artifacts/Kitsune/stacked_kitsune.joblib',
    test_data_path='test_arp_only.parquet',
    output_dir='evaluation/results/kitsune_arp_only'
)
results = evaluator.evaluate_full_dataset()
```

### Compare Two Kitsune Models

```bash
# Evaluate stacked model
python evaluation/phase1_dataset_evaluation.py \
    --model artifacts/Kitsune/stacked_kitsune.joblib \
    --test-data datasets/processed/Kitsune/test.parquet \
    --output evaluation/results/kitsune_stacked

# Evaluate single model (if available)
python evaluation/phase1_dataset_evaluation.py \
    --model artifacts/Kitsune/single_kitsune.joblib \
    --test-data datasets/processed/Kitsune/test.parquet \
    --output evaluation/results/kitsune_single

# Compare results
diff evaluation/results/kitsune_stacked/phase1_report.txt \
     evaluation/results/kitsune_single/phase1_report.txt
```

---

## Performance Benchmarks

### Expected Evaluation Times

- **Phase 1** (37k samples): ~10-15 seconds
- **Phase 2** (4 scenarios): ~20-30 seconds
- **Phase 3** (5 tests): ~30-60 seconds (depends on backend)
- **Total (All Phases)**: ~1-2 minutes

### Throughput

- **Offline Prediction**: ~10,000 flows/sec
- **API Prediction**: ~1,000-2,000 flows/sec
- **Model Size**: ~50-100 MB (stacked model + scalers + encoders)

---

## References

- **Training Script**: `backend/ids/models/kitsune_train_full.py`
- **Model Class**: `KitsuneStackedModel` with `predict_proba()` method
- **IDS Integration**: `backend/ids/serve/detection_service.py` (lines 108-137)
- **Original Kitsune Paper**: [Kitsune Network Attack Dataset](https://www.kaggle.com/datasets/ymirsky/network-attack-dataset-kitsune)

---

## Questions or Issues?

See [EVALUATION_GUIDE.md](EVALUATION_GUIDE.md) for general evaluation pipeline documentation.
