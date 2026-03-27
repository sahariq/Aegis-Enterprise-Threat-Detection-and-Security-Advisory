# Analysis of Kitsune Notebooks vs Our Implementation

## NOTEBOOK 2 (categorical_classification_kitsune_updated.ipynb) - MULTI-CLASS

### Their workflow:

1. Load 9 attack datasets (each ~2k = 18k total)
2. Merge datasets, assign attack labels (1-9)
3. **Filter: df = df[df['label'] == 1]** ← ONLY MALICIOUS
4. **Drop 'label' column**
5. **MinMaxScaler on 115 features** (NOT on target 'attack')
6. **Z-score outlier removal** (threshold=3)
7. **Split train/test** (80/20, random_state=42)
8. **NO SelectKBest!!! ← KEY DIFFERENCE**
9. Train 5 models (RF, SVM, GB, KNN, NN)

### Key code from notebook:

```python
# NO FEATURE SELECTION FOR MULTI-CLASS!
X = df_zscored.drop(['attack'], axis=1) # All 115 features
y = df_zscored['attack']
X_train, X_test, y_train, y_test = train_test_split(X, y, test_size=0.2, random_state=42)

# Train models directly on all features
```

---

## OUR IMPLEMENTATION (kitsune_train_full.py)

### Our workflow:

1. Load preprocessed data (ALREADY SCALED, ALREADY OUTLIER-REMOVED)
2. Split train/test
3. **SelectKBest(k=50) on Stage 2 ← WRONG!**
4. Train models

### Problem code:

```python
# Line 1542-1545
if CONFIG['use_feature_selection']:
    X_train_s2, X_test_s2, selector_s2, selected_names_s2 = select_features(
        X_train_s2, y_train_s2, X_test_s2, k=CONFIG['n_selected_features']  # k=50
    )
```

---

## THE FIX

**Set `use_feature_selection: False` for Stage 2 ONLY**

OR

**Disable it globally if Stage 1 also doesn't benefit**

---

## Why SelectKBest(k=50) breaks Stage 2:

With only 3 attack classes (ARP_MitM, OS_Scan, SSL_Renegotiation), selecting only 50 out of 115 features chose features that heavily favor OS_Scan discrimination but ignore features needed for ARP_MitM.

Result: Model predicts OS_Scan for everything.

The original authors had 9 attack types but STILL didn't use SelectKBest for multi-class. They only used it for binary classification.
