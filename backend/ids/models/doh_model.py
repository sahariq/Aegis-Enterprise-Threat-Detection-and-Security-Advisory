"""
AEGIS IDS — Balanced Stacked RF Model Class
=============================================
sklearn-compatible stacked random forest for DoH detection.
Used by doh_train.py.
"""

import logging
import time
import numpy as np
from sklearn.ensemble import RandomForestClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.model_selection import StratifiedKFold
from sklearn.preprocessing import LabelEncoder
from tqdm import tqdm


class BalancedStackedRF:
    """
    sklearn-compatible wrapper:
      - 3 RFs trained on 3 balanced subsets.
      - 10-fold OOF predictions on full training set → meta-features.
      - LogisticRegression meta-learner.
    """

    def __init__(self, rf_params: dict, n_folds: int = 10, random_state: int = 42):
        self.rf_params     = rf_params
        self.n_folds       = n_folds
        self.random_state  = random_state
        self.base_learners_: list[RandomForestClassifier] = []
        self.meta_clf_    : LogisticRegression | None = None
        self.n_classes_   : int = 0

    # ── Training ──────────────────────────────────────────────────────────

    def fit(self, subsets: list,
            X_full: np.ndarray, y_full: np.ndarray) -> "BalancedStackedRF":
        """
        subsets : list of (X_sub, y_sub) numpy arrays from build_subsets()
        X_full  : full scaled training features (numpy)
        y_full  : full encoded training labels  (numpy)
        """
        logger = logging.getLogger("doh_train")
        self.n_classes_ = len(np.unique(y_full))

        # ── Step 1: Train N base RFs on balanced subsets ──────────────
        logger.info("STEP 7 ▸ Training %d base RF learners", len(subsets))
        logger.info("  RF params: %s", self.rf_params)
        self.base_learners_ = []
        for i, (Xs, ys) in enumerate(
            tqdm(subsets, desc="Training base RFs", unit="RF")
        ):
            t0 = time.time()
            # encode subset labels (they are string labels from build_subsets)
            le_sub = LabelEncoder()
            le_sub.fit(["Benign-DoH", "Malicious-DoH", "NonDoH"])  # alphabetical
            ys_enc = le_sub.transform(ys)
            rf = RandomForestClassifier(**self.rf_params)
            rf.fit(Xs, ys_enc)
            self.base_learners_.append(rf)
            logger.info("  RF-%d trained on %s samples  (%.1fs)",
                        i + 1, f"{len(Xs):,}", time.time() - t0)

        # ── Step 2: Generate OOF meta-features on full training set ───
        logger.info("STEP 8 ▸ Generating OOF meta-features  (%d-fold CV)", self.n_folds)
        n_rf  = len(self.base_learners_)
        meta  = np.zeros((len(X_full), n_rf * self.n_classes_), dtype=float)
        skf   = StratifiedKFold(n_splits=self.n_folds, shuffle=True,
                                random_state=self.random_state)

        for fold, (tr_idx, val_idx) in enumerate(
            tqdm(skf.split(X_full, y_full),
                 total=self.n_folds, desc="OOF folds", unit="fold")
        ):
            X_val = X_full[val_idx]
            for j, rf in enumerate(self.base_learners_):
                proba = rf.predict_proba(X_val)
                meta[val_idx, j * self.n_classes_: (j + 1) * self.n_classes_] = proba

        # ── Step 3: Train LR meta on OOF meta-features ────────────────
        logger.info("STEP 9 ▸ Fitting LogisticRegression meta-classifier")
        t0 = time.time()
        self.meta_clf_ = LogisticRegression(
            max_iter=1000, random_state=self.random_state,
            solver="lbfgs", multi_class="multinomial", C=1.0,
            class_weight="balanced",   # compensate for Benign-DoH being rare
        )
        self.meta_clf_.fit(meta, y_full)
        logger.info("  LR meta fitted in %.1fs", time.time() - t0)
        return self

    # ── Inference ─────────────────────────────────────────────────────────

    def _meta_features(self, X: np.ndarray) -> np.ndarray:
        parts = [rf.predict_proba(X) for rf in self.base_learners_]
        return np.hstack(parts)

    def predict(self, X) -> np.ndarray:
        X = np.array(X) if not isinstance(X, np.ndarray) else X
        return self.meta_clf_.predict(self._meta_features(X))

    def predict_proba(self, X) -> np.ndarray:
        X = np.array(X) if not isinstance(X, np.ndarray) else X
        return self.meta_clf_.predict_proba(self._meta_features(X))

    @property
    def classes_(self):
        return self.meta_clf_.classes_
