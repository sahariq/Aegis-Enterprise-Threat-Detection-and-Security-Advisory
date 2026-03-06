#!/usr/bin/env python3
"""
AEGIS IDS — Balanced Stacked Random Forest for DoH Detection
=============================================================
Dataset  : CIRA-CIC-DoHBrw-2020
Task     : 3-class (NonDoH / Benign-DoH / Malicious-DoH)
Model    : Custom BalancedStackedRF  (3 RF base learners + LR meta)

Method (from paper):
  1. 90/10 stratified split (no leakage).
  2. MinMaxScaler fitted on train only.
  3. NonDoH split into 3 disjoint chunks; each chunk + all Malicious +
     SMOTE-upsampled Benign → 3 balanced subsets (ratio ≈ 15:12:12).
  4. RF trained per subset  (n_estimators=100, max_depth=20, max_features='sqrt').
  5. Out-of-fold predictions on the full training set → meta-features.
  6. LogisticRegression meta-learner trained on those meta-features
     (effectively implementing 10-fold CV stacking).
  7. Evaluation on test set: Accuracy, Precision, Recall, F1, ROC-AUC,
     Confusion Matrix (train + test). Overfitting delta printed.
  8. Plots saved to  evaluation/results/DoH/  with colour scheme
     extracted from existing SYN evaluation images.

Usage:
  python -m backend.ids.models.doh_train
  python -m backend.ids.models.doh_train --verbose
"""

from __future__ import annotations

import argparse
import json
import logging
import sys
import time
import warnings
from pathlib import Path

import numpy as np
import pandas as pd
from joblib import dump
from tqdm import tqdm

# sklearn
from sklearn.ensemble import RandomForestClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (
    accuracy_score, classification_report, confusion_matrix,
    f1_score, precision_score, recall_score,
    roc_auc_score, roc_curve, auc,
)
from sklearn.model_selection import StratifiedKFold, train_test_split
from sklearn.preprocessing import LabelEncoder, MinMaxScaler, label_binarize

# SMOTE
from imblearn.over_sampling import SMOTE

# Plotting
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import matplotlib.ticker as mticker
import seaborn as sns

# ── Project imports ──────────────────────────────────────────────────────────
ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT))
from backend.ids.schemas import DOH_FEATURES, DOH_LABELS  # noqa: E402
from backend.ids.models.doh_model import BalancedStackedRF  # noqa: E402

# ── Paths ────────────────────────────────────────────────────────────────────
RAW_DIR       = ROOT / "datasets" / "raw"  / "CIRA-CIC-DoHBrw-2020"
PROCESSED_DIR = ROOT / "datasets" / "processed" / "DoH"
ARTIFACTS_DIR = ROOT / "artifacts" / "DoH"
EVAL_DIR      = ROOT / "evaluation" / "results" / "DoH"
SYN_EVAL_DIR  = ROOT / "evaluation" / "results" / "Syn"

# ── Constants ────────────────────────────────────────────────────────────────
RANDOM_STATE = 42
TEST_SIZE    = 0.10
N_SUBSETS    = 3
N_CV_FOLDS   = 10
OVERFIT_THR  = 0.02

RF_PARAMS = dict(
    n_estimators=100, max_depth=20, max_features='sqrt',
    criterion="gini", bootstrap=True, n_jobs=-1,
    random_state=RANDOM_STATE,
)

warnings.filterwarnings("ignore")

LOG_FMT  = "%(asctime)s | %(levelname)-7s | %(message)s"
LOG_DATE = "%H:%M:%S"
logger   = logging.getLogger("doh_train")


# ═══════════════════════════════════════════════════════════════════════════════
# COLOUR EXTRACTION  — read dominant colours from existing SYN plots
# ═══════════════════════════════════════════════════════════════════════════════

def extract_dominant_colours(n: int = 5) -> list[str]:
    """
    Read a sample SYN evaluation image, cluster its pixel colours with
    k-means and return the top-n dominant hex codes.  Falls back to a
    sensible default palette if PIL / the image files are unavailable.
    """
    defaults = ["#3498db", "#e74c3c", "#2ecc71", "#f39c12", "#9b59b6"]
    try:
        from PIL import Image
        from sklearn.cluster import KMeans

        candidates = list(SYN_EVAL_DIR.glob("*.png"))
        if not candidates:
            return defaults

        img = Image.open(candidates[0]).convert("RGB")
        img = img.resize((150, 150))                     # fast downsample
        pixels = np.array(img).reshape(-1, 3).astype(float)

        # Drop near-white and near-black (background / gridlines)
        mask = (pixels.max(axis=1) < 240) & (pixels.min(axis=1) > 15)
        pixels = pixels[mask]
        if len(pixels) < n:
            return defaults

        km = KMeans(n_clusters=n, random_state=RANDOM_STATE, n_init=10)
        km.fit(pixels)
        centres = km.cluster_centers_.astype(int)

        # Sort by cluster size (most dominant first)
        counts = np.bincount(km.labels_)
        order  = np.argsort(-counts)
        return [
            "#{:02x}{:02x}{:02x}".format(*centres[i]) for i in order
        ]
    except Exception as exc:
        logger.debug("Colour extraction failed (%s); using defaults.", exc)
        return defaults


# ═══════════════════════════════════════════════════════════════════════════════
# DATA PIPELINE
# ═══════════════════════════════════════════════════════════════════════════════

def load_raw(raw_dir: Path) -> pd.DataFrame:
    logger.info("STEP 1 ▸ Loading raw CSVs")
    t0 = time.time()
    files = {
        "l1-nondoh.csv":    "NonDoH",
        "l2-benign.csv":    "Benign-DoH",
        "l2-malicious.csv": "Malicious-DoH",
    }
    frames = []
    for fname, label in tqdm(files.items(), desc="Loading CSVs", unit="file"):
        p = raw_dir / fname
        if not p.exists():
            raise FileNotFoundError(f"Missing raw file: {p}")
        df            = pd.read_csv(p)
        df["label"]   = label
        frames.append(df)
        logger.info("  %-25s  %9s rows", fname, f"{len(df):,}")
    df = pd.concat(frames, ignore_index=True)
    logger.info("  Total: %s rows  (%.1fs)", f"{len(df):,}", time.time() - t0)
    return df


def clean(df: pd.DataFrame) -> pd.DataFrame:
    logger.info("STEP 2 ▸ Cleaning")
    n0 = len(df)
    df.columns = df.columns.str.strip()
    for m in set(DOH_FEATURES) - set(df.columns):
        df[m] = 0.0
    df = df[DOH_FEATURES + ["label"]].copy()
    for c in tqdm(DOH_FEATURES, desc="Coercing", unit="col", leave=False):
        df[c] = pd.to_numeric(df[c], errors="coerce")
    df.replace([np.inf, -np.inf], np.nan, inplace=True)
    df.dropna(inplace=True)
    df.reset_index(drop=True, inplace=True)
    logger.info("  %s → %s rows (dropped %s)", f"{n0:,}", f"{len(df):,}", f"{n0-len(df):,}")
    for lbl in DOH_LABELS:
        cnt = (df["label"] == lbl).sum()
        logger.info("    %-15s %8s  (%.1f%%)", lbl, f"{cnt:,}", cnt/len(df)*100)
    return df


def split(df: pd.DataFrame):
    logger.info("STEP 3 ▸ Stratified 90/10 split")
    X = df[DOH_FEATURES];  y = df["label"]
    Xtr, Xte, ytr, yte = train_test_split(
        X, y, test_size=TEST_SIZE, random_state=RANDOM_STATE, stratify=y)
    for n, yy in [("Train", ytr), ("Test ", yte)]:
        logger.info("  %s %s samples", n, f"{len(yy):,}")
    return Xtr, Xte, ytr, yte


def scale(Xtr, Xte):
    logger.info("STEP 4 ▸ MinMax scaling (fit on train only)")
    sc = MinMaxScaler()
    Xtr_s = pd.DataFrame(sc.fit_transform(Xtr), columns=DOH_FEATURES, index=Xtr.index)
    Xte_s = pd.DataFrame(sc.transform(Xte),     columns=DOH_FEATURES, index=Xte.index)
    return Xtr_s, Xte_s, sc


def build_subsets(Xtr: pd.DataFrame, ytr: pd.Series) -> list:
    """
    Split NonDoH into N_SUBSETS disjoint chunks.
    Each subset = NonDoH-chunk  +  all Malicious  +  SMOTE-upsampled Benign.
    Target ratio ≈ 15 : 12 : 12.
    """
    logger.info("STEP 5 ▸ Building %d balanced subsets (15:12:12 target)", N_SUBSETS)

    mask_n = ytr == "NonDoH";  mask_b = ytr == "Benign-DoH";  mask_m = ytr == "Malicious-DoH"
    Xn, yn = Xtr[mask_n].copy(), ytr[mask_n].copy()
    Xb, yb = Xtr[mask_b].copy(), ytr[mask_b].copy()
    Xm, ym = Xtr[mask_m].copy(), ytr[mask_m].copy()
    n_mal  = len(Xm)
    logger.info("  NonDoH=%s  Benign=%s  Malicious=%s",
                f"{len(Xn):,}", f"{len(Xb):,}", f"{n_mal:,}")

    perm       = np.random.RandomState(RANDOM_STATE).permutation(len(Xn))
    chunk_size = len(Xn) // N_SUBSETS
    subsets    = []

    for i in tqdm(range(N_SUBSETS), desc="Building subsets", unit="subset"):
        idxs   = perm[i * chunk_size : (i + 1) * chunk_size]
        Xni    = Xn.iloc[idxs];  yni = yn.iloc[idxs]
        Xs     = pd.concat([Xni, Xb, Xm], ignore_index=True)
        ys     = pd.concat([yni, yb, ym], ignore_index=True)
        target = {"NonDoH": len(Xni), "Benign-DoH": n_mal, "Malicious-DoH": n_mal}
        try:
            sm = SMOTE(sampling_strategy=target, random_state=RANDOM_STATE + i, k_neighbors=5)
            Xs, ys = sm.fit_resample(Xs, ys)
        except Exception:
            sm = SMOTE(random_state=RANDOM_STATE + i, k_neighbors=5)
            Xs, ys = sm.fit_resample(Xs, ys)
        vc = pd.Series(ys).value_counts()
        logger.info("  Subset %d: %s  [N=%s B=%s M=%s]", i + 1, f"{len(Xs):,}",
                    f"{vc.get('NonDoH',0):,}", f"{vc.get('Benign-DoH',0):,}",
                    f"{vc.get('Malicious-DoH',0):,}")
        subsets.append((Xs.values, ys.values))
    return subsets


def encode(ytr: pd.Series, yte: pd.Series):
    logger.info("STEP 6 ▸ Label encoding")
    le = LabelEncoder()
    le.fit(DOH_LABELS)
    logger.info("  %s", dict(zip(le.classes_, le.transform(le.classes_))))
    return le.transform(ytr), le.transform(yte), le


# ═══════════════════════════════════════════════════════════════════════════════
# EVALUATION
# ═══════════════════════════════════════════════════════════════════════════════

def _metrics(model: BalancedStackedRF, X: np.ndarray, y: np.ndarray,
             le: LabelEncoder) -> dict:
    """Compute full metric set for one split."""
    y_pred  = model.predict(X)
    y_proba = model.predict_proba(X)
    acc     = accuracy_score(y, y_pred)
    prec_m  = precision_score(y, y_pred, average="macro",    zero_division=0)
    rec_m   = recall_score(y,  y_pred, average="macro",    zero_division=0)
    f1_m    = f1_score(y,      y_pred, average="macro",    zero_division=0)
    f1_w    = f1_score(y,      y_pred, average="weighted", zero_division=0)
    prec_w  = precision_score(y, y_pred, average="weighted", zero_division=0)
    rec_w   = recall_score(y,  y_pred, average="weighted", zero_division=0)
    cm      = confusion_matrix(y, y_pred)
    report  = classification_report(y, y_pred, target_names=le.classes_,
                                    output_dict=True, zero_division=0)
    y_bin   = label_binarize(y, classes=list(range(len(le.classes_))))
    try:
        roc_auc = roc_auc_score(y_bin, y_proba, average="macro", multi_class="ovr")
    except Exception:
        roc_auc = float("nan")
    return dict(
        accuracy=float(acc),
        precision_macro=float(prec_m), recall_macro=float(rec_m),   f1_macro=float(f1_m),
        precision_weighted=float(prec_w), recall_weighted=float(rec_w), f1_weighted=float(f1_w),
        roc_auc_macro_ovr=float(roc_auc),
        confusion_matrix=cm,
        classification_report=report,
        y_true=y,
        y_pred=y_pred,
        y_proba=y_proba,
    )


def evaluate(model: BalancedStackedRF,
             X_train: np.ndarray, y_train: np.ndarray,
             X_test:  np.ndarray, y_test:  np.ndarray,
             le: LabelEncoder) -> tuple[dict, dict]:
    logger.info("STEP 10 ▸ Evaluation")
    train_m = _metrics(model, X_train, y_train, le)
    test_m  = _metrics(model, X_test,  y_test,  le)
    for split_name, m in [("TRAIN", train_m), ("TEST ", test_m)]:
        logger.info("  %-5s  Acc=%.4f  P=%.4f  R=%.4f  F1=%.4f  AUC=%.4f",
                    split_name, m["accuracy"], m["precision_macro"],
                    m["recall_macro"], m["f1_macro"], m["roc_auc_macro_ovr"])
    return train_m, test_m


def overfitting_check(train_m: dict, test_m: dict) -> dict:
    logger.info("STEP 11 ▸ Overfitting analysis (threshold=%.0f%%)", OVERFIT_THR * 100)
    results = {}
    for key in ["accuracy", "f1_macro", "precision_macro", "recall_macro"]:
        gap    = train_m[key] - test_m[key]
        status = "OK" if abs(gap) <= OVERFIT_THR else "⚠ OVERFIT"
        if abs(gap) > OVERFIT_THR:
            logger.warning("  ⚠ Potential overfit on %-20s  gap=%+.4f", key, gap)
        else:
            logger.info("  ✓ %-20s  train=%.4f  test=%.4f  gap=%+.4f  %s",
                        key, train_m[key], test_m[key], gap, status)
        results[key] = {"train": train_m[key], "test": test_m[key],
                        "gap": gap, "status": status}
    return results


# ═══════════════════════════════════════════════════════════════════════════════
# PLOTTING  — colour-matched to existing SYN evaluation images
# ═══════════════════════════════════════════════════════════════════════════════

def _style(palette: list[str]):
    sns.set_theme(style="whitegrid", font_scale=1.1)
    plt.rcParams.update({"figure.dpi": 150, "savefig.dpi": 300,
                         "savefig.bbox": "tight", "font.family": "sans-serif"})
    return palette


def _save(fig, path: Path):
    fig.tight_layout()
    fig.savefig(path, dpi=300, bbox_inches="tight")
    plt.close(fig)
    logger.info("  Saved: %s", path.name)


def _cm_ax(ax, cm: np.ndarray, labels: list, title: str, cmap: str):
    """Draw a normalised confusion matrix on ax, also annotate with raw counts."""
    cm_norm = cm.astype(float) / cm.sum(axis=1, keepdims=True)
    sns.heatmap(cm_norm, annot=True, fmt=".2%", cmap=cmap,
                xticklabels=[f"Pred {c}" for c in labels],
                yticklabels=[f"Actual {c}" for c in labels],
                linewidths=0.4, linecolor="gray", ax=ax)
    for i in range(cm.shape[0]):
        for j in range(cm.shape[1]):
            ax.text(j + 0.5, i + 0.75, f"(n={cm[i,j]:,})",
                    ha="center", va="center", fontsize=7, color="gray")
    ax.set_title(title, fontweight="bold")
    ax.set_xlabel("Predicted");  ax.set_ylabel("True")


def plot_all(train_m: dict, test_m: dict, ovfit: dict,
             le: LabelEncoder, out_dir: Path):
    logger.info("STEP 12 ▸ Generating evaluation plots → %s", out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    palette = _style(extract_dominant_colours(5))
    c1, c2, c3, c4, c5 = palette[0], palette[1], palette[2], palette[3], palette[4]
    labels  = list(le.classes_)

    # 1 ── Normalised confusion matrices (train + test) ────────────────────────
    fig, axes = plt.subplots(1, 2, figsize=(16, 6))
    _cm_ax(axes[0], train_m["confusion_matrix"], labels,
           "Confusion Matrix — Train", "Blues")
    _cm_ax(axes[1], test_m["confusion_matrix"],  labels,
           "Confusion Matrix — Test",  "Greens")
    fig.suptitle("Balanced Stacked RF — DoH Detection", fontsize=14, fontweight="bold")
    _save(fig, out_dir / "Normalised_Confusion_Matrices.png")

    # 2 ── Per-metric bar chart (test) ─────────────────────────────────────────
    fig, ax = plt.subplots(figsize=(9, 5))
    metric_names = ["Accuracy", "Precision\n(macro)", "Recall\n(macro)",
                    "F1\n(macro)", "ROC-AUC"]
    vals = [test_m["accuracy"], test_m["precision_macro"],
            test_m["recall_macro"], test_m["f1_macro"],
            test_m["roc_auc_macro_ovr"]]
    bars = ax.bar(metric_names, vals,
                  color=[c1, c2, c3, c4, c5], edgecolor="black", alpha=0.85)
    ax.set_ylim(0, 1.15)
    ax.set_title("Test Metrics — Balanced Stacked RF", fontweight="bold")
    ax.yaxis.set_major_formatter(mticker.PercentFormatter(xmax=1.0))
    ax.grid(axis="y", alpha=0.3)
    for b in bars:
        ax.text(b.get_x() + b.get_width() / 2, b.get_height() + 0.02,
                f"{b.get_height():.4f}", ha="center", fontsize=9, fontweight="bold")
    _save(fig, out_dir / "All_Models_Evaluation.png")

    # 3 ── ROC curves per class ─────────────────────────────────────────────────
    n_cls   = len(labels)
    y_true  = test_m["y_true"]
    y_proba = test_m["y_proba"]
    y_bin   = label_binarize(y_true, classes=list(range(n_cls)))
    fig, ax = plt.subplots(figsize=(8, 6))
    roc_colors = [c1, c2, c3, c4, c5]
    for i, (cls, col) in enumerate(zip(labels, roc_colors)):
        fpr, tpr, _ = roc_curve(y_bin[:, i], y_proba[:, i], drop_intermediate=True)
        roc_i = auc(fpr, tpr)
        ax.plot(fpr, tpr, color=col, lw=2, label=f"{cls}  (AUC={roc_i:.4f})")
    ax.plot([0, 1], [0, 1], "k--", lw=1, alpha=0.5, label="Random")
    ax.set_xlabel("FPR");  ax.set_ylabel("TPR")
    ax.set_title("ROC Curves — Balanced Stacked RF (DoH)", fontweight="bold")
    ax.legend(loc="lower right")
    ax.grid(alpha=0.3)
    _save(fig, out_dir / "ROC_Curves.png")

    # 4 ── Overfitting analysis (cleaner bar chart matching SYN style) ─────────
    fig, ax = plt.subplots(figsize=(8, 5))
    metric_names = ["Accuracy", "F1 (macro)", "Precision", "Recall"]
    gaps = [
        ovfit["accuracy"]["gap"],
        ovfit["f1_macro"]["gap"],
        ovfit["precision_macro"]["gap"],
        ovfit["recall_macro"]["gap"],
    ]
    # Color-code: green if |gap| < 2%, orange if < 5%, red otherwise
    colors = ["green" if abs(g) < 0.02 else "orange" if abs(g) < 0.05 else "red" for g in gaps]
    bars = ax.bar(metric_names, gaps, color=colors, edgecolor="black", alpha=0.8)
    ax.axhline(0.05, color="red", ls="--", alpha=0.5, label="High overfit")
    ax.axhline(0.02, color="orange", ls="--", alpha=0.5, label="Minor overfit")
    ax.axhline(-0.02, color="orange", ls="--", alpha=0.5)
    ax.axhline(-0.05, color="red", ls="--", alpha=0.5)
    ax.set_ylabel("Train − Test Gap", fontsize=11)
    ax.set_title("Overfitting Analysis — Balanced Stacked RF (DoH)\\n(lower is better)",
                 fontsize=12, fontweight="bold")
    ax.legend(loc="upper right")
    ax.grid(axis="y", alpha=0.3)
    for bar, gap in zip(bars, gaps):
        ax.text(bar.get_x() + bar.get_width()/2, gap + (0.003 if gap > 0 else -0.003),
                f"{gap*100:.2f}%", ha="center", va="bottom" if gap > 0 else "top",
                fontweight="bold")
    plt.tight_layout()
    _save(fig, out_dir / "Overfitting_Analysis.png")

    logger.info("  All plots saved ✓")


# ═══════════════════════════════════════════════════════════════════════════════
# SAVE ARTIFACTS
# ═══════════════════════════════════════════════════════════════════════════════

def save_all(model: BalancedStackedRF, scaler: MinMaxScaler, le: LabelEncoder,
             Xtr_s: pd.DataFrame, Xte_s: pd.DataFrame,
             ytr: pd.Series, yte: pd.Series,
             train_m: dict, test_m: dict, ovfit: dict):
    logger.info("STEP 13 ▸ Saving model + processed data")

    ARTIFACTS_DIR.mkdir(parents=True, exist_ok=True)
    PROCESSED_DIR.mkdir(parents=True, exist_ok=True)

    # Model dict — IDS-compatible format (same as XGB models)
    model_dict = {"model": model, "label_encoder": le}
    dump(model_dict, ARTIFACTS_DIR / "stacked_rf_model.joblib")
    dump(scaler,     ARTIFACTS_DIR / "scaler.joblib")
    dump(le,         ARTIFACTS_DIR / "label_encoder.joblib")
    logger.info("  Saved: stacked_rf_model.joblib  scaler.joblib  label_encoder.joblib")

    # Processed parquet files for DetectionService
    def _df(X, y): d = X.copy(); d["label"] = y.values; return d
    _df(Xtr_s, ytr).to_parquet(PROCESSED_DIR / "train.parquet", index=False)
    _df(Xte_s, yte).to_parquet(PROCESSED_DIR / "test.parquet",  index=False)
    logger.info("  Saved: train.parquet  test.parquet")

    # Metadata
    meta = {
        "dataset": "CIRA-CIC-DoHBrw-2020",
        "features": DOH_FEATURES,
        "n_features": len(DOH_FEATURES),
        "labels": DOH_LABELS,
        "label_encoding": dict(zip(le.classes_.tolist(), le.transform(le.classes_).tolist())),
        "split": "90/10 stratified",
        "rf_params": RF_PARAMS,
        "n_subsets": N_SUBSETS,
        "n_cv_folds": N_CV_FOLDS,
    }
    with open(PROCESSED_DIR / "metadata.json", "w") as f:
        json.dump(meta, f, indent=2)
    logger.info("  Saved: metadata.json")

    # Metrics JSON (for generate_evaluation_graphs compatibility)
    def _serialise(m: dict) -> dict:
        return {k: (v.tolist() if isinstance(v, np.ndarray) else v)
                for k, v in m.items()
                if k not in ("confusion_matrix", "y_true", "y_pred", "y_proba",
                             "classification_report")}

    report = {
        "Balanced Stacked RF": {
            **_serialise(test_m),
            "train_accuracy": float(train_m["accuracy"]),
            "train_f1_macro": float(train_m["f1_macro"]),
            "overfit_gap_acc": float(train_m["accuracy"] - test_m["accuracy"]),
            "overfit_gap_f1":  float(train_m["f1_macro"] - test_m["f1_macro"]),
            "confusion_matrix": test_m["confusion_matrix"].tolist(),
            "classification_report": test_m["classification_report"],
            "per_class_precision": test_m["classification_report"].get("macro avg", {}),
        },
    }
    with open(EVAL_DIR / "evaluation_metrics.json", "w") as f:
        json.dump(report, f, indent=2, default=str)
    with open(ARTIFACTS_DIR / "metrics.json", "w") as f:
        json.dump(report, f, indent=2, default=str)
    logger.info("  Saved: evaluation_metrics.json  metrics.json")


# ═══════════════════════════════════════════════════════════════════════════════
# CLI + MAIN
# ═══════════════════════════════════════════════════════════════════════════════

def parse_args():
    p = argparse.ArgumentParser(description="Train Balanced Stacked RF for DoH")
    p.add_argument("--data-dir", type=Path, default=RAW_DIR)
    p.add_argument("--verbose", "-v", action="store_true")
    return p.parse_args()


def main():
    args = parse_args()
    level = logging.DEBUG if args.verbose else logging.INFO
    logging.basicConfig(format=LOG_FMT, datefmt=LOG_DATE, level=level, stream=sys.stdout)
    logger.setLevel(level)

    logger.info("=" * 68)
    logger.info("  AEGIS — Balanced Stacked RF (DoH 3-class)")
    logger.info("  RF: n_est=%d  max_depth=%s  max_features=%s  criterion=%s",
                RF_PARAMS["n_estimators"], str(RF_PARAMS["max_depth"]),
                str(RF_PARAMS["max_features"]), RF_PARAMS["criterion"])
    logger.info("=" * 68)

    t0 = time.time()

    # ── Data pipeline ──────────────────────────────────────────────────
    df      = load_raw(args.data_dir)
    df      = clean(df)
    Xtr, Xte, ytr, yte = split(df);  del df
    Xtr_s, Xte_s, scaler = scale(Xtr, Xte);  del Xtr, Xte
    subsets               = build_subsets(Xtr_s, ytr)
    y_train_enc, y_test_enc, le = encode(ytr, yte)

    # ── Train ──────────────────────────────────────────────────────────
    X_train_np = Xtr_s.values
    X_test_np  = Xte_s.values

    model = BalancedStackedRF(RF_PARAMS, n_folds=N_CV_FOLDS,
                              random_state=RANDOM_STATE)
    model.fit(subsets, X_train_np, y_train_enc)

    # ── Evaluate ───────────────────────────────────────────────────────
    train_m, test_m = evaluate(model, X_train_np, y_train_enc,
                                X_test_np,  y_test_enc,  le)
    ovfit = overfitting_check(train_m, test_m)

    # ── Plots ──────────────────────────────────────────────────────────
    EVAL_DIR.mkdir(parents=True, exist_ok=True)
    plot_all(train_m, test_m, ovfit, le, EVAL_DIR)

    # ── Save ───────────────────────────────────────────────────────────
    save_all(model, scaler, le, Xtr_s, Xte_s, ytr, yte,
             train_m, test_m, ovfit)

    elapsed = time.time() - t0
    logger.info("=" * 68)
    logger.info("  Done!  Total time: %.1fs  (%.1f min)", elapsed, elapsed / 60)
    logger.info("  Model  : %s", ARTIFACTS_DIR / "stacked_rf_model.joblib")
    logger.info("  Plots  : %s", EVAL_DIR)
    logger.info("  Params : n_est=%d, max_depth=%s, max_features=%s",
                RF_PARAMS["n_estimators"], str(RF_PARAMS["max_depth"]),
                str(RF_PARAMS["max_features"]))
    logger.info("=" * 68)

    # ── Print summary ──────────────────────────────────────────────────
    print("\n" + "─" * 55)
    print(f"  {'Metric':<22}  {'Train':>8}  {'Test':>8}  {'Gap':>8}")
    print("─" * 55)
    for k, lbl in [("accuracy","Accuracy"), ("f1_macro","F1 (macro)"),
                   ("precision_macro","Precision (macro)"),
                   ("recall_macro","Recall (macro)"),
                   ("roc_auc_macro_ovr","ROC-AUC")]:
        tr = train_m[k]; te = test_m[k]; gap = tr - te
        print(f"  {lbl:<22}  {tr:>8.4f}  {te:>8.4f}  {gap:>+8.4f}")
    print("─" * 55)
    print(f"\n  Classification report (test):")
    print(classification_report(y_test_enc, test_m["y_pred"],
                                target_names=le.classes_, zero_division=0))


if __name__ == "__main__":
    main()
