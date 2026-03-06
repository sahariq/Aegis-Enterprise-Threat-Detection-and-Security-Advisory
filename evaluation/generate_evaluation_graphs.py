"""
Aegis IDS — Post-Training Evaluation & Graph Generation

Generates: confusion matrix, ROC curve, accuracy / F1 / precision / recall
bar charts, prediction-probability distribution, normalised confusion matrix,
overfitting analysis, and a combined model-comparison figure.

Usage:
    python -m evaluation.generate_evaluation_graphs --dataset Syn
    python -m evaluation.generate_evaluation_graphs --all
"""

import argparse
import json
import warnings
from pathlib import Path

import joblib
import matplotlib
matplotlib.use("Agg")  # non-interactive for headless / WSL
import matplotlib.pyplot as plt
import numpy as np
import pandas as pd
import seaborn as sns
from sklearn.metrics import (
    accuracy_score,
    classification_report,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
    roc_auc_score,
    roc_curve,
)
from sklearn.model_selection import train_test_split
from sklearn.preprocessing import LabelEncoder

warnings.filterwarnings("ignore")

# ── Paths ────────────────────────────────────────────────────────────────────
ROOT = Path(__file__).resolve().parents[1]
PROCESSED_DIR = ROOT / "datasets" / "processed"
ARTIFACTS_DIR = ROOT / "artifacts"
EVAL_OUTPUT = ROOT / "evaluation" / "results"
EVAL_OUTPUT.mkdir(parents=True, exist_ok=True)


# ── Helpers ──────────────────────────────────────────────────────────────────
def _load_data(dataset_name: str):
    """Load test split and return (X_test, y_test, feature_list, metadata)."""
    ddir = PROCESSED_DIR / dataset_name
    if not ddir.exists():
        raise FileNotFoundError(f"Processed dataset not found: {ddir}")

    test_df = pd.read_parquet(ddir / "test.parquet")
    train_df = pd.read_parquet(ddir / "train.parquet")
    with open(ddir / "metadata.json") as f:
        meta = json.load(f)

    features = meta.get("features", [c for c in test_df.columns if c != "label"])
    return train_df, test_df, features, meta


def _load_xgb_model(dataset_name: str):
    """Load the saved XGBoost model (wrapped or dict)."""
    model_path = ARTIFACTS_DIR / dataset_name / "xgb_baseline.joblib"
    if not model_path.exists():
        return None
    obj = joblib.load(model_path)

    # May be dict with model+label_encoder or XGBWithLabels wrapper
    if isinstance(obj, dict) and "model" in obj:
        from backend.ids.models.xgb_baseline import XGBWithLabels
        return XGBWithLabels(obj["model"], obj["label_encoder"])
    return obj


def _load_cnn_lstm_model(dataset_name: str, num_features: int, device=None):
    """Load CNN-LSTM model."""
    model_path = ARTIFACTS_DIR / dataset_name / "cnn_lstm.joblib"
    if not model_path.exists():
        return None

    import torch
    from backend.ids.models.cnn_lstm import CNNLSTMModel, CNNLSTMWrapper

    if device is None:
        device = torch.device("cuda" if torch.cuda.is_available() else "cpu")

    data = joblib.load(model_path)
    cfg = data["model_config"]
    model = CNNLSTMModel(
        input_size=cfg["input_size"],
        num_classes=cfg["num_classes"],
        sequence_length=cfg.get("sequence_length", 1),
        cnn_filters=cfg.get("cnn_filters", 64),
        lstm_hidden=cfg.get("lstm_hidden", 128),
        dropout=cfg.get("dropout", 0.3),
    ).to(device)
    model.load_state_dict(data["model_state_dict"])
    model.eval()
    return CNNLSTMWrapper(model, data["label_encoder"], device)


# ── Metric calculators ───────────────────────────────────────────────────────

def evaluate_model(name, model, X_test, y_test):
    """Return dict of metrics + arrays needed for graphs."""
    y_pred = model.predict(X_test)
    classes = sorted(y_test.unique() if hasattr(y_test, "unique") else np.unique(y_test))

    acc = accuracy_score(y_test, y_pred)
    prec = precision_score(y_test, y_pred, average="macro", zero_division=0)
    rec = recall_score(y_test, y_pred, average="macro", zero_division=0)
    f1_mac = f1_score(y_test, y_pred, average="macro", zero_division=0)
    f1_w = f1_score(y_test, y_pred, average="weighted", zero_division=0)

    # Per-class
    per_prec = precision_score(y_test, y_pred, average=None, labels=classes, zero_division=0)
    per_rec = recall_score(y_test, y_pred, average=None, labels=classes, zero_division=0)
    per_f1 = f1_score(y_test, y_pred, average=None, labels=classes, zero_division=0)
    cm = confusion_matrix(y_test, y_pred, labels=classes)

    # ROC-AUC
    roc = 0.0
    y_proba = None
    try:
        proba = model.predict_proba(X_test)
        y_proba = proba
        dummy = pd.get_dummies(y_test)
        roc = roc_auc_score(dummy, proba, average="macro", multi_class="ovr")
    except Exception:
        pass

    # Train metrics (for overfitting check — optional, caller passes X_train)
    return {
        "name": name,
        "accuracy": acc,
        "precision": prec,
        "recall": rec,
        "f1_macro": f1_mac,
        "f1_weighted": f1_w,
        "roc_auc": roc,
        "per_class_precision": {c: float(p) for c, p in zip(classes, per_prec)},
        "per_class_recall": {c: float(r) for c, r in zip(classes, per_rec)},
        "per_class_f1": {c: float(f) for c, f in zip(classes, per_f1)},
        "confusion_matrix": cm,
        "classes": classes,
        "y_pred": y_pred,
        "y_proba": y_proba,
    }


# ── Graph generation ─────────────────────────────────────────────────────────

def _plot_single_model(ax_cm, ax_metrics, ax_roc, ax_dist, result, y_test):
    """Populate 4 axes for one model row."""
    classes = result["classes"]
    cm = result["confusion_matrix"]
    name = result["name"]

    # 1 — Confusion matrix
    sns.heatmap(cm, annot=True, fmt="d", cmap="Blues", cbar=True,
                xticklabels=[f"Pred {c}" for c in classes],
                yticklabels=[f"Actual {c}" for c in classes], ax=ax_cm)
    ax_cm.set_title(f"{name}\nConfusion Matrix", fontweight="bold")
    ax_cm.set_ylabel("True")
    ax_cm.set_xlabel("Predicted")

    # 2 — Metrics bars
    metric_names = ["Accuracy", "Precision", "Recall", "F1 (macro)", "ROC-AUC"]
    vals = [result["accuracy"], result["precision"], result["recall"],
            result["f1_macro"], result["roc_auc"]]
    colors = ["#3498db", "#2ecc71", "#e67e22", "#e74c3c", "#9b59b6"]
    bars = ax_metrics.bar(metric_names, vals, color=colors, alpha=0.85, edgecolor="black")
    ax_metrics.set_ylim(0, 1.15)
    ax_metrics.set_title(f"{name}\nTest Metrics", fontweight="bold")
    ax_metrics.grid(axis="y", alpha=0.3)
    for b in bars:
        ax_metrics.text(b.get_x() + b.get_width()/2, b.get_height() + 0.02,
                        f"{b.get_height():.4f}", ha="center", fontsize=8, fontweight="bold")
    ax_metrics.tick_params(axis="x", rotation=35)

    # 3 — ROC curve
    if result["y_proba"] is not None and len(classes) == 2:
        # Encode y_test to numeric for roc_curve
        le = LabelEncoder()
        le.fit(classes)
        y_test_enc = le.transform(y_test)
        fpr, tpr, _ = roc_curve(y_test_enc, result["y_proba"][:, 1])
        ax_roc.plot(fpr, tpr, color="darkorange", lw=2,
                    label=f"AUC = {result['roc_auc']:.4f}")
        ax_roc.plot([0, 1], [0, 1], "k--", lw=1, label="Random")
        ax_roc.set_xlim(0, 1)
        ax_roc.set_ylim(0, 1.05)
        ax_roc.set_xlabel("FPR")
        ax_roc.set_ylabel("TPR")
        ax_roc.set_title(f"{name}\nROC Curve", fontweight="bold")
        ax_roc.legend(loc="lower right")
        ax_roc.grid(alpha=0.3)
    else:
        ax_roc.text(0.5, 0.5, "N/A", ha="center", va="center", fontsize=14)
        ax_roc.set_title(f"{name}\nROC Curve", fontweight="bold")

    # 4 — Prediction probability distribution
    if result["y_proba"] is not None and len(classes) == 2:
        le = LabelEncoder()
        le.fit(classes)
        y_enc = le.transform(y_test)
        pos_proba = result["y_proba"][:, 1]
        ax_dist.hist(pos_proba[y_enc == 0], bins=50, alpha=0.7, label=classes[0], color="blue")
        ax_dist.hist(pos_proba[y_enc == 1], bins=50, alpha=0.7, label=classes[1], color="red")
        ax_dist.axvline(0.5, color="black", ls="--", lw=2, label="Threshold")
        ax_dist.set_xlabel("P(positive)")
        ax_dist.set_ylabel("Count")
        ax_dist.set_title(f"{name}\nPrediction Distribution", fontweight="bold")
        ax_dist.legend()
        ax_dist.grid(alpha=0.3)
    else:
        ax_dist.text(0.5, 0.5, "N/A", ha="center", va="center", fontsize=14)
        ax_dist.set_title(f"{name}\nPrediction Distribution", fontweight="bold")


def generate_comparison_chart(all_results, output_path):
    """Generate a side-by-side comparison bar chart for all models."""
    if not all_results:
        return
    fig, axes = plt.subplots(2, 2, figsize=(16, 12))

    names = [r["name"] for r in all_results]
    accs = [r["accuracy"] for r in all_results]
    f1s = [r["f1_macro"] for r in all_results]
    aucs = [r["roc_auc"] for r in all_results]
    precs = [r["precision"] for r in all_results]

    palette = ["#3498db", "#e74c3c", "#2ecc71", "#f39c12", "#9b59b6"][:len(names)]

    def _barplot(ax, vals, ylabel, title):
        bs = ax.bar(names, vals, color=palette, edgecolor="black", alpha=0.85)
        ax.set_ylabel(ylabel)
        ax.set_title(title, fontweight="bold", fontsize=14)
        ax.set_ylim(0, 1.15)
        ax.grid(axis="y", alpha=0.3)
        for b in bs:
            ax.text(b.get_x() + b.get_width()/2, b.get_height() + 0.02,
                    f"{b.get_height()*100:.2f}%", ha="center", fontweight="bold")

    _barplot(axes[0, 0], accs, "Accuracy", "Test Accuracy")
    _barplot(axes[0, 1], f1s, "F1 (macro)", "Test F1 Score (macro)")
    _barplot(axes[1, 0], aucs, "ROC-AUC", "Test ROC-AUC")
    _barplot(axes[1, 1], precs, "Precision", "Test Precision (macro)")

    plt.tight_layout()
    plt.savefig(output_path, dpi=300, bbox_inches="tight")
    plt.close()
    print(f"   ✓ Comparison chart → {output_path}")


def generate_normalised_cm(all_results, output_path):
    """Normalised (percentage) confusion matrices side by side."""
    n = len(all_results)
    if n == 0:
        return
    fig, axes = plt.subplots(1, n, figsize=(7 * n, 5))
    if n == 1:
        axes = [axes]
    for ax, r in zip(axes, all_results):
        cm = r["confusion_matrix"].astype(float)
        cm_norm = cm / cm.sum(axis=1, keepdims=True)
        sns.heatmap(cm_norm, annot=True, fmt=".2%", cmap="Greens", cbar=True,
                    xticklabels=[f"Pred {c}" for c in r["classes"]],
                    yticklabels=[f"Actual {c}" for c in r["classes"]], ax=ax)
        ax.set_title(f"{r['name']}\nNormalised Confusion Matrix", fontweight="bold")
    plt.tight_layout()
    plt.savefig(output_path, dpi=300, bbox_inches="tight")
    plt.close()
    print(f"   ✓ Normalised CM  → {output_path}")


# ── Main evaluation driver ───────────────────────────────────────────────────

def evaluate_dataset(dataset_name: str):
    """Full evaluation for one dataset: load models, compute metrics, save graphs."""
    print(f"\n{'='*70}")
    print(f"📊  EVALUATING: {dataset_name}")
    print(f"{'='*70}")

    train_df, test_df, features, meta = _load_data(dataset_name)

    X_test = test_df[features]
    y_test = test_df["label"]
    X_train = train_df[features]
    y_train = train_df["label"]

    print(f"   Test samples : {len(X_test):,}")
    print(f"   Train samples: {len(X_train):,}")
    print(f"   Features     : {len(features)}")
    print(f"   Classes      : {sorted(y_test.unique())}")

    all_results = []
    out_dir = EVAL_OUTPUT / dataset_name
    out_dir.mkdir(parents=True, exist_ok=True)

    # ── XGBoost ──────────────────────────────────────────────────────────
    xgb_model = _load_xgb_model(dataset_name)
    if xgb_model is not None:
        print("\n   🔹 Evaluating XGBoost...")
        res = evaluate_model("XGBoost", xgb_model, X_test, y_test)

        # Overfitting: also evaluate on train
        train_res = evaluate_model("XGBoost (train)", xgb_model, X_train, y_train)
        res["train_accuracy"] = train_res["accuracy"]
        res["train_f1_macro"] = train_res["f1_macro"]
        res["overfit_gap_acc"] = train_res["accuracy"] - res["accuracy"]
        res["overfit_gap_f1"] = train_res["f1_macro"] - res["f1_macro"]

        all_results.append(res)
        print(f"      Accuracy : {res['accuracy']*100:.2f}%")
        print(f"      F1 macro : {res['f1_macro']:.4f}")
        print(f"      ROC-AUC  : {res['roc_auc']:.4f}")
        print(f"      Overfit  : Acc gap={res['overfit_gap_acc']*100:.2f}%  F1 gap={res['overfit_gap_f1']:.4f}")
    else:
        print("   ⚠️  XGBoost model not found — skipping")

    # ── CNN-LSTM ─────────────────────────────────────────────────────────
    cnn_model = _load_cnn_lstm_model(dataset_name, len(features))
    if cnn_model is not None:
        print("\n   🔹 Evaluating CNN-LSTM...")
        res = evaluate_model("CNN-LSTM", cnn_model, X_test, y_test)

        train_res = evaluate_model("CNN-LSTM (train)", cnn_model, X_train, y_train)
        res["train_accuracy"] = train_res["accuracy"]
        res["train_f1_macro"] = train_res["f1_macro"]
        res["overfit_gap_acc"] = train_res["accuracy"] - res["accuracy"]
        res["overfit_gap_f1"] = train_res["f1_macro"] - res["f1_macro"]

        all_results.append(res)
        print(f"      Accuracy : {res['accuracy']*100:.2f}%")
        print(f"      F1 macro : {res['f1_macro']:.4f}")
        print(f"      ROC-AUC  : {res['roc_auc']:.4f}")
        print(f"      Overfit  : Acc gap={res['overfit_gap_acc']*100:.2f}%  F1 gap={res['overfit_gap_f1']:.4f}")
    else:
        print("   ⚠️  CNN-LSTM model not found — skipping")

    if not all_results:
        print("   ❌ No models found to evaluate.")
        return

    # ── Per-model detail figure (rows of 4 plots each) ───────────────────
    n_models = len(all_results)
    fig, axes = plt.subplots(n_models, 4, figsize=(22, 5.5 * n_models))
    if n_models == 1:
        axes = axes.reshape(1, -1)

    for idx, res in enumerate(all_results):
        _plot_single_model(axes[idx, 0], axes[idx, 1], axes[idx, 2], axes[idx, 3], res, y_test)

    plt.tight_layout()
    detail_path = out_dir / "All_Models_Evaluation.png"
    plt.savefig(detail_path, dpi=300, bbox_inches="tight")
    plt.close()
    print(f"\n   ✓ Detail figure  → {detail_path}")

    # ── Comparison chart ─────────────────────────────────────────────────
    generate_comparison_chart(all_results, out_dir / "Models_Comparison.png")

    # ── Normalised confusion matrices ────────────────────────────────────
    generate_normalised_cm(all_results, out_dir / "Normalised_Confusion_Matrices.png")

    # ── Overfitting analysis chart ───────────────────────────────────────
    fig, ax = plt.subplots(figsize=(8, 5))
    ov_names = [r["name"] for r in all_results]
    ov_gaps = [r.get("overfit_gap_acc", 0) for r in all_results]
    ov_colors = ["green" if g < 0.02 else "orange" if g < 0.05 else "red" for g in ov_gaps]
    bars = ax.bar(ov_names, ov_gaps, color=ov_colors, edgecolor="black", alpha=0.8)
    ax.axhline(0.05, color="red", ls="--", alpha=0.5, label="High overfit")
    ax.axhline(0.02, color="orange", ls="--", alpha=0.5, label="Minor overfit")
    ax.set_ylabel("Train − Test Accuracy Gap")
    ax.set_title("Overfitting Analysis (lower is better)", fontweight="bold")
    ax.legend()
    ax.grid(axis="y", alpha=0.3)
    for b in bars:
        ax.text(b.get_x() + b.get_width()/2, b.get_height() + 0.003,
                f"{b.get_height()*100:.2f}%", ha="center", fontweight="bold")
    plt.tight_layout()
    ov_path = out_dir / "Overfitting_Analysis.png"
    plt.savefig(ov_path, dpi=300, bbox_inches="tight")
    plt.close()
    print(f"   ✓ Overfit chart  → {ov_path}")

    # ── Save JSON metrics ────────────────────────────────────────────────
    json_results = {}
    for r in all_results:
        json_results[r["name"]] = {
            "accuracy": float(r["accuracy"]),
            "precision_macro": float(r["precision"]),
            "recall_macro": float(r["recall"]),
            "f1_macro": float(r["f1_macro"]),
            "f1_weighted": float(r["f1_weighted"]),
            "roc_auc": float(r["roc_auc"]),
            "per_class_precision": r["per_class_precision"],
            "per_class_recall": r["per_class_recall"],
            "per_class_f1": r["per_class_f1"],
            "confusion_matrix": r["confusion_matrix"].tolist(),
            "train_accuracy": float(r.get("train_accuracy", 0)),
            "train_f1_macro": float(r.get("train_f1_macro", 0)),
            "overfit_gap_acc": float(r.get("overfit_gap_acc", 0)),
            "overfit_gap_f1": float(r.get("overfit_gap_f1", 0)),
        }

    report_path = out_dir / "evaluation_metrics.json"
    with open(report_path, "w") as f:
        json.dump(json_results, f, indent=2)
    print(f"   ✓ Metrics JSON   → {report_path}")

    # ── Print summary table ──────────────────────────────────────────────
    print(f"\n   {'Model':<12} {'Acc':>8} {'F1':>8} {'AUC':>8} {'Gap':>8}")
    print(f"   {'-'*12} {'-'*8} {'-'*8} {'-'*8} {'-'*8}")
    for r in all_results:
        gap = r.get("overfit_gap_acc", 0)
        print(f"   {r['name']:<12} {r['accuracy']*100:>7.2f}% {r['f1_macro']:>8.4f} "
              f"{r['roc_auc']:>8.4f} {gap*100:>7.2f}%")

    best = max(all_results, key=lambda r: r["f1_macro"])
    print(f"\n   🏆 Best model: {best['name']} (F1={best['f1_macro']:.4f})")

    print(f"\n{'='*70}")
    print(f"✅  Evaluation complete for {dataset_name}!")
    print(f"    All outputs saved to: {out_dir}")
    print(f"{'='*70}\n")


# ── CLI ──────────────────────────────────────────────────────────────────────

def main():
    parser = argparse.ArgumentParser(description="Aegis IDS — Post-Training Evaluation Graphs")
    parser.add_argument("--dataset", type=str, help="Dataset name (folder in processed/)")
    parser.add_argument("--all", action="store_true", help="Evaluate all datasets")
    args = parser.parse_args()

    if args.all:
        datasets = [d.name for d in PROCESSED_DIR.iterdir() if d.is_dir()]
        print(f"📂 Found {len(datasets)} processed datasets: {', '.join(datasets)}")
    elif args.dataset:
        datasets = [args.dataset]
    else:
        print("❌ Specify --dataset <name> or --all")
        return

    for ds in datasets:
        try:
            evaluate_dataset(ds)
        except Exception as e:
            print(f"❌ Error evaluating {ds}: {e}")
            import traceback
            traceback.print_exc()


if __name__ == "__main__":
    main()
