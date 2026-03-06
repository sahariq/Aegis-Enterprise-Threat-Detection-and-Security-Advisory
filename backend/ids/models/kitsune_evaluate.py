#!/usr/bin/env python3
"""
Kitsune Model Evaluation - Comprehensive Analysis with Visualizations

Generates:
  - Confusion matrices (Stage 1 & Stage 2)
  - ROC curves (binary and multi-class)
  - Precision-Recall curves
  - Feature importance plots
  - Training/validation learning curves
  - Data leakage checks
  - Cross-validation analysis

Output: artifacts/Kitsune/evaluation/
"""

import sys
import json
import warnings
from pathlib import Path

import numpy as np
import pandas as pd
import joblib
import matplotlib.pyplot as plt
import seaborn as sns
from scipy import stats

from sklearn.model_selection import train_test_split, cross_val_score, StratifiedKFold
from sklearn.preprocessing import LabelEncoder, label_binarize
from sklearn.metrics import (
    accuracy_score, precision_score, recall_score, f1_score,
    confusion_matrix, classification_report, cohen_kappa_score,
    matthews_corrcoef, roc_auc_score, roc_curve, auc,
    precision_recall_curve, average_precision_score
)

from rich.console import Console
from rich.table import Table
from rich.panel import Panel

warnings.filterwarnings('ignore')


# Define a simple container for model components (matches training script)
class StackedModelContainer:
    """Container for stacked model components."""
    def __init__(self):
        self.stage1_model = None
        self.stage2_model = None
        self.scaler = None
        self.label_encoder = None
plt.style.use('seaborn-v0_8-whitegrid')

console = Console()

# Paths
PROJECT_ROOT = Path(__file__).parent.parent.parent.parent
DATASETS_PROCESSED = PROJECT_ROOT / "datasets" / "processed" / "Kitsune"
ARTIFACTS_DIR = PROJECT_ROOT / "artifacts" / "Kitsune"
EVAL_DIR = ARTIFACTS_DIR / "evaluation"

# Feature names
FEATURE_NAMES = [f'feature_{i}' for i in range(115)]

CONFIG = {
    'test_size': 0.2,
    'random_state': 42,
    'cv_folds': 5,
}


def load_model_and_data():
    """Load the trained stacked model and test data."""
    console.print("\n[bold]Loading model and data...[/bold]")
    
    # Load individual model components (avoids pickle class issues)
    stage1_path = ARTIFACTS_DIR / "stage1_binary.joblib"
    stage2_path = ARTIFACTS_DIR / "stage2_attack.joblib"
    scaler_artifacts = ARTIFACTS_DIR / "scaler.joblib"
    encoder_path = ARTIFACTS_DIR / "label_encoder.joblib"
    
    if not all(p.exists() for p in [stage1_path, stage2_path, encoder_path]):
        console.print("[red]❌ Model components not found! Run training first.[/red]")
        sys.exit(1)
    
    # Build model container
    stacked_model = StackedModelContainer()
    stacked_model.stage1_model = joblib.load(stage1_path)
    stacked_model.stage2_model = joblib.load(stage2_path)
    stacked_model.scaler = joblib.load(scaler_artifacts)
    stacked_model.label_encoder = joblib.load(encoder_path)
    
    # Load datasets
    binary_df = pd.read_parquet(DATASETS_PROCESSED / "binary_dataset.parquet")
    attack_df = pd.read_parquet(DATASETS_PROCESSED / "attack_dataset.parquet")
    scaler = joblib.load(DATASETS_PROCESSED / "scaler.joblib")
    
    console.print(f"[green]  ✓ Stage 1 model loaded[/green]")
    console.print(f"[green]  ✓ Stage 2 model loaded[/green]")
    console.print(f"[green]  ✓ Binary dataset: {len(binary_df):,} samples[/green]")
    console.print(f"[green]  ✓ Attack dataset: {len(attack_df):,} samples[/green]")
    
    return stacked_model, binary_df, attack_df, scaler


def check_data_leakage(binary_df, attack_df):
    """Check for potential data leakage issues."""
    console.print("\n[bold]Checking for Data Leakage...[/bold]")
    
    issues = []
    
    # 1. Check for duplicate rows in training data
    binary_features = binary_df[FEATURE_NAMES]
    n_duplicate_binary = binary_features.duplicated().sum()
    pct_dup_binary = n_duplicate_binary / len(binary_df) * 100
    
    attack_features = attack_df[FEATURE_NAMES]
    n_duplicate_attack = attack_features.duplicated().sum()
    pct_dup_attack = n_duplicate_attack / len(attack_df) * 100
    
    console.print(f"  Binary dataset duplicates: {n_duplicate_binary:,} ({pct_dup_binary:.2f}%)")
    console.print(f"  Attack dataset duplicates: {n_duplicate_attack:,} ({pct_dup_attack:.2f}%)")
    
    if pct_dup_binary > 5:
        issues.append(f"High duplicate rate in binary dataset: {pct_dup_binary:.1f}%")
    if pct_dup_attack > 5:
        issues.append(f"High duplicate rate in attack dataset: {pct_dup_attack:.1f}%")
    
    # 2. Check feature variance - low variance features might be leaking
    low_var_features = []
    for feat in FEATURE_NAMES:
        if attack_df[feat].std() < 0.001:
            low_var_features.append(feat)
    
    if low_var_features:
        console.print(f"  [yellow]Low variance features in attack data: {len(low_var_features)}[/yellow]")
        issues.append(f"{len(low_var_features)} features have very low variance")
    
    # 3. Check class separability - are classes trivially separable?
    console.print("\n  [cyan]Checking class separability (ANOVA F-scores)...[/cyan]")
    
    from sklearn.feature_selection import f_classif
    
    X_attack = attack_df[FEATURE_NAMES].values
    y_attack = attack_df['attack_type'].values
    
    f_scores, p_values = f_classif(X_attack, y_attack)
    
    # Features with extremely high F-scores indicate easy separation
    highly_discriminative = np.sum(f_scores > 1000)
    console.print(f"    Features with F-score > 1000: {highly_discriminative}")
    
    if highly_discriminative > 20:
        console.print(f"    [yellow]⚠ Many highly discriminative features - attacks may be trivially separable[/yellow]")
    
    # Show top 10 discriminative features
    top_indices = np.argsort(f_scores)[::-1][:10]
    console.print(f"\n    Top 10 discriminative features for attack classification:")
    for i, idx in enumerate(top_indices):
        console.print(f"      {i+1}. {FEATURE_NAMES[idx]}: F={f_scores[idx]:.2f}, p={p_values[idx]:.2e}")
    
    if issues:
        console.print(f"\n  [yellow]⚠ Potential issues found:[/yellow]")
        for issue in issues:
            console.print(f"    - {issue}")
    else:
        console.print(f"\n  [green]✓ No obvious data leakage detected[/green]")
    
    return {
        'duplicate_rate_binary': pct_dup_binary,
        'duplicate_rate_attack': pct_dup_attack,
        'low_variance_features': len(low_var_features),
        'highly_discriminative_features': int(highly_discriminative),
        'issues': issues,
    }


def plot_confusion_matrix(y_true, y_pred, labels, title, save_path):
    """Plot and save confusion matrix."""
    cm = confusion_matrix(y_true, y_pred)
    
    plt.figure(figsize=(8, 6))
    sns.heatmap(cm, annot=True, fmt='d', cmap='Blues',
                xticklabels=labels, yticklabels=labels)
    plt.xlabel('Predicted')
    plt.ylabel('Actual')
    plt.title(title)
    plt.tight_layout()
    plt.savefig(save_path, dpi=150, bbox_inches='tight')
    plt.close()
    
    return cm


def plot_normalized_confusion_matrix(y_true, y_pred, labels, title, save_path):
    """Plot normalized confusion matrix (percentages)."""
    cm = confusion_matrix(y_true, y_pred, normalize='true')
    
    plt.figure(figsize=(8, 6))
    sns.heatmap(cm, annot=True, fmt='.2%', cmap='Blues',
                xticklabels=labels, yticklabels=labels)
    plt.xlabel('Predicted')
    plt.ylabel('Actual')
    plt.title(title)
    plt.tight_layout()
    plt.savefig(save_path, dpi=150, bbox_inches='tight')
    plt.close()
    
    return cm


def plot_roc_curve_binary(y_true, y_proba, save_path):
    """Plot ROC curve for binary classification."""
    fpr, tpr, thresholds = roc_curve(y_true, y_proba)
    roc_auc = auc(fpr, tpr)
    
    plt.figure(figsize=(8, 6))
    plt.plot(fpr, tpr, color='darkorange', lw=2, label=f'ROC curve (AUC = {roc_auc:.4f})')
    plt.plot([0, 1], [0, 1], color='navy', lw=2, linestyle='--', label='Random')
    plt.xlim([0.0, 1.0])
    plt.ylim([0.0, 1.05])
    plt.xlabel('False Positive Rate')
    plt.ylabel('True Positive Rate')
    plt.title('ROC Curve - Binary Classification (Stage 1)')
    plt.legend(loc='lower right')
    plt.tight_layout()
    plt.savefig(save_path, dpi=150, bbox_inches='tight')
    plt.close()
    
    return roc_auc


def plot_roc_curve_multiclass(y_true, y_proba, classes, save_path):
    """Plot ROC curves for multi-class classification (one-vs-rest)."""
    n_classes = len(classes)
    y_bin = label_binarize(y_true, classes=range(n_classes))
    
    plt.figure(figsize=(10, 8))
    colors = plt.cm.get_cmap('tab10')(np.linspace(0, 1, n_classes))
    
    for i, (cls, color) in enumerate(zip(classes, colors)):
        fpr, tpr, _ = roc_curve(y_bin[:, i], y_proba[:, i])
        roc_auc = auc(fpr, tpr)
        plt.plot(fpr, tpr, color=color, lw=2, label=f'{cls} (AUC = {roc_auc:.4f})')
    
    plt.plot([0, 1], [0, 1], 'k--', lw=2, label='Random')
    plt.xlim([0.0, 1.0])
    plt.ylim([0.0, 1.05])
    plt.xlabel('False Positive Rate')
    plt.ylabel('True Positive Rate')
    plt.title('ROC Curves - Multi-class Classification (Stage 2)')
    plt.legend(loc='lower right')
    plt.tight_layout()
    plt.savefig(save_path, dpi=150, bbox_inches='tight')
    plt.close()


def plot_precision_recall_curve(y_true, y_proba, save_path):
    """Plot Precision-Recall curve for binary classification."""
    precision, recall, thresholds = precision_recall_curve(y_true, y_proba)
    ap = average_precision_score(y_true, y_proba)
    
    plt.figure(figsize=(8, 6))
    plt.plot(recall, precision, color='darkorange', lw=2, label=f'PR curve (AP = {ap:.4f})')
    plt.axhline(y=y_true.mean(), color='navy', linestyle='--', label=f'Baseline ({y_true.mean():.2f})')
    plt.xlim([0.0, 1.0])
    plt.ylim([0.0, 1.05])
    plt.xlabel('Recall')
    plt.ylabel('Precision')
    plt.title('Precision-Recall Curve - Binary Classification (Stage 1)')
    plt.legend(loc='lower left')
    plt.tight_layout()
    plt.savefig(save_path, dpi=150, bbox_inches='tight')
    plt.close()
    
    return ap


def plot_feature_importance(model, feature_names, title, save_path, top_n=30):
    """Plot feature importance from tree-based model."""
    if hasattr(model, 'feature_importances_'):
        importances = model.feature_importances_
    else:
        console.print(f"  [yellow]Model doesn't have feature_importances_[/yellow]")
        return None
    
    # Sort and get top N
    indices = np.argsort(importances)[::-1][:top_n]
    top_features = [feature_names[i] for i in indices]
    top_importances = importances[indices]
    
    plt.figure(figsize=(10, 8))
    plt.barh(range(len(top_features)), top_importances[::-1], color='steelblue')
    plt.yticks(range(len(top_features)), top_features[::-1])
    plt.xlabel('Importance')
    plt.title(title)
    plt.tight_layout()
    plt.savefig(save_path, dpi=150, bbox_inches='tight')
    plt.close()
    
    return dict(zip(top_features, top_importances.tolist()))


def plot_cross_validation_scores(model, X, y, cv_folds, title, save_path):
    """Plot cross-validation scores."""
    cv = StratifiedKFold(n_splits=cv_folds, shuffle=True, random_state=42)
    scores = cross_val_score(model, X, y, cv=cv, scoring='accuracy')
    
    plt.figure(figsize=(8, 5))
    plt.bar(range(1, cv_folds + 1), scores, color='steelblue', alpha=0.7)
    plt.axhline(y=scores.mean(), color='red', linestyle='--', label=f'Mean: {scores.mean():.4f}')
    plt.fill_between([0.5, cv_folds + 0.5], 
                     scores.mean() - scores.std(), 
                     scores.mean() + scores.std(), 
                     color='red', alpha=0.2, label=f'±1 Std: {scores.std():.4f}')
    plt.xlabel('Fold')
    plt.ylabel('Accuracy')
    plt.title(title)
    plt.legend()
    plt.ylim([0.8, 1.0])
    plt.tight_layout()
    plt.savefig(save_path, dpi=150, bbox_inches='tight')
    plt.close()
    
    return {'mean': float(scores.mean()), 'std': float(scores.std()), 'scores': scores.tolist()}


def plot_class_distribution(df, label_col, title, save_path):
    """Plot class distribution."""
    counts = df[label_col].value_counts()
    
    plt.figure(figsize=(8, 5))
    counts.plot(kind='bar', color='steelblue', alpha=0.7)
    plt.xlabel('Class')
    plt.ylabel('Count')
    plt.title(title)
    plt.xticks(rotation=45, ha='right')
    
    # Add count labels on bars
    for i, v in enumerate(counts):
        plt.text(i, v + 100, f'{v:,}', ha='center', fontsize=9)
    
    plt.tight_layout()
    plt.savefig(save_path, dpi=150, bbox_inches='tight')
    plt.close()


def evaluate_stage1(stacked_model, binary_df):
    """Comprehensive evaluation of Stage 1 (Binary Classification)."""
    console.print("\n" + "="*70)
    console.print("[bold blue]📊 STAGE 1 EVALUATION: Binary Classification[/bold blue]")
    console.print("="*70)
    
    stage1_dir = EVAL_DIR / "stage1_binary"
    stage1_dir.mkdir(parents=True, exist_ok=True)
    
    # Prepare data
    X = binary_df[FEATURE_NAMES].values
    y = binary_df['is_malicious'].values
    
    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=CONFIG['test_size'], 
        random_state=CONFIG['random_state'], stratify=y
    )
    
    model = stacked_model.stage1_model
    
    # Predictions
    y_pred = model.predict(X_test)
    y_proba = model.predict_proba(X_test)[:, 1]
    
    # Metrics
    metrics = {
        'accuracy': accuracy_score(y_test, y_pred),
        'precision': precision_score(y_test, y_pred),
        'recall': recall_score(y_test, y_pred),
        'f1': f1_score(y_test, y_pred),
        'kappa': cohen_kappa_score(y_test, y_pred),
        'mcc': matthews_corrcoef(y_test, y_pred),
        'roc_auc': roc_auc_score(y_test, y_proba),
    }
    
    # Print metrics
    table = Table(title="Stage 1 Metrics")
    table.add_column("Metric", style="cyan")
    table.add_column("Value", style="green")
    for k, v in metrics.items():
        table.add_row(k.upper(), f"{v:.4f}")
    console.print(table)
    
    # Print classification report
    console.print("\n[bold]Classification Report:[/bold]")
    print(classification_report(y_test, y_pred, target_names=['Benign', 'Malicious']))
    
    # Generate plots
    console.print("\n[bold]Generating visualizations...[/bold]")
    
    # Confusion matrix
    cm = plot_confusion_matrix(
        y_test, y_pred, ['Benign', 'Malicious'],
        'Confusion Matrix - Stage 1 (Binary)',
        stage1_dir / 'confusion_matrix.png'
    )
    console.print(f"  ✓ Confusion matrix saved")
    
    # Normalized confusion matrix
    plot_normalized_confusion_matrix(
        y_test, y_pred, ['Benign', 'Malicious'],
        'Normalized Confusion Matrix - Stage 1 (Binary)',
        stage1_dir / 'confusion_matrix_normalized.png'
    )
    console.print(f"  ✓ Normalized confusion matrix saved")
    
    # ROC curve
    roc_auc = plot_roc_curve_binary(y_test, y_proba, stage1_dir / 'roc_curve.png')
    console.print(f"  ✓ ROC curve saved (AUC: {roc_auc:.4f})")
    
    # Precision-Recall curve
    ap = plot_precision_recall_curve(y_test, y_proba, stage1_dir / 'precision_recall_curve.png')
    console.print(f"  ✓ Precision-Recall curve saved (AP: {ap:.4f})")
    
    # Feature importance
    importance = plot_feature_importance(
        model, FEATURE_NAMES,
        'Feature Importance - Stage 1 (Top 30)',
        stage1_dir / 'feature_importance.png'
    )
    if importance:
        console.print(f"  ✓ Feature importance saved")
    
    # Cross-validation
    console.print("\n[bold]Running cross-validation...[/bold]")
    cv_results = plot_cross_validation_scores(
        model, X, y, CONFIG['cv_folds'],
        f'{CONFIG["cv_folds"]}-Fold Cross-Validation - Stage 1',
        stage1_dir / 'cross_validation.png'
    )
    console.print(f"  ✓ CV Accuracy: {cv_results['mean']:.4f} ± {cv_results['std']:.4f}")
    
    # Class distribution
    plot_class_distribution(
        binary_df, 'is_malicious',
        'Class Distribution - Binary Dataset',
        stage1_dir / 'class_distribution.png'
    )
    console.print(f"  ✓ Class distribution saved")
    
    # Save metrics
    results = {
        'metrics': metrics,
        'confusion_matrix': cm.tolist(),
        'cv_results': cv_results,
        'feature_importance': importance,
    }
    
    with open(stage1_dir / 'evaluation_results.json', 'w') as f:
        json.dump(results, f, indent=2)
    
    console.print(f"\n[green]✓ Stage 1 evaluation complete: {stage1_dir}[/green]")
    
    return results


def evaluate_stage2(stacked_model, attack_df):
    """Comprehensive evaluation of Stage 2 (Attack Classification)."""
    console.print("\n" + "="*70)
    console.print("[bold blue]📊 STAGE 2 EVALUATION: Attack Classification[/bold blue]")
    console.print("="*70)
    
    stage2_dir = EVAL_DIR / "stage2_attack"
    stage2_dir.mkdir(parents=True, exist_ok=True)
    
    # Prepare data
    X = attack_df[FEATURE_NAMES].values
    y_raw = attack_df['attack_type'].values
    
    label_encoder = stacked_model.label_encoder
    y = label_encoder.transform(y_raw)
    classes = list(label_encoder.classes_)
    
    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=CONFIG['test_size'],
        random_state=CONFIG['random_state'], stratify=y
    )
    
    model = stacked_model.stage2_model
    
    # Predictions
    y_pred = model.predict(X_test)
    y_proba = model.predict_proba(X_test)
    
    # Metrics
    metrics = {
        'accuracy': accuracy_score(y_test, y_pred),
        'precision_weighted': precision_score(y_test, y_pred, average='weighted'),
        'recall_weighted': recall_score(y_test, y_pred, average='weighted'),
        'f1_weighted': f1_score(y_test, y_pred, average='weighted'),
        'kappa': cohen_kappa_score(y_test, y_pred),
        'mcc': matthews_corrcoef(y_test, y_pred),
    }
    
    # Print metrics
    table = Table(title="Stage 2 Metrics")
    table.add_column("Metric", style="cyan")
    table.add_column("Value", style="green")
    for k, v in metrics.items():
        table.add_row(k.upper(), f"{v:.4f}")
    console.print(table)
    
    # Print classification report
    console.print("\n[bold]Classification Report:[/bold]")
    print(classification_report(y_test, y_pred, target_names=classes))
    
    # Generate plots
    console.print("\n[bold]Generating visualizations...[/bold]")
    
    # Confusion matrix
    cm = plot_confusion_matrix(
        y_test, y_pred, classes,
        'Confusion Matrix - Stage 2 (Attack)',
        stage2_dir / 'confusion_matrix.png'
    )
    console.print(f"  ✓ Confusion matrix saved")
    
    # Normalized confusion matrix
    plot_normalized_confusion_matrix(
        y_test, y_pred, classes,
        'Normalized Confusion Matrix - Stage 2 (Attack)',
        stage2_dir / 'confusion_matrix_normalized.png'
    )
    console.print(f"  ✓ Normalized confusion matrix saved")
    
    # ROC curves (multi-class)
    plot_roc_curve_multiclass(y_test, y_proba, classes, stage2_dir / 'roc_curves.png')
    console.print(f"  ✓ ROC curves saved")
    
    # Feature importance
    importance = plot_feature_importance(
        model, FEATURE_NAMES,
        'Feature Importance - Stage 2 (Top 30)',
        stage2_dir / 'feature_importance.png'
    )
    if importance:
        console.print(f"  ✓ Feature importance saved")
    
    # Cross-validation
    console.print("\n[bold]Running cross-validation...[/bold]")
    cv_results = plot_cross_validation_scores(
        model, X, y, CONFIG['cv_folds'],
        f'{CONFIG["cv_folds"]}-Fold Cross-Validation - Stage 2',
        stage2_dir / 'cross_validation.png'
    )
    console.print(f"  ✓ CV Accuracy: {cv_results['mean']:.4f} ± {cv_results['std']:.4f}")
    
    # Class distribution
    plot_class_distribution(
        attack_df, 'attack_type',
        'Class Distribution - Attack Dataset',
        stage2_dir / 'class_distribution.png'
    )
    console.print(f"  ✓ Class distribution saved")
    
    # Save metrics
    results = {
        'metrics': metrics,
        'confusion_matrix': cm.tolist(),
        'cv_results': cv_results,
        'feature_importance': importance,
        'classes': classes,
    }
    
    with open(stage2_dir / 'evaluation_results.json', 'w') as f:
        json.dump(results, f, indent=2)
    
    console.print(f"\n[green]✓ Stage 2 evaluation complete: {stage2_dir}[/green]")
    
    # Check if 100% is suspicious
    if metrics['accuracy'] == 1.0:
        console.print("\n[yellow]⚠ WARNING: 100% accuracy detected![/yellow]")
        console.print("[yellow]  This may indicate:[/yellow]")
        console.print("[yellow]    1. Attack types are trivially separable in feature space[/yellow]")
        console.print("[yellow]    2. Potential data leakage[/yellow]")
        console.print("[yellow]    3. Overfitting (check cross-validation)[/yellow]")
        
        if cv_results['mean'] < 0.99:
            console.print(f"[red]  ⚠ CV accuracy ({cv_results['mean']:.4f}) differs from test accuracy![/red]")
        elif cv_results['std'] < 0.01:
            console.print("[green]  ✓ CV results consistent - attacks likely genuinely separable[/green]")
    
    return results


def main():
    """Main evaluation pipeline."""
    console.print(Panel.fit(
        "[bold blue]🔬 KITSUNE MODEL EVALUATION[/bold blue]\n\n"
        "Comprehensive analysis with visualizations",
        border_style="blue"
    ))
    
    EVAL_DIR.mkdir(parents=True, exist_ok=True)
    
    # Load model and data
    stacked_model, binary_df, attack_df, scaler = load_model_and_data()
    
    # Check for data leakage
    leakage_report = check_data_leakage(binary_df, attack_df)
    
    # Evaluate Stage 1
    stage1_results = evaluate_stage1(stacked_model, binary_df)
    
    # Evaluate Stage 2
    stage2_results = evaluate_stage2(stacked_model, attack_df)
    
    # Summary
    console.print("\n" + "="*70)
    console.print(Panel.fit(
        f"[bold green]✅ Evaluation Complete![/bold green]\n\n"
        f"[bold]Outputs saved to:[/bold] {EVAL_DIR}\n\n"
        f"[bold]Stage 1 (Binary):[/bold]\n"
        f"  • Accuracy: {stage1_results['metrics']['accuracy']:.4f}\n"
        f"  • CV Accuracy: {stage1_results['cv_results']['mean']:.4f} ± {stage1_results['cv_results']['std']:.4f}\n\n"
        f"[bold]Stage 2 (Attack):[/bold]\n"
        f"  • Accuracy: {stage2_results['metrics']['accuracy']:.4f}\n"
        f"  • CV Accuracy: {stage2_results['cv_results']['mean']:.4f} ± {stage2_results['cv_results']['std']:.4f}\n\n"
        f"[bold]Files Generated:[/bold]\n"
        f"  • stage1_binary/: confusion matrices, ROC, PR curves, etc.\n"
        f"  • stage2_attack/: confusion matrices, ROC curves, etc.",
        border_style="green"
    ))
    
    # Save combined report
    combined_report = {
        'data_leakage_check': leakage_report,
        'stage1': stage1_results,
        'stage2': stage2_results,
    }
    
    with open(EVAL_DIR / 'full_evaluation_report.json', 'w') as f:
        json.dump(combined_report, f, indent=2, default=str)


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        console.print("\n[yellow]Evaluation interrupted[/yellow]")
        sys.exit(1)
    except Exception as e:
        console.print(f"\n[red]❌ Error: {e}[/red]")
        import traceback
        traceback.print_exc()
        sys.exit(1)
