#!/usr/bin/env python3
"""
Kitsune Full Training Pipeline - With Feature Selection & GridSearchCV

IMPLEMENTS ALL TECHNIQUES FROM REFERENCE NOTEBOOK:
=================================================
1. SelectKBest Feature Selection (k=50) - reduces 115 → 50 features
2. GridSearchCV Hyperparameter Tuning - with 5-fold cross-validation
3. Correlation Analysis - feature importance visualization
4. Multiple Model Comparison - RF, GB, SVC, LogReg, DecisionTree
5. Noise Augmentation - for robustness (YOUR extra feature)
6. Two-Stage Architecture - (YOUR extra feature)

FROM KITSUNE README:
===================
Stage 1 (Intrusion Detection): ALL features → Binary (Benign/Malicious)
Stage 2 (Attack Analyzer): SELECTED features → Multi-class (Attack type)

Prerequisites:
  Run preprocessing first: python backend/ids/models/kitsune_preprocess.py

Usage:
  python backend/ids/models/kitsune_train_full.py
"""

import sys
import json
import time
import warnings
from pathlib import Path
from datetime import datetime
from typing import Dict, Tuple, List

import numpy as np
import pandas as pd
import joblib
import matplotlib.pyplot as plt
import seaborn as sns

# Sklearn
from sklearn.model_selection import train_test_split, GridSearchCV
from sklearn.preprocessing import LabelEncoder
from sklearn.feature_selection import SelectKBest, f_classif
from sklearn.ensemble import RandomForestClassifier, GradientBoostingClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.tree import DecisionTreeClassifier
from sklearn.svm import SVC
from sklearn.neighbors import KNeighborsClassifier
from sklearn.metrics import (
    accuracy_score, precision_score, recall_score, f1_score,
    confusion_matrix, classification_report, cohen_kappa_score,
    matthews_corrcoef, roc_auc_score
)

# TensorFlow/Keras for Neural Network
try:
    import tensorflow as tf
    from tensorflow.keras.models import Sequential
    from tensorflow.keras.layers import Dense, Dropout, BatchNormalization
    from tensorflow.keras.optimizers import Adam
    from tensorflow.keras.utils import to_categorical
    from tensorflow.keras.callbacks import EarlyStopping
    HAS_KERAS = True
except ImportError:
    HAS_KERAS = False
    print("WARNING: TensorFlow/Keras not available. Neural Network will be skipped.")

# XGBoost for GPU acceleration
import xgboost as xgb

# Visualization
from rich.console import Console
from rich.table import Table
from rich.panel import Panel

# Import shared Kitsune model class
from kitsune_model import KitsuneStackedModel

warnings.filterwarnings('ignore')

# ============================================================================
# CONFIGURATION
# ============================================================================

console = Console()

# Paths
PROJECT_ROOT = Path(__file__).parent.parent.parent.parent
DATASETS_PROCESSED = PROJECT_ROOT / "datasets" / "processed" / "Kitsune"
ARTIFACTS_DIR = PROJECT_ROOT / "artifacts" / "Kitsune"
RESULTS_DIR = PROJECT_ROOT / "evaluation" / "results" / "kitsune"
LIVE_METRICS_FILE = ARTIFACTS_DIR / "live_training_metrics.json"
OVERFITTING_FILE = ARTIFACTS_DIR / "overfitting_analysis.json"

# Training configuration
CONFIG = {
    'test_size': 0.2,                  # 80/20 split
    'random_state': 42,
    'n_features': 115,                 # ALL 115 AfterImage features input
    'n_selected_features': 50,         # SelectKBest k=50 (from their code)
    'cv_folds': 5,                     # 5-fold CV (from their code)
    'use_gpu': True,
    # Feature selection
    'use_feature_selection': True,     # Enable SelectKBest
    # GridSearchCV
    'use_gridsearch': True,            # Enable hyperparameter tuning
    # Extra models (from their code)
    'use_knn': True,                   # KNeighborsClassifier
    'use_neural_network': True,        # Simple NN like theirs
    # Noise augmentation for robustness (THEY DON'T HAVE THIS - set False to match their approach)
    'noise_augmentation': False,       # DISABLED to match their methodology
    'noise_levels': [0.05],            # Only used if noise_augmentation=True
    'augmentation_copies': 1,
}

# Feature names (115 AfterImage features)
FEATURE_NAMES = [f'feature_{i}' for i in range(115)]


# ============================================================================
# LIVE METRICS TRACKING & OVERFITTING DETECTION
# ============================================================================

def initialize_live_metrics():
    """Initialize the live metrics file at the start of training."""
    ARTIFACTS_DIR.mkdir(parents=True, exist_ok=True)
    initial_data = {
        'training_started': datetime.now().isoformat(),
        'status': 'in_progress',
        'stage1_models': [],
        'stage2_models': [],
        'overfitting_analysis': {
            'stage1': [],
            'stage2': []
        }
    }
    with open(LIVE_METRICS_FILE, 'w') as f:
        json.dump(initial_data, f, indent=2)
    console.print(f"[cyan]  Live metrics file: {LIVE_METRICS_FILE}[/cyan]")


def update_live_metrics(stage: str, model_name: str, metrics: Dict, 
                        train_metrics: Dict = None, overfitting_data: Dict = None):
    """
    Update live metrics file after each model finishes training.
    Called immediately after each model completes.
    """
    try:
        with open(LIVE_METRICS_FILE, 'r') as f:
            data = json.load(f)
    except (FileNotFoundError, json.JSONDecodeError):
        data = {'stage1_models': [], 'stage2_models': [], 'overfitting_analysis': {'stage1': [], 'stage2': []}}
    
    # Build update entry
    entry = {
        'model': model_name,
        'timestamp': datetime.now().isoformat(),
        'test_metrics': {k: float(v) if isinstance(v, (float, np.floating)) else v 
                         for k, v in metrics.items() if k not in ['best_params', 'per_class']},
    }
    
    if train_metrics:
        entry['train_metrics'] = {k: float(v) if isinstance(v, (float, np.floating)) else v 
                                  for k, v in train_metrics.items() if k not in ['best_params', 'per_class']}
    
    if overfitting_data:
        entry['overfitting'] = overfitting_data
    
    # Append to appropriate stage
    stage_key = f'{stage}_models'
    if stage_key not in data:
        data[stage_key] = []
    data[stage_key].append(entry)
    
    # Update overfitting analysis
    if overfitting_data:
        if 'overfitting_analysis' not in data:
            data['overfitting_analysis'] = {'stage1': [], 'stage2': []}
        data['overfitting_analysis'][stage].append({
            'model': model_name,
            **overfitting_data
        })
    
    data['last_updated'] = datetime.now().isoformat()
    
    with open(LIVE_METRICS_FILE, 'w') as f:
        json.dump(data, f, indent=2, default=str)
    
    console.print(f"[dim]    ↳ Metrics saved to live_training_metrics.json[/dim]")


def calculate_overfitting(train_acc: float, test_acc: float, train_f1: float, test_f1: float) -> Dict:
    """
    Calculate overfitting metrics.
    
    Returns:
        - train_test_acc_gap: Difference between train and test accuracy
        - train_test_f1_gap: Difference between train and test F1
        - overfitting_severity: 'none', 'mild', 'moderate', 'severe'
    """
    acc_gap = train_acc - test_acc
    f1_gap = train_f1 - test_f1
    
    # Determine severity based on gaps
    max_gap = max(acc_gap, f1_gap)
    if max_gap < 0.01:
        severity = 'none'
    elif max_gap < 0.03:
        severity = 'mild'
    elif max_gap < 0.07:
        severity = 'moderate'
    else:
        severity = 'severe'
    
    return {
        'train_accuracy': float(train_acc),
        'test_accuracy': float(test_acc),
        'train_f1': float(train_f1),
        'test_f1': float(test_f1),
        'accuracy_gap': float(acc_gap),
        'f1_gap': float(f1_gap),
        'overfitting_severity': severity
    }


def save_overfitting_report(stage1_overfitting: List[Dict], stage2_overfitting: List[Dict]):
    """Save comprehensive overfitting analysis report."""
    report = {
        'generated_at': datetime.now().isoformat(),
        'summary': {
            'stage1': {
                'model_count': len(stage1_overfitting),
                'models_with_overfitting': len([m for m in stage1_overfitting if m.get('overfitting_severity', 'none') != 'none']),
                'worst_overfitting': max((m.get('accuracy_gap', 0) for m in stage1_overfitting), default=0)
            },
            'stage2': {
                'model_count': len(stage2_overfitting),
                'models_with_overfitting': len([m for m in stage2_overfitting if m.get('overfitting_severity', 'none') != 'none']),
                'worst_overfitting': max((m.get('accuracy_gap', 0) for m in stage2_overfitting), default=0)
            }
        },
        'stage1_details': stage1_overfitting,
        'stage2_details': stage2_overfitting
    }
    
    with open(OVERFITTING_FILE, 'w') as f:
        json.dump(report, f, indent=2)
    
    console.print(f"[green]  ✓ Overfitting analysis saved: {OVERFITTING_FILE}[/green]")


# ============================================================================
# VISUALIZATION / GRAPH GENERATION
# ============================================================================

def generate_confusion_matrix(y_true, y_pred, class_names: List[str], stage_name: str, 
                               output_dir: Path, model_name: str = "Best"):
    """
    Generate and save a confusion matrix heatmap.
    Saves: confusion_matrix_{stage}_{model}.png
    """
    cm = confusion_matrix(y_true, y_pred)
    
    # Normalize the confusion matrix
    cm_normalized = cm.astype('float') / cm.sum(axis=1)[:, np.newaxis]
    
    fig, axes = plt.subplots(1, 2, figsize=(16, 6))
    
    # Raw counts
    sns.heatmap(cm, annot=True, fmt='d', cmap='Blues', 
                xticklabels=class_names, yticklabels=class_names, ax=axes[0],
                annot_kws={"size": 12})
    axes[0].set_xlabel('Predicted', fontsize=12, fontweight='bold')
    axes[0].set_ylabel('Actual', fontsize=12, fontweight='bold')
    axes[0].set_title(f'{stage_name} - Confusion Matrix (Counts)\n{model_name}', 
                      fontsize=14, fontweight='bold')
    
    # Normalized (percentages)
    sns.heatmap(cm_normalized, annot=True, fmt='.2%', cmap='Greens', 
                xticklabels=class_names, yticklabels=class_names, ax=axes[1],
                annot_kws={"size": 12})
    axes[1].set_xlabel('Predicted', fontsize=12, fontweight='bold')
    axes[1].set_ylabel('Actual', fontsize=12, fontweight='bold')
    axes[1].set_title(f'{stage_name} - Confusion Matrix (Normalized)\n{model_name}', 
                      fontsize=14, fontweight='bold')
    
    plt.tight_layout()
    safe_name = stage_name.lower().replace(' ', '_')
    safe_model = model_name.lower().replace(' ', '_')
    output_path = output_dir / f"confusion_matrix_{safe_name}_{safe_model}.png"
    plt.savefig(output_path, dpi=150, bbox_inches='tight')
    plt.close()
    console.print(f"[green]  ✓ Saved: {output_path.name}[/green]")
    
    # Also save classification report
    report = classification_report(y_true, y_pred, target_names=class_names, output_dict=True)
    report_path = output_dir / f"classification_report_{safe_name}_{safe_model}.json"
    with open(report_path, 'w') as f:
        json.dump(report, f, indent=2)
    console.print(f"[green]  ✓ Saved: {report_path.name}[/green]")
    
    return cm


def generate_model_comparison_chart(metrics_list: List[Dict], stage_name: str, output_dir: Path):
    """
    Generate bar chart comparing all models on key metrics.
    Saves: model_comparison_{stage}.png
    """
    if not metrics_list:
        return
    
    models = [m['Model'] for m in metrics_list]
    accuracy = [m['Accuracy'] for m in metrics_list]
    f1 = [m['F1'] for m in metrics_list]
    mcc = [m.get('MCC', 0) for m in metrics_list]
    
    x = np.arange(len(models))
    width = 0.25
    
    fig, ax = plt.subplots(figsize=(14, 7))
    
    bars1 = ax.bar(x - width, accuracy, width, label='Accuracy', color='#2ecc71', edgecolor='black')
    bars2 = ax.bar(x, f1, width, label='F1 Score', color='#3498db', edgecolor='black')
    bars3 = ax.bar(x + width, mcc, width, label='MCC', color='#9b59b6', edgecolor='black')
    
    ax.set_xlabel('Model', fontsize=12, fontweight='bold')
    ax.set_ylabel('Score', fontsize=12, fontweight='bold')
    ax.set_title(f'{stage_name} - Model Comparison', fontsize=14, fontweight='bold')
    ax.set_xticks(x)
    ax.set_xticklabels(models, rotation=45, ha='right', fontsize=10)
    ax.legend(loc='lower right', fontsize=10)
    ax.set_ylim(0, 1.05)
    ax.grid(axis='y', alpha=0.3)
    
    # Add value labels on bars
    for bars in [bars1, bars2, bars3]:
        for bar in bars:
            height = bar.get_height()
            ax.annotate(f'{height:.3f}',
                        xy=(bar.get_x() + bar.get_width() / 2, height),
                        xytext=(0, 3), textcoords="offset points",
                        ha='center', va='bottom', fontsize=8, rotation=90)
    
    plt.tight_layout()
    output_path = output_dir / f"model_comparison_{stage_name.lower().replace(' ', '_')}.png"
    plt.savefig(output_path, dpi=150, bbox_inches='tight')
    plt.close()
    console.print(f"[green]  ✓ Saved: {output_path.name}[/green]")


def generate_overfitting_chart(overfitting_data: List[Dict], stage_name: str, output_dir: Path):
    """
    Generate grouped bar chart showing Train vs Test accuracy for overfitting analysis.
    Saves: overfitting_{stage}.png
    """
    if not overfitting_data:
        return
    
    models = [m['model'] for m in overfitting_data]
    train_acc = [m['train_accuracy'] for m in overfitting_data]
    test_acc = [m['test_accuracy'] for m in overfitting_data]
    gaps = [m['accuracy_gap'] for m in overfitting_data]
    
    x = np.arange(len(models))
    width = 0.35
    
    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(16, 6))
    
    # Left plot: Train vs Test Accuracy
    bars1 = ax1.bar(x - width/2, train_acc, width, label='Train Accuracy', color='#e74c3c', edgecolor='black')
    bars2 = ax1.bar(x + width/2, test_acc, width, label='Test Accuracy', color='#27ae60', edgecolor='black')
    
    ax1.set_xlabel('Model', fontsize=12, fontweight='bold')
    ax1.set_ylabel('Accuracy', fontsize=12, fontweight='bold')
    ax1.set_title(f'{stage_name} - Train vs Test Accuracy', fontsize=14, fontweight='bold')
    ax1.set_xticks(x)
    ax1.set_xticklabels(models, rotation=45, ha='right', fontsize=10)
    ax1.legend(loc='lower right', fontsize=10)
    ax1.set_ylim(0.85, 1.01)
    ax1.grid(axis='y', alpha=0.3)
    
    # Add value labels
    for bars in [bars1, bars2]:
        for bar in bars:
            height = bar.get_height()
            ax1.annotate(f'{height:.4f}',
                         xy=(bar.get_x() + bar.get_width() / 2, height),
                         xytext=(0, 3), textcoords="offset points",
                         ha='center', va='bottom', fontsize=8, rotation=90)
    
    # Right plot: Overfitting Gap
    colors = ['#27ae60' if g < 0.01 else '#f39c12' if g < 0.03 else '#e74c3c' for g in gaps]
    bars3 = ax2.bar(x, gaps, 0.6, color=colors, edgecolor='black')
    
    ax2.axhline(y=0.01, color='#f39c12', linestyle='--', linewidth=2, label='Mild threshold (1%)')
    ax2.axhline(y=0.03, color='#e74c3c', linestyle='--', linewidth=2, label='Moderate threshold (3%)')
    ax2.axhline(y=0, color='black', linestyle='-', linewidth=1)
    
    ax2.set_xlabel('Model', fontsize=12, fontweight='bold')
    ax2.set_ylabel('Accuracy Gap (Train - Test)', fontsize=12, fontweight='bold')
    ax2.set_title(f'{stage_name} - Overfitting Analysis', fontsize=14, fontweight='bold')
    ax2.set_xticks(x)
    ax2.set_xticklabels(models, rotation=45, ha='right', fontsize=10)
    ax2.legend(loc='upper right', fontsize=9)
    ax2.grid(axis='y', alpha=0.3)
    
    # Add value labels on gap bars
    for bar, gap in zip(bars3, gaps):
        height = bar.get_height()
        ax2.annotate(f'{gap:.4f}',
                     xy=(bar.get_x() + bar.get_width() / 2, height),
                     xytext=(0, 3 if height >= 0 else -12), textcoords="offset points",
                     ha='center', va='bottom' if height >= 0 else 'top', fontsize=9, fontweight='bold')
    
    plt.tight_layout()
    output_path = output_dir / f"overfitting_{stage_name.lower().replace(' ', '_')}.png"
    plt.savefig(output_path, dpi=150, bbox_inches='tight')
    plt.close()
    console.print(f"[green]  ✓ Saved: {output_path.name}[/green]")


def generate_metrics_heatmap(metrics_list: List[Dict], stage_name: str, output_dir: Path):
    """
    Generate heatmap of all metrics for all models.
    Saves: metrics_heatmap_{stage}.png
    """
    if not metrics_list:
        return
    
    models = [m['Model'] for m in metrics_list]
    metric_names = ['Accuracy', 'Precision', 'Recall', 'F1', 'MCC', 'Kappa']
    
    data = []
    for m in metrics_list:
        row = [m.get(metric, 0) for metric in metric_names]
        data.append(row)
    
    df = pd.DataFrame(data, index=models, columns=metric_names)
    
    fig, ax = plt.subplots(figsize=(12, max(6, len(models) * 0.8)))
    
    sns.heatmap(df, annot=True, fmt='.4f', cmap='RdYlGn', 
                vmin=0.8, vmax=1.0, linewidths=0.5, ax=ax,
                annot_kws={'fontsize': 10, 'fontweight': 'bold'})
    
    ax.set_title(f'{stage_name} - Metrics Heatmap', fontsize=14, fontweight='bold')
    ax.set_xlabel('Metric', fontsize=12, fontweight='bold')
    ax.set_ylabel('Model', fontsize=12, fontweight='bold')
    
    plt.tight_layout()
    output_path = output_dir / f"metrics_heatmap_{stage_name.lower().replace(' ', '_')}.png"
    plt.savefig(output_path, dpi=150, bbox_inches='tight')
    plt.close()
    console.print(f"[green]  ✓ Saved: {output_path.name}[/green]")


def generate_training_time_chart(metrics_list: List[Dict], stage_name: str, output_dir: Path):
    """
    Generate bar chart of training times.
    Saves: training_time_{stage}.png
    """
    if not metrics_list:
        return
    
    models = [m['Model'] for m in metrics_list]
    times = [m.get('train_time_s', 0) for m in metrics_list]
    
    fig, ax = plt.subplots(figsize=(12, 6))
    
    colors = plt.cm.viridis(np.linspace(0.2, 0.8, len(models)))
    bars = ax.barh(models, times, color=colors, edgecolor='black')
    
    ax.set_xlabel('Training Time (seconds)', fontsize=12, fontweight='bold')
    ax.set_ylabel('Model', fontsize=12, fontweight='bold')
    ax.set_title(f'{stage_name} - Training Time Comparison', fontsize=14, fontweight='bold')
    ax.grid(axis='x', alpha=0.3)
    
    # Add value labels
    for bar, time_val in zip(bars, times):
        ax.annotate(f'{time_val:.2f}s',
                    xy=(bar.get_width(), bar.get_y() + bar.get_height()/2),
                    xytext=(5, 0), textcoords="offset points",
                    ha='left', va='center', fontsize=10, fontweight='bold')
    
    plt.tight_layout()
    output_path = output_dir / f"training_time_{stage_name.lower().replace(' ', '_')}.png"
    plt.savefig(output_path, dpi=150, bbox_inches='tight')
    plt.close()
    console.print(f"[green]  ✓ Saved: {output_path.name}[/green]")


def generate_all_graphs(stage1_metrics: List[Dict], stage2_metrics: List[Dict],
                        stage1_overfitting: List[Dict], stage2_overfitting: List[Dict],
                        output_dir: Path,
                        stage1_predictions: Tuple = None,  # (y_true, y_pred, class_names)
                        stage2_predictions: Tuple = None):  # (y_true, y_pred, class_names)
    """Generate all visualization graphs and save to output directory."""
    console.print("\n[bold blue]📊 Generating Visualization Graphs...[/bold blue]")
    
    graphs_dir = output_dir / "graphs"
    graphs_dir.mkdir(parents=True, exist_ok=True)
    
    # Stage 1 graphs
    console.print("\n[cyan]Stage 1 (Binary Detection):[/cyan]")
    generate_model_comparison_chart(stage1_metrics, "Stage 1 Binary", graphs_dir)
    generate_overfitting_chart(stage1_overfitting, "Stage 1 Binary", graphs_dir)
    generate_metrics_heatmap(stage1_metrics, "Stage 1 Binary", graphs_dir)
    generate_training_time_chart(stage1_metrics, "Stage 1 Binary", graphs_dir)
    
    # Stage 1 confusion matrix
    if stage1_predictions:
        y_true_s1, y_pred_s1, classes_s1 = stage1_predictions
        best_model_name = max(stage1_metrics, key=lambda x: x['Accuracy'])['Model']
        generate_confusion_matrix(y_true_s1, y_pred_s1, classes_s1, "Stage 1 Binary", 
                                   graphs_dir, best_model_name)
    
    # Stage 2 graphs
    console.print("\n[cyan]Stage 2 (Attack Classification):[/cyan]")
    generate_model_comparison_chart(stage2_metrics, "Stage 2 Attack", graphs_dir)
    generate_overfitting_chart(stage2_overfitting, "Stage 2 Attack", graphs_dir)
    generate_metrics_heatmap(stage2_metrics, "Stage 2 Attack", graphs_dir)
    generate_training_time_chart(stage2_metrics, "Stage 2 Attack", graphs_dir)
    
    # Stage 2 confusion matrix
    if stage2_predictions:
        y_true_s2, y_pred_s2, classes_s2 = stage2_predictions
        best_model_name = max(stage2_metrics, key=lambda x: x['Accuracy'])['Model']
        generate_confusion_matrix(y_true_s2, y_pred_s2, classes_s2, "Stage 2 Attack", 
                                   graphs_dir, best_model_name)
    
    console.print(f"\n[green]  ✓ All graphs saved to: {graphs_dir}[/green]")


# ============================================================================
# METRICS FUNCTION (FROM THEIR CODE)
# ============================================================================

def get_model_metrics(model_name: str, y_true, y_pred, is_binary: bool = True) -> Dict:
    """
    Get comprehensive model metrics (exactly as in their notebook).
    
    Returns: Accuracy, ROC-AUC, Precision, Recall, F1, Kappa, MCC
    """
    metrics = {}
    metrics['Model'] = model_name
    metrics['Accuracy'] = accuracy_score(y_true, y_pred)
    
    if is_binary:
        metrics['ROC-AUC'] = roc_auc_score(y_true, y_pred)
        metrics['Precision'] = precision_score(y_true, y_pred)
        metrics['Recall'] = recall_score(y_true, y_pred)
        metrics['F1'] = f1_score(y_true, y_pred)
    else:
        # Multi-class: use weighted average
        metrics['Precision'] = precision_score(y_true, y_pred, average='weighted')
        metrics['Recall'] = recall_score(y_true, y_pred, average='weighted')
        metrics['F1'] = f1_score(y_true, y_pred, average='weighted')
    
    metrics['Kappa'] = cohen_kappa_score(y_true, y_pred)
    metrics['MCC'] = matthews_corrcoef(y_true, y_pred)
    
    return metrics


# ============================================================================
# NOISE AUGMENTATION (YOUR EXTRA FEATURE)
# ============================================================================

def augment_with_noise(X, y, noise_levels, copies_per_level, random_state=42):
    """
    Augment training data with Gaussian noise for robustness.
    (This is YOUR extra feature - they don't have this)
    """
    np.random.seed(random_state)
    
    X_augmented = [X]
    y_augmented = [y]
    
    for noise_std in noise_levels:
        for _ in range(copies_per_level):
            noise = np.random.normal(0, noise_std, X.shape)
            X_noisy = X + noise
            X_noisy = np.clip(X_noisy, 0, 1)
            X_augmented.append(X_noisy)
            y_augmented.append(y)
    
    return np.vstack(X_augmented), np.hstack(y_augmented)


# ============================================================================
# CORRELATION ANALYSIS (FROM THEIR CODE)
# ============================================================================

def correlation_analysis(df: pd.DataFrame, target_col: str, output_path: Path) -> List[str]:
    """
    Perform correlation analysis and save heatmap.
    
    From their notebook:
    - Features with |correlation| >= 0.3 are good candidates
    - Features with |correlation| < 0.3 are poor candidates
    """
    console.print("\n[bold]Correlation Analysis[/bold]")
    
    # Calculate correlation with target
    corr = df.corr()[target_col].sort_values(ascending=False)
    
    # High correlation features (|corr| >= 0.3)
    high_corr = corr[(corr >= 0.3) | (corr <= -0.3)]
    low_corr = corr[(corr > -0.3) & (corr < 0.3)]
    
    console.print(f"[green]  High correlation features (|corr| >= 0.3): {len(high_corr)}[/green]")
    console.print(f"[yellow]  Low correlation features: {len(low_corr)}[/yellow]")
    
    # Save correlation heatmap
    plt.figure(figsize=(12, 10))
    corr_df = corr.to_frame()
    sns.heatmap(corr_df, cmap="YlGnBu", center=0)
    plt.title(f"Feature Correlation with {target_col}")
    plt.tight_layout()
    
    output_path.mkdir(parents=True, exist_ok=True)
    plt.savefig(output_path / "correlation_heatmap.png", dpi=150)
    plt.close()
    console.print(f"[cyan]  Saved: {output_path / 'correlation_heatmap.png'}[/cyan]")
    
    # Return list of high correlation features
    return list(high_corr.index)


# ============================================================================
# FEATURE SELECTION (FROM THEIR CODE)
# ============================================================================

def select_features(X_train, y_train, X_test, k: int = 50):
    """
    SelectKBest feature selection with f_classif scoring.
    
    From their notebook:
    "It's better to call SelectKBest() after splitting the data into training 
    and testing sets. This is because feature selection should be based only 
    on the training set."
    """
    console.print(f"\n[bold]Feature Selection (SelectKBest k={k})[/bold]")
    console.print(f"[cyan]  Input features: {X_train.shape[1]}[/cyan]")
    
    selector = SelectKBest(f_classif, k=k)
    X_train_selected = selector.fit_transform(X_train, y_train)
    X_test_selected = selector.transform(X_test)
    
    # Get selected feature indices
    selected_mask = selector.get_support()
    selected_indices = np.where(selected_mask)[0]
    selected_names = [f'feature_{i}' for i in selected_indices]
    
    console.print(f"[green]  Selected features: {len(selected_names)}[/green]")
    console.print(f"[cyan]  Top 10 indices: {list(selected_indices[:10])}...[/cyan]")
    
    return X_train_selected, X_test_selected, selector, selected_names


# ============================================================================
# MODEL TRAINING WITH GRIDSEARCHCV (FROM THEIR CODE)
# ============================================================================

def train_with_gridsearch(model_name: str, model, param_grid: dict, 
                          X_train, y_train, X_test, y_test,
                          cv: int = 5, is_binary: bool = True,
                          stage: str = 'stage1') -> Tuple[object, Dict, Dict, Dict]:
    """
    Train model with GridSearchCV hyperparameter tuning.
    (Exactly as they did in their notebook)
    
    Returns:
        best_model, test_metrics, train_metrics, overfitting_data
    """
    console.print(f"\n[yellow]  Training {model_name} with GridSearchCV (cv={cv})...[/yellow]")
    
    start_time = time.time()
    
    # GridSearchCV
    grid_search = GridSearchCV(
        estimator=model, 
        param_grid=param_grid, 
        cv=cv,
        n_jobs=-1,
        verbose=0
    )
    grid_search.fit(X_train, y_train)
    
    train_time = time.time() - start_time
    
    # Get best model
    best_model = grid_search.best_estimator_
    best_params = grid_search.best_params_
    best_cv_score = grid_search.best_score_
    
    console.print(f"[green]    Best params: {best_params}[/green]")
    console.print(f"[green]    Best CV score: {best_cv_score:.4f}[/green]")
    
    # Predict on TEST set
    y_pred_test = best_model.predict(X_test)
    test_metrics = get_model_metrics(model_name, y_test, y_pred_test, is_binary)
    test_metrics['train_time_s'] = train_time
    test_metrics['best_params'] = best_params
    test_metrics['cv_score'] = best_cv_score
    
    # Predict on TRAIN set (for overfitting detection)
    y_pred_train = best_model.predict(X_train)
    train_metrics = get_model_metrics(model_name + "_train", y_train, y_pred_train, is_binary)
    
    # Calculate overfitting
    overfitting_data = calculate_overfitting(
        train_acc=train_metrics['Accuracy'],
        test_acc=test_metrics['Accuracy'],
        train_f1=train_metrics['F1'],
        test_f1=test_metrics['F1']
    )
    
    # Display overfitting status
    severity = overfitting_data['overfitting_severity']
    acc_gap = overfitting_data['accuracy_gap']
    if severity == 'none':
        console.print(f"[green]    Overfitting: {severity} (gap={acc_gap:.4f})[/green]")
    elif severity == 'mild':
        console.print(f"[yellow]    Overfitting: {severity} (gap={acc_gap:.4f})[/yellow]")
    else:
        console.print(f"[red]    Overfitting: {severity} (gap={acc_gap:.4f})[/red]")
    
    # Save metrics immediately after this model finishes
    update_live_metrics(stage, model_name, test_metrics, train_metrics, overfitting_data)
    
    return best_model, test_metrics, train_metrics, overfitting_data


# ============================================================================
# STAGE 1: BINARY CLASSIFICATION WITH MODEL COMPARISON
# ============================================================================

def train_stage1_with_comparison(X_train, y_train, X_test, y_test) -> Tuple[object, Dict, List[Dict], List[Dict], np.ndarray]:
    """
    Train Stage 1 with multiple models (like their notebook).
    
    Models: LogisticRegression, DecisionTree, RandomForest, GradientBoosting, SVC
    
    Returns:
        best_model, best_metrics, all_metrics, overfitting_results, y_pred_best
    """
    console.print("\n" + "="*70)
    console.print("[bold blue]🔍 STAGE 1: INTRUSION DETECTION (Binary)[/bold blue]")
    console.print("="*70)
    
    metrics_table = []
    overfitting_results = []
    models = {}
    
    # Apply noise augmentation if enabled
    if CONFIG['noise_augmentation']:
        console.print(f"[yellow]  Applying noise augmentation...[/yellow]")
        X_train_aug, y_train_aug = augment_with_noise(
            X_train, y_train,
            CONFIG['noise_levels'],
            CONFIG['augmentation_copies'],
            CONFIG['random_state']
        )
        console.print(f"    Original: {len(X_train):,} → Augmented: {len(X_train_aug):,}")
    else:
        X_train_aug, y_train_aug = X_train, y_train
    
    if CONFIG['use_gridsearch']:
        # ---- Logistic Regression (from their code) ----
        lr_params = {
            'penalty': ['l2'],
            'C': [0.1, 1.0],
            'solver': ['lbfgs'],
            'max_iter': [500],
        }
        lr_model, lr_metrics, lr_train_metrics, lr_overfit = train_with_gridsearch(
            "LogisticRegression", LogisticRegression(), lr_params,
            X_train_aug, y_train_aug, X_test, y_test, cv=CONFIG['cv_folds'], stage='stage1'
        )
        metrics_table.append(lr_metrics)
        overfitting_results.append({'model': 'LogisticRegression', **lr_overfit})
        models['LogisticRegression'] = lr_model
        
        # ---- Decision Tree (from their code) ----
        dt_params = {
            'criterion': ['gini', 'entropy'],
            'max_depth': [5, 10],
            'min_samples_split': [2, 5],
            'min_samples_leaf': [1, 2],
        }
        dt_model, dt_metrics, dt_train_metrics, dt_overfit = train_with_gridsearch(
            "DecisionTree", DecisionTreeClassifier(random_state=CONFIG['random_state']), dt_params,
            X_train_aug, y_train_aug, X_test, y_test, cv=CONFIG['cv_folds'], stage='stage1'
        )
        metrics_table.append(dt_metrics)
        overfitting_results.append({'model': 'DecisionTree', **dt_overfit})
        models['DecisionTree'] = dt_model
        
        # ---- Random Forest (from their code) ----
        rf_params = {
            'n_estimators': [100, 200],
            'max_depth': [5, 10],
            'min_samples_split': [2, 5],
            'min_samples_leaf': [1, 2],
        }
        rf_model, rf_metrics, rf_train_metrics, rf_overfit = train_with_gridsearch(
            "RandomForest", RandomForestClassifier(random_state=CONFIG['random_state'], n_jobs=-1), rf_params,
            X_train_aug, y_train_aug, X_test, y_test, cv=CONFIG['cv_folds'], stage='stage1'
        )
        metrics_table.append(rf_metrics)
        overfitting_results.append({'model': 'RandomForest', **rf_overfit})
        models['RandomForest'] = rf_model
        
        # ---- Gradient Boosting (from their code) ----
        gb_params = {
            'n_estimators': [50, 100],
            'learning_rate': [0.1],
            'max_depth': [3, 5],
            'min_samples_split': [2],
            'min_samples_leaf': [1],
        }
        gb_model, gb_metrics, gb_train_metrics, gb_overfit = train_with_gridsearch(
            "GradientBoosting", GradientBoostingClassifier(random_state=CONFIG['random_state']), gb_params,
            X_train_aug, y_train_aug, X_test, y_test, cv=CONFIG['cv_folds'], stage='stage1'
        )
        metrics_table.append(gb_metrics)
        overfitting_results.append({'model': 'GradientBoosting', **gb_overfit})
        models['GradientBoosting'] = gb_model
        
        # ---- SVM (from their code) ----
        svm_params = {
            'C': [0.1, 1.0],
            'kernel': ['rbf'],
            'gamma': ['scale'],
        }
        svm_model, svm_metrics, svm_train_metrics, svm_overfit = train_with_gridsearch(
            "SVM", SVC(random_state=CONFIG['random_state']), svm_params,
            X_train_aug, y_train_aug, X_test, y_test, cv=3, stage='stage1'  # Reduced CV for SVM (slow)
        )
        metrics_table.append(svm_metrics)
        overfitting_results.append({'model': 'SVM', **svm_overfit})
        models['SVM'] = svm_model
        
        # ---- KNN (from their categorical notebook) ----
        if CONFIG['use_knn']:
            knn_params = {
                'n_neighbors': [3, 5, 7],
                'weights': ['uniform', 'distance'],
                'p': [1, 2],  # Manhattan (1) or Euclidean (2)
            }
            knn_model, knn_metrics, knn_train_metrics, knn_overfit = train_with_gridsearch(
                "KNN", KNeighborsClassifier(), knn_params,
                X_train_aug, y_train_aug, X_test, y_test, cv=CONFIG['cv_folds'], stage='stage1'
            )
            metrics_table.append(knn_metrics)
            overfitting_results.append({'model': 'KNN', **knn_overfit})
            models['KNN'] = knn_model
        
        # ---- Simple Neural Network (from their categorical notebook) ----
        if CONFIG['use_neural_network'] and HAS_KERAS:
            console.print(f"\n[yellow]  Training Neural Network...[/yellow]")
            start_time = time.time()
            
            # Build model (like theirs: Dense(64) -> Dense(32) -> Dense(output))
            nn_model = Sequential([
                Dense(64, input_shape=(X_train_aug.shape[1],), activation='relu'),
                BatchNormalization(),
                Dropout(0.2),
                Dense(32, activation='relu'),
                BatchNormalization(),
                Dropout(0.2),
                Dense(1, activation='sigmoid')  # Binary output
            ])
            
            nn_model.compile(
                optimizer=Adam(learning_rate=0.005),
                loss='binary_crossentropy',
                metrics=['accuracy']
            )
            
            early_stop = EarlyStopping(monitor='val_loss', patience=10, restore_best_weights=True)
            
            nn_model.fit(
                X_train_aug, y_train_aug,
                epochs=100,
                batch_size=128,
                validation_split=0.1,
                callbacks=[early_stop],
                verbose=0
            )
            
            train_time = time.time() - start_time
            
            # Predict on TEST
            y_pred_proba = nn_model.predict(X_test, verbose=0)
            y_pred_nn = (y_pred_proba > 0.5).astype(int).flatten()
            
            nn_metrics = get_model_metrics("NeuralNetwork", y_test, y_pred_nn, is_binary=True)
            nn_metrics['train_time_s'] = train_time
            nn_metrics['best_params'] = {'layers': [64, 32, 1], 'epochs': 100}
            
            # Predict on TRAIN for overfitting detection
            y_pred_train_proba = nn_model.predict(X_train_aug, verbose=0)
            y_pred_train_nn = (y_pred_train_proba > 0.5).astype(int).flatten()
            nn_train_metrics = get_model_metrics("NeuralNetwork_train", y_train_aug, y_pred_train_nn, is_binary=True)
            
            # Calculate overfitting
            nn_overfit = calculate_overfitting(
                train_acc=nn_train_metrics['Accuracy'],
                test_acc=nn_metrics['Accuracy'],
                train_f1=nn_train_metrics['F1'],
                test_f1=nn_metrics['F1']
            )
            
            console.print(f"[green]    NN Accuracy: {nn_metrics['Accuracy']:.4f}[/green]")
            severity = nn_overfit['overfitting_severity']
            acc_gap = nn_overfit['accuracy_gap']
            if severity == 'none':
                console.print(f"[green]    Overfitting: {severity} (gap={acc_gap:.4f})[/green]")
            elif severity == 'mild':
                console.print(f"[yellow]    Overfitting: {severity} (gap={acc_gap:.4f})[/yellow]")
            else:
                console.print(f"[red]    Overfitting: {severity} (gap={acc_gap:.4f})[/red]")
            
            # Save metrics immediately
            update_live_metrics('stage1', 'NeuralNetwork', nn_metrics, nn_train_metrics, nn_overfit)
            
            metrics_table.append(nn_metrics)
            overfitting_results.append({'model': 'NeuralNetwork', **nn_overfit})
            models['NeuralNetwork'] = nn_model
    else:
        # Quick training without GridSearchCV
        console.print("[yellow]  Using fixed hyperparameters (GridSearchCV disabled)[/yellow]")
        
        rf_model = RandomForestClassifier(
            n_estimators=200, max_depth=10, min_samples_split=10, min_samples_leaf=4,
            max_features='sqrt', random_state=CONFIG['random_state'], n_jobs=-1, class_weight='balanced'
        )
        rf_model.fit(X_train_aug, y_train_aug)
        
        # Test metrics
        y_pred = rf_model.predict(X_test)
        rf_metrics = get_model_metrics("RandomForest", y_test, y_pred, is_binary=True)
        rf_metrics['train_time_s'] = 0
        rf_metrics['best_params'] = {'n_estimators': 200, 'max_depth': 10}
        
        # Train metrics for overfitting
        y_pred_train = rf_model.predict(X_train_aug)
        rf_train_metrics = get_model_metrics("RandomForest_train", y_train_aug, y_pred_train, is_binary=True)
        rf_overfit = calculate_overfitting(
            train_acc=rf_train_metrics['Accuracy'],
            test_acc=rf_metrics['Accuracy'],
            train_f1=rf_train_metrics['F1'],
            test_f1=rf_metrics['F1']
        )
        
        update_live_metrics('stage1', 'RandomForest', rf_metrics, rf_train_metrics, rf_overfit)
        
        metrics_table.append(rf_metrics)
        overfitting_results.append({'model': 'RandomForest', **rf_overfit})
        models['RandomForest'] = rf_model
    
    # Display comparison table
    console.print("\n[bold]Stage 1 Model Comparison:[/bold]")
    table = Table(show_header=True)
    table.add_column("Model")
    table.add_column("Train Acc")
    table.add_column("Test Acc")
    table.add_column("Gap")
    table.add_column("F1")
    table.add_column("Overfit")
    table.add_column("Time (s)")
    
    for i, m in enumerate(metrics_table):
        overfit = overfitting_results[i] if i < len(overfitting_results) else {}
        severity = overfit.get('overfitting_severity', 'N/A')
        gap = overfit.get('accuracy_gap', 0)
        train_acc = overfit.get('train_accuracy', 'N/A')
        train_acc_str = f"{train_acc:.4f}" if isinstance(train_acc, float) else train_acc
        
        severity_color = {'none': 'green', 'mild': 'yellow', 'moderate': 'red', 'severe': 'red'}.get(severity, 'white')
        
        table.add_row(
            m['Model'],
            train_acc_str,
            f"{m['Accuracy']:.4f}",
            f"{gap:.4f}",
            f"{m['F1']:.4f}",
            f"[{severity_color}]{severity}[/{severity_color}]",
            f"{m.get('train_time_s', 0):.2f}"
        )
    console.print(table)
    
    # Select best model (by F1 score, like they did)
    best_metrics = max(metrics_table, key=lambda x: x['F1'])
    best_model_name = best_metrics['Model']
    best_model = models[best_model_name]
    
    # Get predictions from best model for confusion matrix
    if best_model_name == 'NeuralNetwork' and HAS_KERAS:
        y_pred_best_proba = best_model.predict(X_test, verbose=0)
        y_pred_best = (y_pred_best_proba > 0.5).astype(int).flatten()
    else:
        y_pred_best = best_model.predict(X_test)
    
    console.print(f"\n[bold green]✓ Best Model: {best_model_name} (F1={best_metrics['F1']:.4f})[/bold green]")
    
    return best_model, best_metrics, metrics_table, overfitting_results, y_pred_best


# ============================================================================
# STAGE 2: ATTACK CLASSIFICATION WITH MODEL COMPARISON
# ============================================================================

def train_stage2_with_comparison(X_train, y_train, X_test, y_test, 
                                  label_encoder) -> Tuple[object, Dict, List[Dict], List[Dict], np.ndarray]:
    """
    Train Stage 2 with multiple models (like their notebook).
    
    Returns:
        best_model, best_metrics, all_metrics, overfitting_results, y_pred_best
    """
    console.print("\n" + "="*70)
    console.print("[bold blue]🎯 STAGE 2: ATTACK ANALYZER (Multi-class)[/bold blue]")
    console.print("="*70)
    console.print(f"[cyan]Classes: {list(label_encoder.classes_)}[/cyan]")
    
    metrics_table = []
    overfitting_results = []
    models = {}
    
    # Apply noise augmentation
    if CONFIG['noise_augmentation']:
        console.print(f"[yellow]  Applying noise augmentation...[/yellow]")
        X_train_aug, y_train_aug = augment_with_noise(
            X_train, y_train,
            CONFIG['noise_levels'],
            CONFIG['augmentation_copies'],
            CONFIG['random_state']
        )
        console.print(f"    Original: {len(X_train):,} → Augmented: {len(X_train_aug):,}")
    else:
        X_train_aug, y_train_aug = X_train, y_train
    
    if CONFIG['use_gridsearch']:
        # ---- Random Forest ----
        rf_params = {
            'n_estimators': [100, 200],
            'max_depth': [5, 10, 15],
            'min_samples_split': [2, 5],
            'min_samples_leaf': [1, 2],
        }
        rf_model, rf_metrics, rf_train_metrics, rf_overfit = train_with_gridsearch(
            "RandomForest", RandomForestClassifier(random_state=CONFIG['random_state'], n_jobs=-1), rf_params,
            X_train_aug, y_train_aug, X_test, y_test, cv=CONFIG['cv_folds'], is_binary=False, stage='stage2'
        )
        metrics_table.append(rf_metrics)
        overfitting_results.append({'model': 'RandomForest', **rf_overfit})
        models['RandomForest'] = rf_model
        
        # ---- Gradient Boosting ----
        gb_params = {
            'learning_rate': [0.1],
            'max_depth': [3, 5],
            'n_estimators': [100, 200],
            'subsample': [0.8],
        }
        gb_model, gb_metrics, gb_train_metrics, gb_overfit = train_with_gridsearch(
            "GradientBoosting", GradientBoostingClassifier(random_state=CONFIG['random_state']), gb_params,
            X_train_aug, y_train_aug, X_test, y_test, cv=CONFIG['cv_folds'], is_binary=False, stage='stage2'
        )
        metrics_table.append(gb_metrics)
        overfitting_results.append({'model': 'GradientBoosting', **gb_overfit})
        models['GradientBoosting'] = gb_model
        
        # ---- XGBoost with GPU (YOUR extra) ----
        if CONFIG['use_gpu']:
            console.print(f"\n[yellow]  Training XGBoost with GPU...[/yellow]")
            start_time = time.time()
            
            xgb_model = xgb.XGBClassifier(
                n_estimators=300,
                max_depth=6,
                learning_rate=0.05,
                subsample=0.7,
                colsample_bytree=0.7,
                reg_alpha=0.1,
                reg_lambda=1.0,
                min_child_weight=3,
                objective='multi:softprob',
                num_class=len(label_encoder.classes_),
                tree_method='hist',
                device='cuda',
                random_state=CONFIG['random_state'],
                n_jobs=-1,
            )
            xgb_model.fit(X_train_aug, y_train_aug, verbose=False)
            
            train_time = time.time() - start_time
            
            # Test metrics
            y_pred = xgb_model.predict(X_test)
            xgb_metrics = get_model_metrics("XGBoost_GPU", y_test, y_pred, is_binary=False)
            xgb_metrics['train_time_s'] = train_time
            xgb_metrics['best_params'] = {'n_estimators': 300, 'max_depth': 6, 'device': 'cuda'}
            
            # Train metrics for overfitting
            y_pred_train = xgb_model.predict(X_train_aug)
            xgb_train_metrics = get_model_metrics("XGBoost_GPU_train", y_train_aug, y_pred_train, is_binary=False)
            xgb_overfit = calculate_overfitting(
                train_acc=xgb_train_metrics['Accuracy'],
                test_acc=xgb_metrics['Accuracy'],
                train_f1=xgb_train_metrics['F1'],
                test_f1=xgb_metrics['F1']
            )
            
            severity = xgb_overfit['overfitting_severity']
            acc_gap = xgb_overfit['accuracy_gap']
            if severity == 'none':
                console.print(f"[green]    Overfitting: {severity} (gap={acc_gap:.4f})[/green]")
            elif severity == 'mild':
                console.print(f"[yellow]    Overfitting: {severity} (gap={acc_gap:.4f})[/yellow]")
            else:
                console.print(f"[red]    Overfitting: {severity} (gap={acc_gap:.4f})[/red]")
            
            update_live_metrics('stage2', 'XGBoost_GPU', xgb_metrics, xgb_train_metrics, xgb_overfit)
            
            metrics_table.append(xgb_metrics)
            overfitting_results.append({'model': 'XGBoost_GPU', **xgb_overfit})
            models['XGBoost_GPU'] = xgb_model
        
        # ---- KNN (from their categorical notebook) ----
        if CONFIG['use_knn']:
            knn_params = {
                'n_neighbors': [3, 5, 7],
                'weights': ['uniform', 'distance'],
                'p': [1, 2],
            }
            knn_model, knn_metrics, knn_train_metrics, knn_overfit = train_with_gridsearch(
                "KNN", KNeighborsClassifier(), knn_params,
                X_train_aug, y_train_aug, X_test, y_test, cv=CONFIG['cv_folds'], is_binary=False, stage='stage2'
            )
            metrics_table.append(knn_metrics)
            overfitting_results.append({'model': 'KNN', **knn_overfit})
            models['KNN'] = knn_model
        
        # ---- Simple Neural Network (from their categorical notebook) ----
        if CONFIG['use_neural_network'] and HAS_KERAS:
            console.print(f"\n[yellow]  Training Neural Network...[/yellow]")
            start_time = time.time()
            
            n_classes = len(label_encoder.classes_)
            
            # One-hot encode labels for multi-class
            y_train_encoded = to_categorical(y_train_aug, num_classes=n_classes)
            y_test_encoded = to_categorical(y_test, num_classes=n_classes)
            
            # Build model (like theirs: Dense(64) -> Dense(32) -> Dense(n_classes))
            nn_model = Sequential([
                Dense(64, input_shape=(X_train_aug.shape[1],), activation='relu'),
                BatchNormalization(),
                Dropout(0.2),
                Dense(32, activation='relu'),
                BatchNormalization(),
                Dropout(0.2),
                Dense(n_classes, activation='softmax')  # Multi-class output
            ])
            
            nn_model.compile(
                optimizer=Adam(learning_rate=0.005),
                loss='categorical_crossentropy',
                metrics=['accuracy']
            )
            
            early_stop = EarlyStopping(monitor='val_loss', patience=10, restore_best_weights=True)
            
            nn_model.fit(
                X_train_aug, y_train_encoded,
                epochs=200,
                batch_size=128,
                validation_split=0.1,
                callbacks=[early_stop],
                verbose=0
            )
            
            train_time = time.time() - start_time
            
            # Predict on TEST
            y_pred_proba = nn_model.predict(X_test, verbose=0)
            y_pred_nn = np.argmax(y_pred_proba, axis=1)
            
            nn_metrics = get_model_metrics("NeuralNetwork", y_test, y_pred_nn, is_binary=False)
            nn_metrics['train_time_s'] = train_time
            nn_metrics['best_params'] = {'layers': [64, 32, n_classes], 'epochs': 200}
            
            # Predict on TRAIN for overfitting detection
            y_pred_train_proba = nn_model.predict(X_train_aug, verbose=0)
            y_pred_train_nn = np.argmax(y_pred_train_proba, axis=1)
            nn_train_metrics = get_model_metrics("NeuralNetwork_train", y_train_aug, y_pred_train_nn, is_binary=False)
            
            # Calculate overfitting
            nn_overfit = calculate_overfitting(
                train_acc=nn_train_metrics['Accuracy'],
                test_acc=nn_metrics['Accuracy'],
                train_f1=nn_train_metrics['F1'],
                test_f1=nn_metrics['F1']
            )
            
            console.print(f"[green]    NN Accuracy: {nn_metrics['Accuracy']:.4f}[/green]")
            severity = nn_overfit['overfitting_severity']
            acc_gap = nn_overfit['accuracy_gap']
            if severity == 'none':
                console.print(f"[green]    Overfitting: {severity} (gap={acc_gap:.4f})[/green]")
            elif severity == 'mild':
                console.print(f"[yellow]    Overfitting: {severity} (gap={acc_gap:.4f})[/yellow]")
            else:
                console.print(f"[red]    Overfitting: {severity} (gap={acc_gap:.4f})[/red]")
            
            # Save metrics immediately
            update_live_metrics('stage2', 'NeuralNetwork', nn_metrics, nn_train_metrics, nn_overfit)
            
            metrics_table.append(nn_metrics)
            overfitting_results.append({'model': 'NeuralNetwork', **nn_overfit})
            models['NeuralNetwork'] = nn_model
    else:
        # Quick XGBoost without GridSearchCV
        console.print("[yellow]  Using fixed XGBoost hyperparameters[/yellow]")
        
        xgb_model = xgb.XGBClassifier(
            n_estimators=300, max_depth=6, learning_rate=0.05, subsample=0.7,
            colsample_bytree=0.7, reg_alpha=0.1, reg_lambda=1.0, min_child_weight=3,
            objective='multi:softprob', num_class=len(label_encoder.classes_),
            tree_method='hist', device='cuda', random_state=CONFIG['random_state'], n_jobs=-1,
        )
        xgb_model.fit(X_train_aug, y_train_aug, verbose=False)
        
        # Test metrics
        y_pred = xgb_model.predict(X_test)
        xgb_metrics = get_model_metrics("XGBoost_GPU", y_test, y_pred, is_binary=False)
        xgb_metrics['train_time_s'] = 0
        xgb_metrics['best_params'] = {'n_estimators': 300, 'max_depth': 6}
        
        # Train metrics for overfitting
        y_pred_train = xgb_model.predict(X_train_aug)
        xgb_train_metrics = get_model_metrics("XGBoost_GPU_train", y_train_aug, y_pred_train, is_binary=False)
        xgb_overfit = calculate_overfitting(
            train_acc=xgb_train_metrics['Accuracy'],
            test_acc=xgb_metrics['Accuracy'],
            train_f1=xgb_train_metrics['F1'],
            test_f1=xgb_metrics['F1']
        )
        
        update_live_metrics('stage2', 'XGBoost_GPU', xgb_metrics, xgb_train_metrics, xgb_overfit)
        
        metrics_table.append(xgb_metrics)
        overfitting_results.append({'model': 'XGBoost_GPU', **xgb_overfit})
        models['XGBoost_GPU'] = xgb_model
    
    # Display comparison table WITH overfitting info
    console.print("\n[bold]Stage 2 Model Comparison:[/bold]")
    table = Table(show_header=True)
    table.add_column("Model")
    table.add_column("Train Acc")
    table.add_column("Test Acc")
    table.add_column("Gap")
    table.add_column("F1")
    table.add_column("Overfit")
    table.add_column("Time (s)")
    
    for i, m in enumerate(metrics_table):
        overfit = overfitting_results[i] if i < len(overfitting_results) else {}
        severity = overfit.get('overfitting_severity', 'N/A')
        gap = overfit.get('accuracy_gap', 0)
        train_acc = overfit.get('train_accuracy', 'N/A')
        train_acc_str = f"{train_acc:.4f}" if isinstance(train_acc, float) else train_acc
        
        severity_color = {'none': 'green', 'mild': 'yellow', 'moderate': 'red', 'severe': 'red'}.get(severity, 'white')
        
        table.add_row(
            m['Model'],
            train_acc_str,
            f"{m['Accuracy']:.4f}",
            f"{gap:.4f}",
            f"{m['F1']:.4f}",
            f"[{severity_color}]{severity}[/{severity_color}]",
            f"{m.get('train_time_s', 0):.2f}"
        )
    console.print(table)
    
    # Select best model (by F1 score)
    best_metrics = max(metrics_table, key=lambda x: x['F1'])
    best_model_name = best_metrics['Model']
    best_model = models[best_model_name]
    
    console.print(f"\n[bold green]✓ Best Model: {best_model_name} (F1={best_metrics['F1']:.4f})[/bold green]")
    
    # Per-class metrics
    y_pred_best = best_model.predict(X_test)
    class_report = classification_report(y_test, y_pred_best, target_names=label_encoder.classes_, output_dict=True)
    best_metrics['per_class'] = class_report
    
    console.print("\n[bold]Per-Attack Metrics:[/bold]")
    class_table = Table(show_header=True)
    class_table.add_column("Attack")
    class_table.add_column("Precision")
    class_table.add_column("Recall")
    class_table.add_column("F1-Score")
    class_table.add_column("Support")
    
    for class_name in label_encoder.classes_:
        if class_name in class_report:
            m = class_report[class_name]
            class_table.add_row(
                class_name,
                f"{m['precision']:.4f}",
                f"{m['recall']:.4f}",
                f"{m['f1-score']:.4f}",
                str(int(m['support']))
            )
    console.print(class_table)
    
    return best_model, best_metrics, metrics_table, overfitting_results, y_pred_best


# ============================================================================
# STACKED MODEL CLASS
# ============================================================================

# KitsuneStackedModel class is imported from kitsune_model.py (see top of file)
# This avoids pickle/unpickle issues when loading the model in detection_service.py


# ============================================================================
# BANNER
# ============================================================================

def print_banner():
    """Print startup banner."""
    console.print(Panel.fit(
        "[bold cyan]KITSUNE STACKED MODEL TRAINER[/bold cyan]\n"
        "[white]Two-Stage Intrusion Detection Training Pipeline[/white]",
        border_style="cyan"
    ))


# ============================================================================
# SAVE ARTIFACTS
# ============================================================================

def save_artifacts(stacked_model: KitsuneStackedModel, stage1_metrics: Dict, 
                   stage2_metrics: Dict, all_stage1_metrics: List[Dict], 
                   all_stage2_metrics: List[Dict],
                   stage1_overfitting: List[Dict], stage2_overfitting: List[Dict]):
    """Save the complete stacked model and metrics."""
    console.print("\n[bold blue]💾 Saving Model Artifacts...[/bold blue]")
    
    ARTIFACTS_DIR.mkdir(parents=True, exist_ok=True)
    
    timestamp = datetime.now().isoformat()
    
    # Save complete stacked model
    model_path = ARTIFACTS_DIR / "stacked_kitsune.joblib"
    joblib.dump(stacked_model, model_path)
    console.print(f"[green]  ✓ Stacked model: {model_path}[/green]")
    
    # Save individual components
    joblib.dump(stacked_model.stage1_model, ARTIFACTS_DIR / "stage1_rf_model.joblib")
    joblib.dump(stacked_model.stage2_model, ARTIFACTS_DIR / "stage2_gb_model.joblib")
    joblib.dump(stacked_model.scaler, ARTIFACTS_DIR / "scaler.joblib")
    joblib.dump(stacked_model.label_encoder, ARTIFACTS_DIR / "label_encoder.joblib")
    
    if stacked_model.selector_stage1:
        joblib.dump(stacked_model.selector_stage1, ARTIFACTS_DIR / "selector_stage1.joblib")
    if stacked_model.selector_stage2:
        joblib.dump(stacked_model.selector_stage2, ARTIFACTS_DIR / "selector_stage2.joblib")
    
    console.print(f"[green]  ✓ Individual components saved[/green]")
    
    # Save metrics with overfitting analysis
    combined_metrics = {
        'timestamp': timestamp,
        'architecture': 'Two-Stage Stacked with SelectKBest',
        'config': CONFIG,
        'stage1_binary': {
            'best_model': stage1_metrics['Model'],
            'input_features': CONFIG['n_selected_features'] if CONFIG['use_feature_selection'] else 115,
            'metrics': {k: v for k, v in stage1_metrics.items() if k != 'best_params'},
            'all_models': [{k: v for k, v in m.items() if k != 'best_params'} for m in all_stage1_metrics],
            'overfitting_analysis': stage1_overfitting,
        },
        'stage2_attack': {
            'best_model': stage2_metrics['Model'],
            'input_features': CONFIG['n_selected_features'] if CONFIG['use_feature_selection'] else 115,
            'classes': list(stacked_model.label_encoder.classes_),
            'metrics': {k: v for k, v in stage2_metrics.items() if k not in ['per_class', 'best_params']},
            'per_class': stage2_metrics.get('per_class', {}),
            'all_models': [{k: v for k, v in m.items() if k != 'best_params'} for m in all_stage2_metrics],
            'overfitting_analysis': stage2_overfitting,
        },
    }
    
    with open(ARTIFACTS_DIR / "metrics.json", 'w') as f:
        json.dump(combined_metrics, f, indent=2, default=str)
    console.print(f"[green]  ✓ Metrics saved[/green]")
    
    # Save dedicated overfitting report
    save_overfitting_report(stage1_overfitting, stage2_overfitting)
    
    # Finalize live metrics file
    try:
        with open(LIVE_METRICS_FILE, 'r') as f:
            live_data = json.load(f)
        live_data['status'] = 'completed'
        live_data['training_completed'] = timestamp
        with open(LIVE_METRICS_FILE, 'w') as f:
            json.dump(live_data, f, indent=2)
        console.print(f"[green]  ✓ Live metrics finalized[/green]")
    except Exception as e:
        console.print(f"[yellow]  Warning: Could not finalize live metrics: {e}[/yellow]")


# ============================================================================
# MAIN PIPELINE
# ============================================================================

def main():
    """Main training pipeline with all features from reference notebook."""
    console.print(Panel.fit(
        "[bold blue]🛡️ AEGIS IDS - Kitsune Full Training Pipeline[/bold blue]\n\n"
        "[cyan]FROM REFERENCE NOTEBOOK:[/cyan]\n"
        "  ✓ SelectKBest Feature Selection (k=50)\n"
        "  ✓ GridSearchCV Hyperparameter Tuning (5-fold)\n"
        "  ✓ Model Comparison (RF, GB, SVM, LogReg, DT)\n"
        "  ✓ Correlation Analysis\n\n"
        "[cyan]EXTRA FEATURES:[/cyan]\n"
        "  ✓ Two-Stage Architecture\n"
        "  ✓ Noise Augmentation\n"
        "  ✓ GPU Acceleration (XGBoost)\n"
        "  ✓ Live Metrics Updates\n"
        "  ✓ Overfitting Detection",
        border_style="blue"
    ))
    
    start_time = time.time()
    
    # Initialize live metrics file for real-time tracking
    initialize_live_metrics()
    
    # ========================================================================
    # STEP 1: Load Preprocessed Data
    # ========================================================================
    
    binary_path = DATASETS_PROCESSED / "binary_dataset.parquet"
    attack_path = DATASETS_PROCESSED / "attack_dataset.parquet"
    scaler_path = DATASETS_PROCESSED / "scaler.joblib"
    
    if not (binary_path.exists() and attack_path.exists() and scaler_path.exists()):
        console.print("\n[red]❌ Preprocessed data not found![/red]")
        console.print("[yellow]Run preprocessing first:[/yellow]")
        console.print("[white]  python backend/ids/models/kitsune_preprocess.py[/white]")
        sys.exit(1)
    
    console.print("\n[green]✓ Loading preprocessed data...[/green]")
    binary_df = pd.read_parquet(binary_path)
    attack_df = pd.read_parquet(attack_path)
    scaler = joblib.load(scaler_path)
    
    console.print(f"[cyan]  Binary dataset: {len(binary_df):,} samples[/cyan]")
    console.print(f"[cyan]  Attack dataset: {len(attack_df):,} samples[/cyan]")
    
    # Create results directory
    RESULTS_DIR.mkdir(parents=True, exist_ok=True)
    
    # ========================================================================
    # STEP 2: Correlation Analysis (like their code)
    # ========================================================================
    
    binary_df_with_target = binary_df.copy()
    binary_df_with_target['target'] = binary_df_with_target['is_malicious']
    correlation_analysis(binary_df_with_target[FEATURE_NAMES + ['target']], 'target', RESULTS_DIR)
    
    # ========================================================================
    # STEP 3: Prepare Stage 1 Data (Binary)
    # ========================================================================
    
    console.print("\n[bold]Preparing Stage 1 (Binary) data...[/bold]")
    
    X_binary = binary_df[FEATURE_NAMES].values
    y_binary = binary_df['is_malicious'].values
    
    X_train_s1, X_test_s1, y_train_s1, y_test_s1 = train_test_split(
        X_binary, y_binary,
        test_size=CONFIG['test_size'],
        random_state=CONFIG['random_state'],
        stratify=y_binary
    )
    
    console.print(f"[cyan]  Train: {len(X_train_s1):,} | Test: {len(X_test_s1):,}[/cyan]")
    
    # Feature Selection for Stage 1 (like their code)
    selector_s1 = None
    if CONFIG['use_feature_selection']:
        X_train_s1, X_test_s1, selector_s1, selected_names_s1 = select_features(
            X_train_s1, y_train_s1, X_test_s1, k=CONFIG['n_selected_features']
        )
    
    # ========================================================================
    # STEP 4: Train Stage 1 (with model comparison)
    # ========================================================================
    
    stage1_model, stage1_metrics, all_stage1_metrics, stage1_overfitting, y_pred_s1 = train_stage1_with_comparison(
        X_train_s1, y_train_s1, X_test_s1, y_test_s1
    )
    
    # ========================================================================
    # STEP 5: Prepare Stage 2 Data (Attack)
    # ========================================================================
    
    console.print("\n[bold]Preparing Stage 2 (Attack) data...[/bold]")
    
    X_attack = attack_df[FEATURE_NAMES].values
    y_attack_raw = attack_df['attack_type'].values
    
    label_encoder = LabelEncoder()
    y_attack = label_encoder.fit_transform(y_attack_raw)
    
    console.print(f"[cyan]  Classes: {list(label_encoder.classes_)}[/cyan]")
    
    X_train_s2, X_test_s2, y_train_s2, y_test_s2 = train_test_split(
        X_attack, y_attack,
        test_size=CONFIG['test_size'],
        random_state=CONFIG['random_state'],
        stratify=y_attack
    )
    
    console.print(f"[cyan]  Train: {len(X_train_s2):,} | Test: {len(X_test_s2):,}[/cyan]")
    
    # Feature Selection for Stage 2 - DISABLED (original notebook didn't use it for multi-class)
    # SelectKBest breaks multi-class with few classes - selects features favoring 1 class
    selector_s2 = None
    # if CONFIG['use_feature_selection']:
    #     X_train_s2, X_test_s2, selector_s2, selected_names_s2 = select_features(
    #         X_train_s2, y_train_s2, X_test_s2, k=CONFIG['n_selected_features']
    #     )
    console.print(f"[yellow]  Using all {X_train_s2.shape[1]} features for Stage 2 (no SelectKBest)[/yellow]")
    
    # ========================================================================
    # STEP 6: Train Stage 2 (with model comparison)
    # ========================================================================
    
    stage2_model, stage2_metrics, all_stage2_metrics, stage2_overfitting, y_pred_s2 = train_stage2_with_comparison(
        X_train_s2, y_train_s2, X_test_s2, y_test_s2, label_encoder
    )
    
    # ========================================================================
    # STEP 7: Build & Save Stacked Model
    # ========================================================================
    
    console.print("\n[bold]Building Stacked Model...[/bold]")
    
    stacked_model = KitsuneStackedModel()
    stacked_model.stage1_model = stage1_model
    stacked_model.stage2_model = stage2_model
    # IMPORTANT: Data is already scaled in preprocessing, so scaler is None
    # For live inference, raw features must be scaled before passing to model
    stacked_model.scaler = None  # Data already scaled in preprocessing
    stacked_model.label_encoder = label_encoder
    stacked_model.selector_stage1 = selector_s1
    stacked_model.selector_stage2 = selector_s2
    
    save_artifacts(stacked_model, stage1_metrics, stage2_metrics, 
                   all_stage1_metrics, all_stage2_metrics,
                   stage1_overfitting, stage2_overfitting)
    
    # ========================================================================
    # Generate Visualization Graphs (including confusion matrices)
    # ========================================================================
    
    generate_all_graphs(
        all_stage1_metrics, all_stage2_metrics,
        stage1_overfitting, stage2_overfitting,
        ARTIFACTS_DIR,
        stage1_predictions=(y_test_s1, y_pred_s1, ['Benign', 'Malicious']),
        stage2_predictions=(y_test_s2, y_pred_s2, list(label_encoder.classes_))
    )
    
    # ========================================================================
    # STEP 8: Save Test Data for IDS
    # ========================================================================
    
    console.print("\n[bold]Saving test data for IDS simulation...[/bold]")
    
    test_df = pd.concat([
        binary_df.iloc[int(len(binary_df) * (1 - CONFIG['test_size'])):],
        attack_df.iloc[int(len(attack_df) * (1 - CONFIG['test_size'])):]
    ]).sample(frac=1, random_state=CONFIG['random_state']).reset_index(drop=True)
    
    test_df = test_df.rename(columns={'attack_type': 'label'})
    test_path = DATASETS_PROCESSED / "test.parquet"
    test_df.to_parquet(test_path, index=False)
    console.print(f"[green]  ✓ Test data: {test_path} ({len(test_df):,} samples)[/green]")
    
    # ========================================================================
    # Summary
    # ========================================================================
    
    total_time = time.time() - start_time
    
    console.print(Panel.fit(
        f"[bold green]✅ Training Complete![/bold green]\n\n"
        f"[cyan]Total Time: {total_time:.2f}s[/cyan]\n\n"
        f"[bold]Stage 1 (Binary Detection):[/bold]\n"
        f"  Best Model: {stage1_metrics['Model']}\n"
        f"  Accuracy: {stage1_metrics['Accuracy']:.4f}\n"
        f"  F1 Score: {stage1_metrics['F1']:.4f}\n"
        f"  ROC-AUC: {stage1_metrics.get('ROC-AUC', 'N/A')}\n\n"
        f"[bold]Stage 2 (Attack Classification):[/bold]\n"
        f"  Best Model: {stage2_metrics['Model']}\n"
        f"  Accuracy: {stage2_metrics['Accuracy']:.4f}\n"
        f"  F1 Weighted: {stage2_metrics['F1']:.4f}\n\n"
        f"[bold]Features Used:[/bold]\n"
        f"  SelectKBest: {CONFIG['use_feature_selection']} (k={CONFIG['n_selected_features']})\n"
        f"  GridSearchCV: {CONFIG['use_gridsearch']} (cv={CONFIG['cv_folds']})\n\n"
        f"[yellow]Artifacts: {ARTIFACTS_DIR}[/yellow]",
        border_style="green"
    ))
    
    return stacked_model, stage1_metrics, stage2_metrics


if __name__ == "__main__":
    try:
        model, s1_metrics, s2_metrics = main()
    except KeyboardInterrupt:
        console.print("\n[yellow]Training interrupted[/yellow]")
        sys.exit(1)
    except Exception as e:
        console.print(f"\n[red]❌ Error: {e}[/red]")
        import traceback
        traceback.print_exc()
        sys.exit(1)
