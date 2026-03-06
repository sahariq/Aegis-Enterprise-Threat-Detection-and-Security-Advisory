#!/usr/bin/env python3
"""
Kitsune Data Preprocessing - Run ONCE Before Training

Processes raw Kitsune dataset and creates parquet files for efficient reuse.
Training can then be run multiple times without reprocessing.

Usage:
  python backend/ids/models/kitsune_preprocess.py

Output (datasets/processed/Kitsune/):
  ├── binary_dataset.parquet   # Stage 1: Benign vs Malicious
  ├── attack_dataset.parquet   # Stage 2: Attack types only
  ├── scaler.joblib            # MinMaxScaler fit on binary_dataset
  └── metadata.json            # Processing info

Next: python backend/ids/models/kitsune_train_stacked.py
"""

import json
import sys
import time
import warnings
from pathlib import Path
from datetime import datetime

import numpy as np
import pandas as pd
import joblib
from scipy import stats
from sklearn.preprocessing import MinMaxScaler

from rich.console import Console
from rich.table import Table
from rich.panel import Panel

warnings.filterwarnings('ignore')

console = Console()

# ============================================================================
# CONFIGURATION
# ============================================================================

# Only these 3 attacks (SYN handled by existing CIC-IDS model)
ATTACK_CONFIG = {
    'ARP MitM': {'folder': 'ARP MitM', 'label': 'ARP_MitM'},
    'SSL Renegotiation': {'folder': 'SSL Renegotiation', 'label': 'SSL_Renegotiation'},
    'OS Scan': {'folder': 'OS Scan', 'label': 'OS_Scan'},
}

# Paths
PROJECT_ROOT = Path(__file__).parent.parent.parent.parent
DATASETS_RAW = PROJECT_ROOT / "datasets" / "raw" / "kitsune"
DATASETS_PROCESSED = PROJECT_ROOT / "datasets" / "processed" / "Kitsune"

# Configuration
CONFIG = {
    'n_features': 115,
    'samples_per_class': 7000,       # 7K per class → 42K binary (21K+21K), 21K multiclass
    'random_state': 42,
    'outlier_zscore_threshold': 3,
}

# Feature column names
FEATURE_NAMES = [f'feature_{i}' for i in range(115)]


# ============================================================================
# DATA LOADING
# ============================================================================

def load_attack_data(attack_name: str, config: dict):
    """Load features and labels for a specific attack."""
    folder = DATASETS_RAW / config['folder']
    
    if not folder.exists():
        console.print(f"[red]❌ Folder not found: {folder}[/red]")
        return None, None
    
    # Find CSV files
    dataset_files = list(folder.glob('*_dataset.csv'))
    labels_files = list(folder.glob('*_labels.csv'))
    
    if not dataset_files or not labels_files:
        console.print(f"[red]❌ Missing CSV files in {folder}[/red]")
        return None, None
    
    console.print(f"[cyan]  Loading {attack_name}...[/cyan]")
    
    # Read features (no header, 115 columns) - C engine is fastest
    console.print(f"[yellow]    Loading features (large file, please wait)...[/yellow]")
    features_df = pd.read_csv(dataset_files[0], header=None, names=FEATURE_NAMES)
    console.print(f"[green]    ✓ Features loaded: {len(features_df):,} rows[/green]")
    
    # Read labels (HAS header row with index column)
    # Format: ",x\n1,0\n2,0\n..." where x is the label column (0=benign, 1=malicious)
    labels_df = pd.read_csv(labels_files[0], index_col=0)
    labels_df.columns = ['label']  # Rename 'x' to 'label'
    console.print(f"[green]    ✓ Labels loaded: {len(labels_df):,} rows[/green]")
    
    # Ensure same length - truncate to minimum if mismatch
    min_len = min(len(features_df), len(labels_df))
    if len(features_df) != len(labels_df):
        console.print(f"[yellow]    ⚠ Length mismatch: features={len(features_df):,}, labels={len(labels_df):,}[/yellow]")
        console.print(f"[yellow]    ⚠ Truncating to {min_len:,}[/yellow]")
        features_df = features_df.iloc[:min_len]
        labels_df = labels_df.iloc[:min_len]
    
    n_benign = (labels_df['label'] == 0).sum()
    n_attack = (labels_df['label'] == 1).sum()
    
    console.print(f"[green]    ✓ Total: {len(features_df):,} | Benign: {n_benign:,} | Attack: {n_attack:,}[/green]")
    
    return features_df, labels_df['label']


# ============================================================================
# PREPROCESSING
# ============================================================================

def clean_data(df: pd.DataFrame, name: str) -> pd.DataFrame:
    """Drop nulls, infinities, and Z-score outliers."""
    initial = len(df)
    
    # Drop nulls
    df = df.dropna()
    after_nulls = len(df)
    
    # Drop infinities
    df = df.replace([np.inf, -np.inf], np.nan).dropna()
    after_inf = len(df)
    
    # Z-score outlier removal (on features only)
    z_scores = np.abs(stats.zscore(df[FEATURE_NAMES].values, nan_policy='omit'))
    mask = (z_scores < CONFIG['outlier_zscore_threshold']).all(axis=1)
    df = df[mask].reset_index(drop=True)
    final = len(df)
    
    console.print(f"  {name}: {initial:,} → {final:,} ({final/initial*100:.1f}% retained)")
    
    return df


# ============================================================================
# MAIN PIPELINE
# ============================================================================

def main():
    """Main preprocessing pipeline."""
    console.print(Panel.fit(
        "[bold blue]📦 KITSUNE DATA PREPROCESSING[/bold blue]\n\n"
        "Creates processed parquet files for training.\n"
        "Run ONCE, then training can be run multiple times.",
        border_style="blue"
    ))
    
    start_time = time.time()
    
    DATASETS_PROCESSED.mkdir(parents=True, exist_ok=True)
    
    # ========================================================================
    # STEP 1: Load Raw Data
    # ========================================================================
    
    console.print("\n[bold]Step 1: Loading Raw Data[/bold]")
    
    all_benign = []
    all_attacks = {}
    
    for attack_name, config in ATTACK_CONFIG.items():
        features, labels = load_attack_data(attack_name, config)
        
        if features is None:
            continue
        
        # Reset indices to ensure alignment
        features = features.reset_index(drop=True)
        labels = labels.reset_index(drop=True)
        
        # Separate benign and malicious using .values for positional indexing
        benign_mask = (labels == 0).values
        attack_mask = (labels == 1).values
        
        # Benign samples
        benign_df = features[benign_mask].copy()
        benign_df['attack_type'] = 'Benign'
        benign_df['is_malicious'] = 0
        all_benign.append(benign_df)
        
        # Attack samples
        attack_df = features[attack_mask].copy()
        attack_df['attack_type'] = config['label']
        attack_df['is_malicious'] = 1
        all_attacks[config['label']] = attack_df
    
    # Combine all benign
    all_benign_df = pd.concat(all_benign, ignore_index=True)
    
    console.print(f"\n[green]  Total benign available: {len(all_benign_df):,}[/green]")
    for label, df in all_attacks.items():
        console.print(f"[green]  {label} attacks: {len(df):,}[/green]")
    
    # ========================================================================
    # STEP 2: Create Balanced Datasets
    # ========================================================================
    
    console.print("\n[bold]Step 2: Creating Balanced Datasets[/bold]")
    
    samples_per_class = CONFIG['samples_per_class']
    
    # --- Stage 1: Binary Dataset (Benign vs Malicious) ---
    console.print(f"\n  [cyan]Stage 1 Binary: {samples_per_class:,} per attack type[/cyan]")
    
    # Sample benign to match total malicious
    n_benign_needed = samples_per_class * len(ATTACK_CONFIG)
    n_benign = min(n_benign_needed, len(all_benign_df))
    benign_sample = all_benign_df.sample(n=n_benign, random_state=CONFIG['random_state'])
    
    # Sample from each attack
    malicious_samples = []
    for attack_label, attack_df in all_attacks.items():
        n_samples = min(samples_per_class, len(attack_df))
        sampled = attack_df.sample(n=n_samples, random_state=CONFIG['random_state'])
        malicious_samples.append(sampled)
        console.print(f"    {attack_label}: {n_samples:,}")
    
    malicious_sample = pd.concat(malicious_samples, ignore_index=True)
    
    # Combine and shuffle
    binary_df = pd.concat([benign_sample, malicious_sample], ignore_index=True)
    binary_df = binary_df.sample(frac=1, random_state=CONFIG['random_state']).reset_index(drop=True)
    
    console.print(f"  [green]Binary dataset: {len(binary_df):,} total[/green]")
    console.print(f"    Benign: {(binary_df['is_malicious'] == 0).sum():,}")
    console.print(f"    Malicious: {(binary_df['is_malicious'] == 1).sum():,}")
    
    # --- Stage 2: Attack Dataset (Multi-class, malicious only) ---
    console.print(f"\n  [cyan]Stage 2 Attack: {samples_per_class:,} per attack type[/cyan]")
    
    attack_samples = []
    for attack_label, attack_df in all_attacks.items():
        n_samples = min(samples_per_class, len(attack_df))
        sampled = attack_df.sample(n=n_samples, random_state=CONFIG['random_state'])
        attack_samples.append(sampled)
        console.print(f"    {attack_label}: {n_samples:,}")
    
    attack_class_df = pd.concat(attack_samples, ignore_index=True)
    attack_class_df = attack_class_df.sample(frac=1, random_state=CONFIG['random_state']).reset_index(drop=True)
    
    console.print(f"  [green]Attack dataset: {len(attack_class_df):,} total[/green]")
    
    # ========================================================================
    # STEP 3: Clean Data (Nulls, Infinities, Outliers)
    # ========================================================================
    
    console.print("\n[bold]Step 3: Cleaning Data[/bold]")
    
    binary_df = clean_data(binary_df, "Binary dataset")
    attack_class_df = clean_data(attack_class_df, "Attack dataset")
    
    # ========================================================================
    # STEP 4: Scale Features (MinMaxScaler)
    # ========================================================================
    
    console.print("\n[bold]Step 4: Scaling Features (MinMax 0-1)[/bold]")
    
    scaler = MinMaxScaler()
    
    # Fit on binary dataset (has both benign and malicious)
    scaler.fit(binary_df[FEATURE_NAMES])
    
    # Transform both datasets
    binary_df[FEATURE_NAMES] = scaler.transform(binary_df[FEATURE_NAMES])
    attack_class_df[FEATURE_NAMES] = scaler.transform(attack_class_df[FEATURE_NAMES])
    
    console.print(f"  [green]✓ MinMaxScaler fit on {len(binary_df):,} samples[/green]")
    
    # ========================================================================
    # STEP 5: Save Processed Data
    # ========================================================================
    
    console.print("\n[bold]Step 5: Saving Processed Data[/bold]")
    
    # Save binary dataset
    binary_path = DATASETS_PROCESSED / "binary_dataset.parquet"
    binary_df.to_parquet(binary_path, index=False)
    console.print(f"  [green]✓ {binary_path.name} ({binary_path.stat().st_size / 1024 / 1024:.2f} MB)[/green]")
    
    # Save attack dataset
    attack_path = DATASETS_PROCESSED / "attack_dataset.parquet"
    attack_class_df.to_parquet(attack_path, index=False)
    console.print(f"  [green]✓ {attack_path.name} ({attack_path.stat().st_size / 1024 / 1024:.2f} MB)[/green]")
    
    # Save scaler
    scaler_path = DATASETS_PROCESSED / "scaler.joblib"
    joblib.dump(scaler, scaler_path)
    console.print(f"  [green]✓ {scaler_path.name}[/green]")
    
    # Save metadata
    metadata = {
        'created': datetime.now().isoformat(),
        'n_features': 115,
        'feature_names': FEATURE_NAMES,
        'binary_dataset': {
            'samples': len(binary_df),
            'benign': int((binary_df['is_malicious'] == 0).sum()),
            'malicious': int((binary_df['is_malicious'] == 1).sum()),
        },
        'attack_dataset': {
            'samples': len(attack_class_df),
            'classes': list(all_attacks.keys()),
            'per_class': {label: int((attack_class_df['attack_type'] == label).sum()) 
                          for label in all_attacks.keys()},
        },
        'preprocessing': {
            'scaling': 'MinMaxScaler (0-1)',
            'outlier_removal': f'Z-score > {CONFIG["outlier_zscore_threshold"]}',
            'random_state': CONFIG['random_state'],
        },
    }
    
    metadata_path = DATASETS_PROCESSED / "metadata.json"
    with open(metadata_path, 'w') as f:
        json.dump(metadata, f, indent=2)
    console.print(f"  [green]✓ {metadata_path.name}[/green]")
    
    # ========================================================================
    # Summary
    # ========================================================================
    
    total_time = time.time() - start_time
    
    console.print(Panel.fit(
        f"[bold green]✅ Preprocessing Complete![/bold green]\n\n"
        f"[cyan]Time: {total_time:.2f}s[/cyan]\n\n"
        f"[bold]Files Created:[/bold]\n"
        f"  • binary_dataset.parquet ({len(binary_df):,} samples)\n"
        f"  • attack_dataset.parquet ({len(attack_class_df):,} samples)\n"
        f"  • scaler.joblib\n"
        f"  • metadata.json\n\n"
        f"[yellow]Next: python backend/ids/models/kitsune_train_stacked.py[/yellow]",
        border_style="green"
    ))


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        console.print("\n[yellow]Preprocessing interrupted[/yellow]")
        sys.exit(1)
    except Exception as e:
        console.print(f"\n[red]❌ Error: {e}[/red]")
        import traceback
        traceback.print_exc()
        sys.exit(1)
