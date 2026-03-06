#!/usr/bin/env python3
"""
Kitsune Dataset Preprocessing - Replicating Original Methodology

Follows the EXACT steps from the original Kitsune notebooks:
1. Load raw CSV features + labels
2. Sample balanced data (7K per attack, 21K benign)
3. MinMaxScaler normalization
4. Z-score outlier removal (threshold=3)
5. Save processed datasets

Output files in datasets/processed/Kitsune/:
- binary_dataset.csv (Stage 1: Benign vs Malicious)
- attack_dataset.csv (Stage 2: Multi-class attack types)
"""

import sys
from pathlib import Path
from datetime import datetime

import numpy as np
import pandas as pd
from scipy import stats
from sklearn.preprocessing import MinMaxScaler

from rich.console import Console
from rich.panel import Panel

console = Console()

# Paths
PROJECT_ROOT = Path(__file__).parent.parent.parent.parent
RAW_DIR = PROJECT_ROOT / "datasets" / "raw" / "Kitsune"
PROCESSED_DIR = PROJECT_ROOT / "datasets" / "processed" / "Kitsune"

# Configuration matching user request: 7K per attack
CONFIG = {
    'samples_per_attack': 7000,      # 7K per attack type (7K × 3 = 21K)
    'benign_samples': 21000,         # 21K benign for Stage 1 (balanced)
    'outlier_threshold': 3,          # Z-score threshold for outlier removal
    'random_state': 42,
}

# Attack types with their folder names
ATTACK_CONFIG = {
    'ARP_MitM': 'ARP MitM',
    'SSL_Renegotiation': 'SSL Renegotiation',
    'OS_Scan': 'OS Scan',
}


def load_raw_data():
    """Load raw features and labels from CSV files."""
    console.print("\n[bold cyan]Step 1: Loading raw data...[/bold cyan]")
    
    attack_dfs = []
    benign_dfs = []
    
    for attack_name, folder in ATTACK_CONFIG.items():
        folder_path = RAW_DIR / folder
        features_file = folder_path / f"{attack_name}_dataset.csv"
        labels_file = folder_path / f"{attack_name}_labels.csv"
        
        if not features_file.exists():
            console.print(f"[red]  Missing: {features_file}[/red]")
            continue
        if not labels_file.exists():
            console.print(f"[red]  Missing: {labels_file}[/red]")
            continue
            
        console.print(f"  Loading {attack_name}...")
        
        # Load features (no header)
        features = pd.read_csv(features_file, header=None, low_memory=False)
        features.columns = [f'feature_{i}' for i in range(len(features.columns))]
        
        # Load labels (has header: "", "x")
        labels = pd.read_csv(labels_file, low_memory=False)
        label_values = labels.iloc[:, 1].values  # Second column is the label (0/1)
        
        # Ensure same length
        min_len = min(len(features), len(label_values))
        features = features.iloc[:min_len].copy()
        features['label'] = label_values[:min_len]
        
        # Split benign vs attack
        benign = features[features['label'] == 0].copy()
        attack = features[features['label'] == 1].copy()
        
        console.print(f"    Benign: {len(benign):,} | Attack: {len(attack):,}")
        
        # Sample attack data
        if len(attack) >= CONFIG['samples_per_attack']:
            attack_sample = attack.sample(n=CONFIG['samples_per_attack'], random_state=CONFIG['random_state'])
        else:
            attack_sample = attack.copy()
            console.print(f"    [yellow]Warning: Only {len(attack)} attack samples available[/yellow]")
        
        attack_sample['attack_type'] = attack_name
        attack_dfs.append(attack_sample)
        benign_dfs.append(benign)
    
    if not attack_dfs:
        console.print("[red]No data loaded! Check dataset paths.[/red]")
        sys.exit(1)
    
    # Combine attack data
    all_attacks = pd.concat(attack_dfs, ignore_index=True)
    console.print(f"\n  Total attack samples: {len(all_attacks):,}")
    
    # Sample benign from first dataset (they're all from same network)
    benign_source = benign_dfs[0]
    benign_needed = min(CONFIG['benign_samples'], len(benign_source))
    benign_sample = benign_source.sample(n=benign_needed, random_state=CONFIG['random_state'])
    benign_sample['attack_type'] = 'Benign'
    console.print(f"  Total benign samples: {len(benign_sample):,}")
    
    return all_attacks, benign_sample


def apply_minmax_scaling(df, feature_cols):
    """Apply MinMaxScaler to features (original Kitsune approach)."""
    console.print("\n[bold cyan]Step 2: MinMaxScaler normalization...[/bold cyan]")
    
    scaler = MinMaxScaler()
    df[feature_cols] = scaler.fit_transform(df[feature_cols])
    
    console.print(f"  Scaled {len(feature_cols)} features to [0, 1] range")
    return df, scaler


def remove_outliers_zscore(df, feature_cols, threshold=3):
    """
    Remove outliers using Z-score method (original Kitsune approach).
    
    From original notebook:
    - Z-score measures standard deviations from mean
    - threshold=3 keeps ~99.7% of normal data
    """
    console.print(f"\n[bold cyan]Step 3: Z-score outlier removal (threshold={threshold})...[/bold cyan]")
    
    original_len = len(df)
    
    # Calculate z-scores for feature columns only
    z_scores = np.abs(stats.zscore(df[feature_cols], nan_policy='omit'))
    
    # Keep rows where ALL features have z-score <= threshold
    mask = (z_scores <= threshold).all(axis=1)
    df_clean = df[mask].copy()
    
    removed = original_len - len(df_clean)
    pct_removed = (removed / original_len) * 100
    
    console.print(f"  Original: {original_len:,} rows")
    console.print(f"  Removed:  {removed:,} outliers ({pct_removed:.1f}%)")
    console.print(f"  Remaining: {len(df_clean):,} rows")
    
    return df_clean


def create_binary_dataset(attacks_df, benign_df):
    """Create Stage 1 binary dataset (Benign vs Malicious)."""
    console.print("\n[bold cyan]Creating Binary Dataset (Stage 1)...[/bold cyan]")
    
    # Add binary labels
    attacks = attacks_df.copy()
    benign = benign_df.copy()
    
    attacks['binary_label'] = 1  # Malicious
    benign['binary_label'] = 0  # Benign
    
    # Combine
    combined = pd.concat([attacks, benign], ignore_index=True)
    
    console.print(f"  Malicious: {len(attacks):,}")
    console.print(f"  Benign: {len(benign):,}")
    console.print(f"  Total: {len(combined):,}")
    
    return combined


def create_attack_dataset(attacks_df):
    """Create Stage 2 multi-class dataset (attack types only)."""
    console.print("\n[bold cyan]Creating Attack Dataset (Stage 2)...[/bold cyan]")
    
    for attack_type in attacks_df['attack_type'].unique():
        count = (attacks_df['attack_type'] == attack_type).sum()
        console.print(f"  {attack_type}: {count:,}")
    
    console.print(f"  Total: {len(attacks_df):,}")
    
    return attacks_df


def save_datasets(binary_df, attack_df, scaler):
    """Save processed datasets to CSV."""
    console.print("\n[bold cyan]Step 4: Saving processed datasets...[/bold cyan]")
    
    PROCESSED_DIR.mkdir(parents=True, exist_ok=True)
    
    # Save binary dataset
    binary_path = PROCESSED_DIR / "binary_dataset.csv"
    binary_df.to_csv(binary_path, index=False)
    console.print(f"  Saved: {binary_path}")
    console.print(f"         {len(binary_df):,} rows")
    
    # Save attack dataset
    attack_path = PROCESSED_DIR / "attack_dataset.csv"
    attack_df.to_csv(attack_path, index=False)
    console.print(f"  Saved: {attack_path}")
    console.print(f"         {len(attack_df):,} rows")
    
    # Save scaler for inference
    import joblib
    scaler_path = PROCESSED_DIR / "scaler.joblib"
    joblib.dump(scaler, scaler_path)
    console.print(f"  Saved: {scaler_path}")
    
    # Save config
    config_path = PROCESSED_DIR / "preprocess_config.txt"
    with open(config_path, 'w') as f:
        f.write(f"Preprocessing Configuration\n")
        f.write(f"===========================\n")
        f.write(f"Date: {datetime.now().isoformat()}\n\n")
        for key, val in CONFIG.items():
            f.write(f"{key}: {val}\n")
        f.write(f"\nAttack types: {list(ATTACK_CONFIG.keys())}\n")
        f.write(f"\nBinary dataset: {len(binary_df):,} rows\n")
        f.write(f"Attack dataset: {len(attack_df):,} rows\n")
    console.print(f"  Saved: {config_path}")


def main():
    console.print(Panel.fit(
        "[bold]Kitsune Dataset Preprocessing[/bold]\n\n"
        "Replicating original methodology:\n"
        "  1. Load raw CSV features + labels\n"
        "  2. Sample balanced data\n"
        "  3. MinMaxScaler normalization\n"
        "  4. Z-score outlier removal (threshold=3)\n\n"
        f"Configuration:\n"
        f"  • Samples per attack: {CONFIG['samples_per_attack']:,}\n"
        f"  • Benign samples: {CONFIG['benign_samples']:,}\n"
        f"  • Attack types: {list(ATTACK_CONFIG.keys())}",
        title="🛡️ Preprocessing"
    ))
    
    # Step 1: Load raw data
    attacks_df, benign_df = load_raw_data()
    
    # Get feature columns (all except label/attack_type/binary_label)
    feature_cols = [c for c in attacks_df.columns if c.startswith('feature_')]
    console.print(f"\n  Feature columns: {len(feature_cols)}")
    
    # IMPORTANT: Combine all data BEFORE scaling (like original notebook)
    attacks_df['binary_label'] = 1
    benign_df['binary_label'] = 0
    combined_df = pd.concat([attacks_df, benign_df], ignore_index=True)
    console.print(f"\n  Combined data: {len(combined_df):,} rows")
    
    # Step 2: MinMaxScaler on combined data
    combined_df, scaler = apply_minmax_scaling(combined_df, feature_cols)
    
    # Step 3: Z-score outlier removal on combined data
    combined_clean = remove_outliers_zscore(combined_df, feature_cols, CONFIG['outlier_threshold'])
    
    # Split back into attacks and benign
    attacks_clean = combined_clean[combined_clean['binary_label'] == 1].copy()
    benign_clean = combined_clean[combined_clean['binary_label'] == 0].copy()
    
    console.print(f"\n  After outlier removal:")
    console.print(f"    Attacks: {len(attacks_clean):,}")
    console.print(f"    Benign: {len(benign_clean):,}")
    
    # Create datasets (already have binary_label)
    binary_df = combined_clean.copy()
    attack_df = attacks_clean.copy()
    
    # Save
    save_datasets(binary_df, attack_df, scaler)
    
    # Summary
    console.print("\n" + "="*60)
    console.print("[bold green]PREPROCESSING COMPLETE[/bold green]")
    console.print("="*60)
    console.print(f"\nBinary dataset: {len(binary_df):,} samples")
    console.print(f"  - Benign: {(binary_df['binary_label'] == 0).sum():,}")
    console.print(f"  - Malicious: {(binary_df['binary_label'] == 1).sum():,}")
    console.print(f"\nAttack dataset: {len(attack_df):,} samples")
    for attack_type in sorted(attack_df['attack_type'].unique()):
        count = (attack_df['attack_type'] == attack_type).sum()
        console.print(f"  - {attack_type}: {count:,}")
    
    console.print(f"\nOutput: {PROCESSED_DIR}")


if __name__ == '__main__':
    main()
