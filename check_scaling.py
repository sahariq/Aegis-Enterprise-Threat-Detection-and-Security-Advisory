import pandas as pd
import numpy as np

df = pd.read_parquet('datasets/processed/Kitsune/binary_dataset.parquet')
print(f'Binary dataset: {len(df)} samples')
print(f'\nColumns: {list(df.columns)}')
print(f'\nFirst 3 rows:')
print(df.head(3))

# Check if scaled (should be 0-1)
feature_cols = [c for c in df.columns if c.startswith('feature_')]
print(f'\nFeature count: {len(feature_cols)}')
print(f'\nFirst feature stats:')
print(f'  Min: {df[feature_cols[0]].min()}')
print(f'  Max: {df[feature_cols[0]].max()}')
print(f'  Mean: {df[feature_cols[0]].mean():.4f}')

# Check range across all features
mins = df[feature_cols].min()
maxs = df[feature_cols].max()
print(f'\nAll features min range: {mins.min():.6f} to {mins.max():.6f}')
print(f'All features max range: {maxs.min():.6f} to {maxs.max():.6f}')

if mins.min() >= 0 and maxs.max() <= 1.0:
    print('\n✓ Data is SCALED (0-1 range)')
else:
    print('\n✗ Data is NOT SCALED (outside 0-1 range)')
