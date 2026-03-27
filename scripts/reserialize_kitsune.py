"""Reserialize Kitsune stacked model into portable components.

Run this in the original training environment where the original
`stacked_kitsune.joblib` was created (so compiled extensions like
`sklearn._loss` are available). The script extracts internal components
and saves them into a directory using standard formats where possible.

Usage:
  python scripts/reserialize_kitsune.py \
      --input artifacts/Kitsune/stacked_kitsune.joblib \
      --output artifacts/Kitsune/portable_v1
"""
import argparse
import json
import os
from pathlib import Path
import joblib


def save_model_component(obj, out_dir: Path, name: str):
    """Save a single model/scaler/selector component.

    For XGBoost estimators, prefer the Booster native save. Otherwise
    fall back to joblib.dump.
    """
    try:
        import xgboost as xgb
    except Exception:
        xgb = None

    target = out_dir / name

    # XGBoost sklearn wrapper
    if xgb is not None:
        # XGBClassifier or similar
        if hasattr(obj, 'get_booster'):
            booster = obj.get_booster()
            booster_path = str(target) + '.xgb'
            booster.save_model(booster_path)
            return {'format': 'xgboost_booster', 'path': os.path.basename(booster_path)}
        # Raw Booster
        if isinstance(obj, xgb.Booster):
            booster_path = str(target) + '.xgb'
            obj.save_model(booster_path)
            return {'format': 'xgboost_booster', 'path': os.path.basename(booster_path)}

    # Fallback: joblib
    joblib_path = str(target) + '.joblib'
    joblib.dump(obj, joblib_path)
    return {'format': 'joblib', 'path': os.path.basename(joblib_path)}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--input', required=True, help='Path to stacked_kitsune.joblib')
    parser.add_argument('--output', required=True, help='Directory to write portable components')
    args = parser.parse_args()

    inp = Path(args.input)
    out = Path(args.output)
    out.mkdir(parents=True, exist_ok=True)

    print(f"Loading stacked model from {inp}")
    stacked = joblib.load(inp)

    meta = {}

    # Stage 1
    if hasattr(stacked, 'stage1_model') and stacked.stage1_model is not None:
        print("Saving stage1_model...")
        meta['stage1_model'] = save_model_component(stacked.stage1_model, out, 'stage1_model')
    else:
        print("No stage1_model found")

    # Stage 2
    if hasattr(stacked, 'stage2_model') and stacked.stage2_model is not None:
        print("Saving stage2_model...")
        meta['stage2_model'] = save_model_component(stacked.stage2_model, out, 'stage2_model')
    else:
        print("No stage2_model found")

    # Scaler
    if hasattr(stacked, 'scaler') and stacked.scaler is not None:
        print("Saving scaler...")
        meta['scaler'] = save_model_component(stacked.scaler, out, 'scaler')

    # Selectors
    if hasattr(stacked, 'selector_stage1') and stacked.selector_stage1 is not None:
        print("Saving selector_stage1...")
        meta['selector_stage1'] = save_model_component(stacked.selector_stage1, out, 'selector_stage1')

    if hasattr(stacked, 'selector_stage2') and stacked.selector_stage2 is not None:
        print("Saving selector_stage2...")
        meta['selector_stage2'] = save_model_component(stacked.selector_stage2, out, 'selector_stage2')

    # Label encoder
    if hasattr(stacked, 'label_encoder') and stacked.label_encoder is not None:
        print("Saving label_encoder...")
        meta['label_encoder'] = save_model_component(stacked.label_encoder, out, 'label_encoder')

    # Save a small wrapper object that records the class names
    meta['saved_from'] = str(inp)
    meta_path = out / 'meta.json'
    with open(meta_path, 'w') as f:
        json.dump(meta, f, indent=2)

    print(f"Reserialization complete. Components written to {out}")
    print(f"Meta file: {meta_path}")


if __name__ == '__main__':
    main()
