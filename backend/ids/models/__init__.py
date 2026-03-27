"""
AEGIS IDS - Model Registry
Centralized model loading and management
"""

from pathlib import Path
from typing import Optional
import joblib

# Import custom model classes for unpickling
import sklearn
import numpy as np
from backend.ids.models.doh_model import BalancedStackedRF  # noqa: F401


class ModelRegistry:
    """Singleton registry for loaded ML models"""
    
    def __init__(self):
        self.syn_xgb = None
        self.syn_label_encoder = None
        self.syn_classes = None
        
        self.mitm_xgb = None
        self.mitm_label_encoder = None
        self.mitm_classes = None

        # DoH (replaces old binary dns_ensemble)
        self.doh_stacked_rf = None
        self.doh_label_encoder = None
        self.doh_classes = None
    
    def load_models(self):
        """Load all available models with robust error reporting"""
        print(f"[ModelRegistry] Initializing logic (Sklearn: {sklearn.__version__}, Joblib: {joblib.__version__})")
        
        # Load SYN model
        syn_path = Path(__file__).parent.parent.parent.parent / "artifacts" / "Syn" / "xgb_baseline.joblib"
        if syn_path.exists():
            try:
                print(f"  Loading SYN model from {syn_path}")
                syn_dict = joblib.load(syn_path)
                self.syn_xgb = syn_dict['model']
                self.syn_label_encoder = syn_dict['label_encoder']
                self.syn_classes = syn_dict['label_encoder'].classes_
                print(f"  [OK] SYN model loaded ({len(self.syn_classes)} classes)")
            except Exception as e:
                print(f"  [ERROR] FAILED to load SYN model: {e}")
        else:
            print(f"  [WARN] SYN model not found at {syn_path}")
        
        # Load MITM model
        mitm_path = Path(__file__).parent.parent.parent.parent / "artifacts" / "mitm_arp" / "xgb_baseline.joblib"
        if mitm_path.exists():
            try:
                print(f"  Loading MITM model from {mitm_path}")
                mitm_dict = joblib.load(mitm_path)
                self.mitm_xgb = mitm_dict['model']
                self.mitm_label_encoder = mitm_dict['label_encoder']
                self.mitm_classes = mitm_dict['label_encoder'].classes_
                print(f"  [OK] MITM model loaded ({len(self.mitm_classes)} classes)")
            except Exception as e:
                print(f"  [ERROR] FAILED to load MITM model: {e}")
        else:
            print(f"  [WARN] MITM model not found at {mitm_path}")
        
        # Load DoH Stacked RF model (replaces old DNS ensemble)
        doh_path = Path(__file__).parent.parent.parent.parent / "artifacts" / "DoH" / "stacked_rf_model.joblib"
        if doh_path.exists():
            try:
                print(f"  Loading DoH Stacked RF model from {doh_path}")
                doh_dict = joblib.load(doh_path)
                self.doh_stacked_rf = doh_dict['model']
                self.doh_label_encoder = doh_dict['label_encoder']
                self.doh_classes = doh_dict['label_encoder'].classes_.tolist()
                print(f"  [OK] DoH model loaded ({len(self.doh_classes)} classes: {self.doh_classes})")
            except Exception as e:
                print(f"  [ERROR] FAILED to load DoH model: {e}")
        else:
            print(f"  [WARN] DoH model not found at {doh_path}")
        
        print("[ModelRegistry] Model loading complete\n")
    
    def get_model(self, attack_type: str):
        """Get model by attack type"""
        if attack_type == "Syn":
            return self.syn_xgb, self.syn_label_encoder, self.syn_classes
        elif attack_type == "mitm_arp":
            return self.mitm_xgb, self.mitm_label_encoder, self.mitm_classes
        elif attack_type == "doh":
            return self.doh_stacked_rf, self.doh_label_encoder, self.doh_classes
        return None, None, None


# Singleton instance
models = ModelRegistry()
