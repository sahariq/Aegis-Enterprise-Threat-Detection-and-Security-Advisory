"""
Kitsune Stacked Model Class Definition
Shared module for training and inference
"""

import numpy as np
from typing import Tuple


class KitsuneStackedModel:
    """Two-stage stacked model for intrusion detection.
    
    Stage 1: Binary classification (Benign vs Malicious)
    Stage 2: Multi-class attack classification (ARP_MitM, SSL_Renegotiation, OS_Scan)
    """
    
    def __init__(self):
        self.stage1_model = None
        self.stage2_model = None
        self.scaler = None
        self.label_encoder = None
        self.selector_stage1 = None    # SelectKBest for stage 1
        self.selector_stage2 = None    # SelectKBest for stage 2
        
    def predict(self, X: np.ndarray) -> Tuple[np.ndarray, np.ndarray]:
        """Two-stage prediction.
        
        Args:
            X: Input features [n_samples, n_features]
            
        Returns:
            Tuple of (is_malicious, attack_types):
            - is_malicious: Binary array [n_samples] (0=benign, 1=malicious)
            - attack_types: String array [n_samples] with attack type labels
        """
        X_scaled = self.scaler.transform(X) if self.scaler else X
        
        # Feature selection for stage 1
        if self.selector_stage1:
            X_s1 = self.selector_stage1.transform(X_scaled)
        else:
            X_s1 = X_scaled
        
        # Stage 1: Binary detection
        is_malicious = self.stage1_model.predict(X_s1)
        
        # Stage 2: Attack classification (only for malicious)
        # Use object dtype to avoid string truncation (numpy <U6 truncates 'OS_Scan' to 'OS_Sca')
        attack_types = np.array(['Benign'] * len(X), dtype=object)
        
        malicious_mask = is_malicious == 1
        if np.any(malicious_mask):
            X_malicious = X_scaled[malicious_mask]
            
            # Feature selection for stage 2
            if self.selector_stage2:
                X_malicious = self.selector_stage2.transform(X_malicious)
            
            attack_codes = self.stage2_model.predict(X_malicious)
            attack_labels = self.label_encoder.inverse_transform(attack_codes)
            attack_types[malicious_mask] = attack_labels
        
        return is_malicious, attack_types
    
    def predict_proba(self, X: np.ndarray) -> Tuple[np.ndarray, np.ndarray]:
        """Two-stage prediction with probabilities.
        
        Args:
            X: Input features [n_samples, n_features]
        
        Returns:
            Tuple of (stage1_proba, stage2_proba):
            - stage1_proba: Binary detection probabilities [n_samples, 2]
            - stage2_proba: Attack type probabilities [n_samples, n_classes]
        """
        X_scaled = self.scaler.transform(X) if self.scaler else X
        
        # Feature selection for stage 1
        if self.selector_stage1:
            X_s1 = self.selector_stage1.transform(X_scaled)
        else:
            X_s1 = X_scaled
        
        # Stage 1: Binary detection probabilities
        stage1_proba = self.stage1_model.predict_proba(X_s1)
        
        # Stage 2: Attack classification probabilities
        n_classes = len(self.label_encoder.classes_)
        stage2_proba = np.zeros((len(X), n_classes))
        
        # Get binary predictions for routing
        is_malicious = self.stage1_model.predict(X_s1)
        malicious_mask = is_malicious == 1
        
        if np.any(malicious_mask):
            X_malicious = X_scaled[malicious_mask]
            
            # Feature selection for stage 2
            if self.selector_stage2:
                X_malicious = self.selector_stage2.transform(X_malicious)
            
            attack_proba = self.stage2_model.predict_proba(X_malicious)
            stage2_proba[malicious_mask] = attack_proba
        
        return stage1_proba, stage2_proba
    
    def __repr__(self):
        """String representation."""
        return (f"KitsuneStackedModel("
                f"stage1={type(self.stage1_model).__name__}, "
                f"stage2={type(self.stage2_model).__name__}, "
                f"classes={len(self.label_encoder.classes_) if self.label_encoder else 0})")
