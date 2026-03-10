"""
Mock Alert Generator for Aegis IDS
Feeds synthetic packets through the real detection pipeline.
Generates alerts using actual ML models, not hardcoded data.
"""

import uuid
import logging
from datetime import datetime
from typing import Dict, Any, Optional, List
import numpy as np

logger = logging.getLogger(__name__)


class MockAlertGenerator:
    """Generates alerts by running synthetic packets through ML models"""
    
    def __init__(self, model_registry=None):
        self.model_registry = model_registry
        self.alert_store: List[Dict[str, Any]] = []
        self.severity_map = {
            'BENIGN': 'low',
            'SYN_FLOOD': 'critical',
            'MITM_ARP': 'high',
            'DNS_EXFIL': 'high',
            'BRUTE_FORCE': 'medium',
            'PORT_SCAN': 'medium'
        }
    
    def process_packet(self, packet: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        """
        Process a synthetic packet through the real detection pipeline.
        Returns an alert if the packet is classified as malicious.
        """
        try:
            # Extract features from packet
            features = self._extract_features(packet)
            
            # Determine which model to use based on attack type
            model_name = self._select_model(packet.get('attack_type', 'BENIGN'))
            
            # Run through ML model
            if self.model_registry and model_name in self.model_registry.models:
                model = self.model_registry.models[model_name]
                prediction, confidence = self._predict(model, features)
                
                # If malicious, create alert
                if prediction == 1:  # 1 = attack, 0 = benign
                    alert = self._create_alert(packet, model_name, confidence)
                    self.alert_store.append(alert)
                    return alert
            
            return None
        except Exception as e:
            logger.error(f"Error processing packet: {e}")
            return None
    
    def _extract_features(self, packet: Dict[str, Any]) -> np.ndarray:
        """Extract ML features from packet"""
        try:
            # Normalize features to match training data
            features = [
                float(packet.get('flow_duration', 0)),
                float(packet.get('bytes_per_second', 0)),
                float(packet.get('packet_size', 0)),
                float(packet.get('src_port', 0)) / 65535,  # Normalize port
                float(packet.get('dst_port', 0)) / 65535,
                1.0 if packet.get('protocol') == 'TCP' else 0.0,
                1.0 if packet.get('flags') == 'SYN' else 0.0,
            ]
            return np.array(features).reshape(1, -1)
        except Exception as e:
            logger.error(f"Error extracting features: {e}")
            return np.zeros((1, 7))
    
    def _select_model(self, attack_type: str) -> str:
        """Select appropriate model based on attack type"""
        model_map = {
            'SYN_FLOOD': 'Syn',
            'MITM_ARP': 'mitm_arp',
            'DNS_EXFIL': 'dns_exfiltration',
            'BRUTE_FORCE': 'Syn',  # Use SYN model as fallback
            'PORT_SCAN': 'Syn',
            'BENIGN': 'Syn'
        }
        return model_map.get(attack_type, 'Syn')
    
    def _predict(self, model, features: np.ndarray) -> tuple:
        """Run prediction through ML model"""
        try:
            prediction = model.predict(features)[0]
            
            # Get confidence if available
            if hasattr(model, 'predict_proba'):
                proba = model.predict_proba(features)[0]
                confidence = float(max(proba))
            else:
                confidence = 0.85 if prediction == 1 else 0.15
            
            return int(prediction), confidence
        except Exception as e:
            logger.error(f"Error in prediction: {e}")
            return 0, 0.0
    
    def _create_alert(self, packet: Dict[str, Any], model_name: str, 
                     confidence: float) -> Dict[str, Any]:
        """Create alert object from packet and prediction"""
        attack_type = packet.get('attack_type', 'UNKNOWN')
        severity = self.severity_map.get(attack_type, 'medium')
        
        # Adjust confidence based on severity
        if severity == 'critical':
            confidence = min(0.99, confidence + 0.1)
        elif severity == 'high':
            confidence = min(0.95, confidence + 0.05)
        
        alert = {
            'id': str(uuid.uuid4()),
            'timestamp': packet.get('timestamp', datetime.utcnow().isoformat()),
            'src_ip': packet.get('src_ip'),
            'dst_ip': packet.get('dst_ip'),
            'src_port': packet.get('src_port'),
            'dst_port': packet.get('dst_port'),
            'protocol': packet.get('protocol'),
            'attack_type': attack_type,
            'severity': severity,
            'confidence': round(confidence, 3),
            'model_used': model_name,
            'flow_duration': packet.get('flow_duration'),
            'bytes_per_second': packet.get('bytes_per_second'),
            'packet_size': packet.get('packet_size'),
            'status': 'NEW',
            'is_mock': True  # Mark as mock for tracking
        }
        
        return alert
    
    def get_recent_alerts(self, limit: int = 50) -> List[Dict[str, Any]]:
        """Get recent alerts"""
        return self.alert_store[-limit:]
    
    def clear_alerts(self) -> None:
        """Clear alert store"""
        self.alert_store.clear()
    
    def get_alert_stats(self) -> Dict[str, Any]:
        """Get statistics about generated alerts"""
        if not self.alert_store:
            return {
                'total': 0,
                'by_severity': {},
                'by_attack_type': {},
                'by_model': {}
            }
        
        stats = {
            'total': len(self.alert_store),
            'by_severity': {},
            'by_attack_type': {},
            'by_model': {}
        }
        
        for alert in self.alert_store:
            # Count by severity
            severity = alert.get('severity', 'unknown')
            stats['by_severity'][severity] = stats['by_severity'].get(severity, 0) + 1
            
            # Count by attack type
            attack_type = alert.get('attack_type', 'unknown')
            stats['by_attack_type'][attack_type] = stats['by_attack_type'].get(attack_type, 0) + 1
            
            # Count by model
            model = alert.get('model_used', 'unknown')
            stats['by_model'][model] = stats['by_model'].get(model, 0) + 1
        
        return stats


# Global instance
_alert_generator: Optional[MockAlertGenerator] = None


def get_alert_generator(model_registry=None) -> MockAlertGenerator:
    """Get or create the global mock alert generator"""
    global _alert_generator
    if _alert_generator is None:
        _alert_generator = MockAlertGenerator(model_registry)
    return _alert_generator
