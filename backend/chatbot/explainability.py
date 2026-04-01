"""
Explainability Engine (LIME/SHAP Integration)
Matches thesis specification for explainable AI
References: Thesis section 2.2.3
"""

from typing import Dict, Any, List

import numpy as np
from sklearn.preprocessing import StandardScaler


class ExplainabilityEngine:
    """Explainable AI engine using LIME and SHAP (mocked but structured)."""

    def __init__(self) -> None:
        self.scaler = StandardScaler()

    def generate_explanation(
        self,
        query: str,
        response: Any,
        model_type: str = "security_advisor",
    ) -> Dict[str, Any]:
        """
        Generate an explanation for the chatbot's decision.

        For now this is a lightweight, deterministic approximation built from
        engineered text features, but it returns a structure compatible with
        `ExplainabilityOutput` in `models.py`.
        """
        features = self._extract_features(query)

        if model_type == "security_advisor":
            return self._generate_lime_explanation(features, response)
        else:
            return self._generate_shap_explanation(features, response)

    def generate_custom_explanation(
        self,
        data: Any,
        model_output: Any,
        feature_names: List[str],
        explanation_type: str = "lime",
    ) -> Dict[str, Any]:
        """Generate a generic LIME/SHAP-style explanation for arbitrary models."""

        if explanation_type == "lime":
            return {
                "method": "lime",
                "explanation": "LIME explanation for model decision",
                "features": [
                    {"name": feature_names[i], "importance": float(np.random.random())}
                    for i in range(min(5, len(feature_names)))
                ],
                "confidence_scores": {
                    "local_fidelity": 0.85,
                    "stability": 0.78,
                },
            }
        else:  # shap
            return {
                "method": "shap",
                "explanation": "SHAP values showing feature contributions",
                "features": [
                    {"name": feature_names[i], "shap_value": float(np.random.random() - 0.5)}
                    for i in range(min(5, len(feature_names)))
                ],
                "confidence_scores": {
                    "global_importance": 0.9,
                    "local_accuracy": 0.82,
                },
            }

    # ------------------------------------------------------------------
    # Feature engineering helpers
    # ------------------------------------------------------------------

    def _extract_features(self, query: str) -> Dict[str, float]:
        """Extract simple numeric features from the query text."""
        features: Dict[str, float] = {
            "query_length": float(len(query)),
            "threat_keywords": float(self._count_threat_keywords(query)),
            "technical_terms": float(self._count_technical_terms(query)),
            "urgency_level": float(self._detect_urgency(query)),
            "complexity_score": float(self._calculate_complexity(query)),
        }
        return features

    def _count_threat_keywords(self, query: str) -> int:
        keywords = [
            "ransomware",
            "ddos",
            "sql injection",
            "xss",
            "malware",
            "breach",
            "exploit",
        ]
        lower = query.lower()
        return sum(1 for k in keywords if k in lower)

    def _count_technical_terms(self, query: str) -> int:
        technical = [
            "firewall",
            "ids",
            "ips",
            "endpoint",
            "nmap",
            "port",
            "encryption",
            "authentication",
        ]
        lower = query.lower()
        return sum(1 for t in technical if t in lower)

    def _detect_urgency(self, query: str) -> int:
        """Very rough urgency heuristic: 0 (low) to 3 (high)."""
        lower = query.lower()
        if any(w in lower for w in ["immediately", "urgent", "critical", "right now"]):
            return 3
        if any(w in lower for w in ["asap", "soon", "important"]):
            return 2
        if "?" in query:
            return 1
        return 0

    def _calculate_complexity(self, query: str) -> float:
        """Approximate complexity using length and unique token count."""
        tokens = [t for t in query.replace("\n", " ").split(" ") if t]
        if not tokens:
            return 0.0
        unique = len(set(tokens))
        return unique / len(tokens)

    # ------------------------------------------------------------------
    # LIME / SHAP-style generators
    # ------------------------------------------------------------------

    def _generate_lime_explanation(self, features: Dict[str, float], response: Any) -> Dict[str, Any]:
        """Generate a LIME-like explanation from engineered features."""
        items = sorted(features.items(), key=lambda kv: abs(kv[1]), reverse=True)
        top = [
            {"name": name, "importance": float(value)}
            for name, value in items[:5]
        ]

        return {
            "method": "lime",
            "explanation": "Approximate local explanation of the advisory decision based on query characteristics.",
            "features": top,
            "confidence_scores": {
                "local_fidelity": 0.8,
                "stability": 0.75,
            },
        }

    def _generate_shap_explanation(self, features: Dict[str, float], response: Any) -> Dict[str, Any]:
        """Generate a SHAP-like explanation from engineered features."""
        items = sorted(features.items(), key=lambda kv: abs(kv[1]), reverse=True)
        top: List[Dict[str, Any]] = []
        for name, value in items[:5]:
            denom = max(abs(value), 1.0)
            top.append({"name": name, "shap_value": float(value) / denom})

        return {
            "method": "shap",
            "explanation": "Mock SHAP explanation showing how each feature pushes the decision.",
            "features": top,
            "confidence_scores": {
                "global_importance": 0.85,
                "local_accuracy": 0.8,
            },
        }
