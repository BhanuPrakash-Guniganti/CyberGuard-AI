"""
CyberGuard AI — Phase 4 Independent V2 Candidate Evaluation Module.

Provides standalone evaluation for the unactivated V2 candidate models
(`rf_pipeline.joblib` and `iso_pipeline.joblib`) under `backend/app/ml/models/v2.0.0/`
without modifying or activating the production V1 `predict.py` path.

Key design guarantees:
1. Random Forest classification and Isolation Forest anomaly detection are
   computed strictly independently.
2. Isolation Forest raw `decision_function` (positive = inlier, negative = outlier)
   is mapped monotonically via sigmoid(-5.0 * decision) into an uncalibrated
   continuous anomaly severity score in (0.0, 1.0) (higher = more anomalous).
3. Missing model artifacts never silently return a "Normal" prediction.
"""

import json
import math
import os
from typing import Any, Dict, List, Optional

import joblib
import numpy as np

from backend.app.ml.feature_engineering import (
    FEATURE_COLUMNS_V2,
    FEATURE_SCHEMA_VERSION,
    extract_features,
)

V2_ARTIFACT_DIR = os.path.join(os.path.dirname(__file__), "models", "v2.0.0")
V2_MODEL_VERSION = "v2.0.0"
DEFAULT_ANOMALY_THRESHOLD = 0.50
ANOMALY_SCORE_SLOPE = 5.0


class ModelArtifactsUnavailableError(RuntimeError):
    """Raised when required V2 candidate model artifacts cannot be loaded."""


def raw_decision_to_anomaly_score(decision: np.ndarray | float) -> np.ndarray | float:
    """
    Converts sklearn IsolationForest.decision_function output into an uncalibrated
    continuous anomaly severity score in (0.0, 1.0), where higher = more anomalous.

    In scikit-learn IsolationForest:
      - decision_function(X) > 0 indicates inliers (normal behavior).
      - decision_function(X) == 0 is the contamination-calibrated decision boundary.
      - decision_function(X) < 0 indicates outliers (anomalous behavior).

    Mapping: score = 1.0 / (1.0 + exp(5.0 * decision))
      - decision == 0.0 -> score == 0.50
      - decision > 0.0  -> score < 0.50
      - decision < 0.0  -> score > 0.50

    NOTE: This is an uncalibrated heuristic severity transform, NOT a calibrated probability.
    """
    arr = np.asarray(decision, dtype=np.float64)
    clipped = np.clip(ANOMALY_SCORE_SLOPE * arr, -50.0, 50.0)
    scores = 1.0 / (1.0 + np.exp(clipped))
    if np.ndim(decision) == 0:
        return float(scores)
    return scores


def interpret_combined_detection(
    rf_class: str,
    rf_confidence: float,
    is_anomaly: bool,
    anomaly_score: float,
) -> Dict[str, Any]:
    """
    Synthesizes independent supervised (RF) and unsupervised (Isolation Forest)
    outputs without overwriting either model's individual decision.
    """
    rf_is_attack = rf_class != "Normal"

    if rf_is_attack and is_anomaly:
        verdict = "CONFIRMED_THREAT_CONSENSUS"
        priority = "HIGH"
        alert_recommended = True
        explanation = (
            f"Both models flag suspicious activity: Random Forest predicts '{rf_class}' "
            f"(confidence={rf_confidence:.2f}) and Isolation Forest detects an anomaly "
            f"(score={anomaly_score:.2f})."
        )
    elif rf_is_attack and not is_anomaly:
        verdict = "CLASSIFIER_THREAT_INLIER"
        priority = "MEDIUM_HIGH"
        alert_recommended = True
        explanation = (
            f"Random Forest detects '{rf_class}' (confidence={rf_confidence:.2f}), "
            f"while Isolation Forest considers the vector within normal density (score={anomaly_score:.2f}). "
            f"Retain alert to avoid missing known attack signatures."
        )
    elif not rf_is_attack and is_anomaly:
        verdict = "BEHAVIORAL_ANOMALY_REVIEW"
        priority = "MEDIUM"
        alert_recommended = True
        explanation = (
            f"Random Forest predicts 'Normal' (confidence={rf_confidence:.2f}), "
            f"but Isolation Forest flags behavioral novelty (score={anomaly_score:.2f}). "
            f"Escalate for analyst review to catch novel/unseen patterns or unusual benign spikes."
        )
    else:
        verdict = "BENIGN_CONSENSUS"
        priority = "LOW"
        alert_recommended = False
        explanation = (
            f"Both models agree behavior is normal (RF='Normal' {rf_confidence:.2f}, "
            f"IsoForest score={anomaly_score:.2f})."
        )

    return {
        "combined_verdict": verdict,
        "triage_priority": priority,
        "alert_recommended": alert_recommended,
        "explanation": explanation,
    }


class V2CandidateEvaluator:
    """
    Loads and runs V2 candidate pipelines independently from V1 production predict.py.
    """

    def __init__(self, artifacts_dir: str = V2_ARTIFACT_DIR):
        self.artifacts_dir = artifacts_dir
        self.model_version = V2_MODEL_VERSION
        self.schema_version = FEATURE_SCHEMA_VERSION
        self.rf_pipeline = None
        self.iso_pipeline = None
        self.anomaly_threshold = DEFAULT_ANOMALY_THRESHOLD
        self.feature_columns: List[str] = list(FEATURE_COLUMNS_V2)
        self.is_loaded = False
        self.load_error: Optional[str] = None
        self._load_artifacts()

    def _load_artifacts(self) -> None:
        required_files = ("rf_pipeline.joblib", "iso_pipeline.joblib", "feature_schema.json")
        missing = [
            fname for fname in required_files
            if not os.path.exists(os.path.join(self.artifacts_dir, fname))
        ]
        if missing:
            self.rf_pipeline = None
            self.iso_pipeline = None
            self.is_loaded = False
            self.load_error = f"Missing required V2 artifacts: {', '.join(missing)}"
            return

        rf_path = os.path.join(self.artifacts_dir, "rf_pipeline.joblib")
        iso_path = os.path.join(self.artifacts_dir, "iso_pipeline.joblib")
        schema_path = os.path.join(self.artifacts_dir, "feature_schema.json")
        cfg_path = os.path.join(self.artifacts_dir, "training_config.json")

        try:
            with open(schema_path, "r", encoding="utf-8") as f:
                schema = json.load(f)

            if not isinstance(schema, dict):
                raise ValueError("feature_schema.json must be a JSON object.")

            if schema.get("schema_version") != FEATURE_SCHEMA_VERSION:
                self.rf_pipeline = None
                self.iso_pipeline = None
                self.is_loaded = False
                self.load_error = (
                    f"V2 schema version mismatch: expected '{FEATURE_SCHEMA_VERSION}', "
                    f"got '{schema.get('schema_version')}'."
                )
                return

            if schema.get("feature_columns") != list(FEATURE_COLUMNS_V2):
                self.rf_pipeline = None
                self.iso_pipeline = None
                self.is_loaded = False
                self.load_error = "V2 feature_schema.json column order mismatch with FEATURE_COLUMNS_V2."
                return

            rf_pipe = joblib.load(rf_path)
            iso_pipe = joblib.load(iso_path)

            if not hasattr(rf_pipe, "predict_proba") or not hasattr(iso_pipe, "decision_function"):
                self.rf_pipeline = None
                self.iso_pipeline = None
                self.is_loaded = False
                self.load_error = "Loaded V2 pipelines do not expose expected prediction interfaces."
                return

            threshold = DEFAULT_ANOMALY_THRESHOLD
            if os.path.exists(cfg_path):
                with open(cfg_path, "r", encoding="utf-8") as f:
                    cfg = json.load(f)
                iso_cfg = cfg.get("isolation_forest", {}) if isinstance(cfg, dict) else {}
                if "selected_threshold" in iso_cfg:
                    parsed_thr = float(iso_cfg["selected_threshold"])
                    if not math.isfinite(parsed_thr) or not (0.0 < parsed_thr < 1.0):
                        raise ValueError("Invalid isolation_forest.selected_threshold in training_config.json")
                    threshold = parsed_thr

            self.rf_pipeline = rf_pipe
            self.iso_pipeline = iso_pipe
            self.feature_columns = list(schema["feature_columns"])
            self.anomaly_threshold = threshold
            self.is_loaded = True
            self.load_error = None
        except Exception as exc:
            self.rf_pipeline = None
            self.iso_pipeline = None
            self.is_loaded = False
            self.load_error = f"Failed to load V2 artifacts ({type(exc).__name__})."

    def evaluate_event(
        self,
        event: Dict[str, Any],
        history: Optional[List[Dict[str, Any]]] = None,
        threshold: Optional[float] = None,
        raise_on_unavailable: bool = False,
    ) -> Dict[str, Any]:
        """
        Runs independent V2 Random Forest classification and V2 Isolation Forest
        anomaly detection on one event using `extract_features(event, history)`.
        """
        if not self.is_loaded or self.rf_pipeline is None or self.iso_pipeline is None:
            if raise_on_unavailable:
                raise ModelArtifactsUnavailableError(self.load_error or "V2 artifacts unavailable")
            return {
                "model_version": self.model_version,
                "schema_version": self.schema_version,
                "model_available": False,
                "service_status": "MODELS_UNAVAILABLE",
                "error": self.load_error or "V2 artifacts unavailable",
                "rf_predicted_class": None,
                "rf_confidence": None,
                "rf_probabilities": None,
                "iso_raw_decision": None,
                "iso_anomaly_score": None,
                "iso_anomaly_threshold": None,
                "iso_anomaly_decision": None,
                "iso_score_is_calibrated_probability": False,
                "combined_interpretation": None,
            }

        try:
            thr = self.anomaly_threshold if threshold is None else float(threshold)
            vec = extract_features(event, history=history)

            # 1. Independent Supervised Random Forest
            rf_proba = self.rf_pipeline.predict_proba(vec)[0]
            rf_classes = list(self.rf_pipeline.named_steps["classifier"].classes_)
            best_idx = int(np.argmax(rf_proba))
            rf_class = str(rf_classes[best_idx])
            rf_confidence = float(rf_proba[best_idx])
            rf_probs_map = {str(c): round(float(p), 5) for c, p in zip(rf_classes, rf_proba)}

            # 2. Independent Unsupervised Isolation Forest (NEVER inspects rf_class)
            raw_decision = float(self.iso_pipeline.decision_function(vec)[0])
            anomaly_score = float(raw_decision_to_anomaly_score(raw_decision))
            is_anomaly = bool(anomaly_score >= thr)

            # 3. Combined Interpretation
            combined = interpret_combined_detection(
                rf_class=rf_class,
                rf_confidence=rf_confidence,
                is_anomaly=is_anomaly,
                anomaly_score=anomaly_score,
            )

            return {
                "model_version": self.model_version,
                "schema_version": self.schema_version,
                "model_available": True,
                "service_status": "CANDIDATE_V2_ACTIVE_FOR_EVALUATION",
                "rf_predicted_class": rf_class,
                "rf_confidence": round(rf_confidence, 5),
                "rf_probabilities": rf_probs_map,
                "iso_raw_decision": round(raw_decision, 6),
                "iso_anomaly_score": round(anomaly_score, 5),
                "iso_anomaly_threshold": thr,
                "iso_anomaly_decision": is_anomaly,
                "iso_score_is_calibrated_probability": False,
                "combined_interpretation": combined,
            }
        except Exception as exc:
            if raise_on_unavailable:
                raise ModelArtifactsUnavailableError(f"V2 inference failed ({type(exc).__name__})") from exc
            return {
                "model_version": self.model_version,
                "schema_version": self.schema_version,
                "model_available": False,
                "service_status": "PREDICTION_FAILED",
                "error": f"V2 prediction execution failed ({type(exc).__name__}).",
                "rf_predicted_class": None,
                "rf_confidence": None,
                "rf_probabilities": None,
                "iso_raw_decision": None,
                "iso_anomaly_score": None,
                "iso_anomaly_threshold": None,
                "iso_anomaly_decision": None,
                "iso_score_is_calibrated_probability": False,
                "combined_interpretation": None,
            }

