import logging
import os
from typing import Any, Dict, List, Optional

import joblib
import numpy as np

from backend.app.core.config import settings
from backend.app.ml.feature_engineering import extract_features_from_event
from backend.app.ml.v2_evaluator import (
    V2_ARTIFACT_DIR,
    V2_MODEL_VERSION,
    V2CandidateEvaluator,
)

logger = logging.getLogger("cyberguard.ml.predict")

MODELS_DIR = os.path.join(os.path.dirname(__file__), "models")
V1_MODEL_VERSION = "v1.0.0"


def _normalize_model_version(version: Optional[str]) -> str:
    raw = (version or "v1").strip().lower()
    if raw in ("v1", "1", "v1.0", "v1.0.0"):
        return "v1"
    if raw in ("v2", "2", "v2.0", "v2.0.0"):
        return "v2"
    raise ValueError(f"Unsupported ML model version '{version}'. Allowed: 'v1', 'v2'.")


class MLPredictionService:
    """
    Version-aware ML prediction service.
    - V1 (`v1.0.0`) remains the default production model.
    - V2 (`v2.0.0`) can be selected explicitly in integration/testing mode or invoked
      non-destructively in shadow comparison mode alongside authoritative V1.
    """

    def __init__(
        self,
        model_version: Optional[str] = None,
        shadow_mode: Optional[bool] = None,
        models_dir: Optional[str] = None,
        v2_artifacts_dir: Optional[str] = None,
    ):
        self.models_dir = models_dir or MODELS_DIR
        self.v2_artifacts_dir = v2_artifacts_dir or V2_ARTIFACT_DIR

        # V1 model state (always kept ready as fallback)
        self.rf_model = None
        self.iso_forest = None
        self.scaler = None
        self.v1_loaded = False
        self.v1_load_error: Optional[str] = None

        # V2 candidate state (loaded only when V2 or shadow mode is enabled/requested)
        self.v2_evaluator: Optional[V2CandidateEvaluator] = None

        self.shadow_mode: bool = (
            bool(shadow_mode)
            if shadow_mode is not None
            else bool(getattr(settings, "ML_SHADOW_MODE", False))
        )

        configured_version = (
            model_version
            if model_version is not None
            else getattr(settings, "ML_MODEL_VERSION", "v1")
        )
        self.config_error: Optional[str] = None
        try:
            self.active_version = _normalize_model_version(configured_version)
        except ValueError as exc:
            self.active_version = "invalid"
            self.config_error = str(exc)

        self.is_loaded = False
        self._load_models()

    def _load_v1_models(self) -> bool:
        try:
            rf_path = os.path.join(self.models_dir, "rf_classifier.joblib")
            if_path = os.path.join(self.models_dir, "iso_forest.joblib")
            scaler_path = os.path.join(self.models_dir, "feature_scaler.joblib")

            missing = [
                name
                for name, p in (
                    ("rf_classifier.joblib", rf_path),
                    ("iso_forest.joblib", if_path),
                    ("feature_scaler.joblib", scaler_path),
                )
                if not os.path.exists(p)
            ]
            if missing:
                self.rf_model = None
                self.iso_forest = None
                self.scaler = None
                self.v1_loaded = False
                self.v1_load_error = f"Missing required V1 artifacts: {', '.join(missing)}"
                return False

            self.rf_model = joblib.load(rf_path)
            self.iso_forest = joblib.load(if_path)
            self.scaler = joblib.load(scaler_path)
            self.v1_loaded = True
            self.v1_load_error = None
            return True
        except Exception as exc:
            logger.error(f"Error loading V1 ML models ({type(exc).__name__})")
            self.rf_model = None
            self.iso_forest = None
            self.scaler = None
            self.v1_loaded = False
            self.v1_load_error = f"Failed to load V1 artifacts ({type(exc).__name__})."
            return False

    def _ensure_v2_evaluator(self, force_reload: bool = False) -> V2CandidateEvaluator:
        if self.v2_evaluator is None or force_reload:
            self.v2_evaluator = V2CandidateEvaluator(artifacts_dir=self.v2_artifacts_dir)
        return self.v2_evaluator

    def _sync_active_loaded_flag(self) -> None:
        if self.active_version == "v1":
            self.is_loaded = self.v1_loaded
        elif self.active_version == "v2":
            self.is_loaded = bool(self.v2_evaluator is not None and self.v2_evaluator.is_loaded)
        else:
            self.is_loaded = False

    def _load_models(self) -> None:
        # Always attempt V1 load so safe V1 fallback remains ready even when V2 is tested
        self._load_v1_models()

        if self.active_version == "v2" or self.shadow_mode:
            self._ensure_v2_evaluator(force_reload=True)

        self._sync_active_loaded_flag()

    def select_model_version(self, version: str, force_reload: bool = True) -> Dict[str, Any]:
        """
        Explicitly selects `'v1'` or `'v2'` for the active runtime service.
        V1 remains loaded and available as an immediate rollback target even if V2 fails.
        """
        normalized = _normalize_model_version(version)
        self.config_error = None

        if normalized == "v1":
            if force_reload or not self.v1_loaded:
                self._load_v1_models()
            self.active_version = "v1"
        else:
            if not self.v1_loaded:
                self._load_v1_models()
            self._ensure_v2_evaluator(force_reload=force_reload)
            self.active_version = "v2"

        self._sync_active_loaded_flag()
        return self.get_status()

    def set_shadow_mode(self, enabled: bool) -> Dict[str, Any]:
        self.shadow_mode = bool(enabled)
        if self.shadow_mode:
            self._ensure_v2_evaluator(force_reload=False)
        return self.get_status()

    def rollback_to_v1(self) -> Dict[str, Any]:
        """
        Explicitly switches back from V2 testing mode to V1 while preserving V2 artifacts on disk.
        """
        self.active_version = "v1"
        self.config_error = None
        if not self.v1_loaded:
            self._load_v1_models()
        self._sync_active_loaded_flag()
        return {
            "rolled_back_to": "v1",
            "active_version": self.active_version,
            "model_version": V1_MODEL_VERSION,
            "v1_loaded": self.v1_loaded,
            "v2_artifacts_preserved": os.path.exists(
                os.path.join(self.v2_artifacts_dir, "rf_pipeline.joblib")
            )
            and os.path.exists(os.path.join(self.v2_artifacts_dir, "iso_pipeline.joblib")),
        }

    def get_status(self) -> Dict[str, Any]:
        v2_loaded = bool(self.v2_evaluator is not None and self.v2_evaluator.is_loaded)
        v2_error = self.v2_evaluator.load_error if self.v2_evaluator is not None else None
        active_ver_label = (
            V1_MODEL_VERSION
            if self.active_version == "v1"
            else (V2_MODEL_VERSION if self.active_version == "v2" else "invalid")
        )
        return {
            "active_version": self.active_version,
            "model_version": active_ver_label,
            "is_loaded": self.is_loaded,
            "v1_loaded": self.v1_loaded,
            "v1_error": self.v1_load_error,
            "v2_loaded": v2_loaded,
            "v2_error": v2_error,
            "shadow_mode": self.shadow_mode,
            "config_error": self.config_error,
        }

    def _unavailable_response(
        self,
        model_version: str,
        service_status: str,
        error_msg: str,
    ) -> Dict[str, Any]:
        """Never fabricates 'Normal' when models are missing or inference fails."""
        return {
            "model_version": model_version,
            "model_available": False,
            "service_status": service_status,
            "error": error_msg,
            "prediction": "Unavailable",
            "attack_type": None,
            "confidence": None,
            "is_anomaly": None,
            "anomaly_score": None,
            "is_suspicious": None,
            "rf_predicted_class": None,
            "rf_confidence": None,
            "iso_anomaly_score": None,
            "iso_anomaly_threshold": None,
            "iso_anomaly_decision": None,
            "combined_verdict": None,
        }

    def _predict_v1(self, event: Dict[str, Any], history: Optional[List[Dict[str, Any]]] = None) -> Dict[str, Any]:
        if not self.v1_loaded:
            self._load_v1_models()

        if not self.v1_loaded or self.rf_model is None or self.iso_forest is None or self.scaler is None:
            return self._unavailable_response(
                model_version=V1_MODEL_VERSION,
                service_status="MODELS_UNAVAILABLE",
                error_msg=self.v1_load_error or "V1 model artifacts unavailable.",
            )

        try:
            features = extract_features_from_event(event, history)
            features_scaled = self.scaler.transform(features)

            rf_pred = str(self.rf_model.predict(features_scaled)[0])
            rf_proba = self.rf_model.predict_proba(features_scaled)[0]
            max_idx = int(np.argmax(rf_proba))
            confidence = float(rf_proba[max_idx])

            decision = float(self.iso_forest.decision_function(features_scaled)[0])
            normalized_anomaly_score = float(np.clip(0.5 - (decision * 1.5), 0.05, 0.99))

            is_anomaly = bool(decision < 0 or normalized_anomaly_score >= 0.60 or rf_pred != "Normal")
            is_suspicious = bool(rf_pred != "Normal" or is_anomaly or confidence < 0.6)

            return {
                "model_version": V1_MODEL_VERSION,
                "model_available": True,
                "service_status": "ACTIVE",
                "prediction": "Suspicious" if is_suspicious else "Normal",
                "attack_type": rf_pred,
                "confidence": round(confidence, 4),
                "is_anomaly": is_anomaly,
                "anomaly_score": round(normalized_anomaly_score, 4),
                "is_suspicious": is_suspicious,
            }
        except Exception as exc:
            return self._unavailable_response(
                model_version=V1_MODEL_VERSION,
                service_status="PREDICTION_FAILED",
                error_msg=f"V1 inference failed ({type(exc).__name__}).",
            )

    def _predict_v2(self, event: Dict[str, Any], history: Optional[List[Dict[str, Any]]] = None) -> Dict[str, Any]:
        evaluator = self._ensure_v2_evaluator(force_reload=False)
        v2_res = evaluator.evaluate_event(event, history=history)
        self._sync_active_loaded_flag()

        if v2_res.get("service_status") != "CANDIDATE_V2_ACTIVE_FOR_EVALUATION":
            return self._unavailable_response(
                model_version=V2_MODEL_VERSION,
                service_status=str(v2_res.get("service_status") or "MODELS_UNAVAILABLE"),
                error_msg=str(v2_res.get("error") or "V2 artifacts unavailable."),
            )

        rf_cls = v2_res["rf_predicted_class"]
        rf_conf = v2_res["rf_confidence"]
        iso_score = v2_res["iso_anomaly_score"]
        iso_thr = v2_res["iso_anomaly_threshold"]
        iso_anom = v2_res["iso_anomaly_decision"]
        combined = v2_res["combined_interpretation"]
        verdict = combined["combined_verdict"]
        alert_recommended = bool(combined["alert_recommended"])

        if verdict == "BEHAVIORAL_ANOMALY_REVIEW":
            pred_label = "Behavioral Anomaly Review"
        elif alert_recommended:
            pred_label = "Suspicious"
        else:
            pred_label = "Normal"

        return {
            "model_version": V2_MODEL_VERSION,
            "model_available": True,
            "service_status": "ACTIVE",
            "candidate_status": v2_res["service_status"],
            # Independent V2 fields
            "rf_predicted_class": rf_cls,
            "rf_confidence": rf_conf,
            "rf_probabilities": v2_res["rf_probabilities"],
            "iso_raw_decision": v2_res["iso_raw_decision"],
            "iso_anomaly_score": iso_score,
            "iso_anomaly_threshold": iso_thr,
            "iso_anomaly_decision": iso_anom,
            "iso_score_is_calibrated_probability": False,
            "combined_verdict": verdict,
            "combined_interpretation": combined,
            # Backward-compatible API fields without mixing RF & IsoForest decisions
            "prediction": pred_label,
            "attack_type": rf_cls,
            "confidence": rf_conf,
            "is_anomaly": iso_anom,
            "anomaly_score": iso_score,
            "is_suspicious": alert_recommended,
        }

    def predict_event(self, event: Dict[str, Any], history: Optional[List[Dict[str, Any]]] = None) -> Dict[str, Any]:
        """
        Runs prediction using the currently selected model version (`v1` default, or `v2`).
        Missing/corrupt models never silently default to 'Normal'.
        """
        if self.active_version == "v1":
            return self._predict_v1(event, history=history)
        if self.active_version == "v2":
            return self._predict_v2(event, history=history)
        return self._unavailable_response(
            model_version="invalid",
            service_status="MODELS_UNAVAILABLE",
            error_msg=self.config_error or "Invalid model version configuration.",
        )

    def predict_with_shadow(
        self,
        event: Dict[str, Any],
        v1_history: Optional[List[Dict[str, Any]]] = None,
        v2_history: Optional[List[Dict[str, Any]]] = None,
        force_shadow: Optional[bool] = None,
    ) -> Dict[str, Any]:
        """
        Executes authoritative prediction and, when shadow mode is active under V1,
        independently runs V2 side-by-side without altering authoritative V1 outputs.
        """
        primary = self.predict_event(event, history=v1_history)
        run_shadow = self.shadow_mode if force_shadow is None else bool(force_shadow)

        if not run_shadow or self.active_version != "v1":
            return {"primary": primary, "shadow_comparison": None}

        try:
            evaluator = self._ensure_v2_evaluator(force_reload=False)
            v2_raw = evaluator.evaluate_event(event, history=v2_history)
            if v2_raw.get("service_status") == "CANDIDATE_V2_ACTIVE_FOR_EVALUATION":
                v2_combined = v2_raw["combined_interpretation"]
                v2_summary = {
                    "model_version": V2_MODEL_VERSION,
                    "model_available": True,
                    "service_status": v2_raw["service_status"],
                    "rf_predicted_class": v2_raw["rf_predicted_class"],
                    "rf_confidence": v2_raw["rf_confidence"],
                    "iso_anomaly_score": v2_raw["iso_anomaly_score"],
                    "iso_anomaly_threshold": v2_raw["iso_anomaly_threshold"],
                    "iso_anomaly_decision": v2_raw["iso_anomaly_decision"],
                    "iso_score_is_calibrated_probability": False,
                    "combined_verdict": v2_combined["combined_verdict"],
                    "alert_recommended": v2_combined["alert_recommended"],
                }
                agreements = {
                    "attack_class_match": primary.get("attack_type") == v2_raw["rf_predicted_class"],
                    "anomaly_flag_match": primary.get("is_anomaly") == v2_raw["iso_anomaly_decision"],
                    "alert_decision_match": primary.get("is_suspicious") == bool(v2_combined["alert_recommended"]),
                }
            else:
                v2_summary = {
                    "model_version": V2_MODEL_VERSION,
                    "model_available": False,
                    "service_status": v2_raw.get("service_status", "MODELS_UNAVAILABLE"),
                    "error": v2_raw.get("error"),
                }
                agreements = None
        except Exception as exc:
            v2_summary = {
                "model_version": V2_MODEL_VERSION,
                "model_available": False,
                "service_status": "PREDICTION_FAILED",
                "error": f"Shadow V2 execution failed ({type(exc).__name__}).",
            }
            agreements = None

        comparison = {
            "primary_model_version": primary.get("model_version", V1_MODEL_VERSION),
            "shadow_model_version": V2_MODEL_VERSION,
            "primary_authoritative": True,
            "v1": {
                "service_status": primary.get("service_status"),
                "attack_type": primary.get("attack_type"),
                "confidence": primary.get("confidence"),
                "is_anomaly": primary.get("is_anomaly"),
                "anomaly_score": primary.get("anomaly_score"),
                "is_suspicious": primary.get("is_suspicious"),
            },
            "v2": v2_summary,
            "agreements": agreements,
            "history_events_used": len(v2_history) if v2_history else 0,
        }
        return {"primary": primary, "shadow_comparison": comparison}


ml_service = MLPredictionService()
