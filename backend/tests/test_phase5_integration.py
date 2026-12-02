import hashlib
import json
import os
import shutil
import pytest
from httpx import ASGITransport, AsyncClient

from backend.app.core.config import settings
from backend.app.core.database import DatabaseManager, get_db
from backend.app.main import app
from backend.app.ml.feature_engineering import FEATURE_COLUMNS_V2, FEATURE_SCHEMA_VERSION
from backend.app.ml.history_retriever import filter_entity_history, retrieve_entity_history
from backend.app.ml.predict import MLPredictionService, V1_MODEL_VERSION, V2_MODEL_VERSION, ml_service
from backend.app.ml.v2_evaluator import V2_ARTIFACT_DIR
from backend.scripts.seed_demo_data import build_demo_scenario_events

BACKEND_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
MODELS_DIR = os.path.join(BACKEND_DIR, "app", "ml", "models")

EXPECTED_V1_SHA256 = {
    os.path.join(MODELS_DIR, "feature_scaler.joblib"): "0AAC275A37F6525F49E81DC98F3CFC877A131F171A9C423E9D99979E90474AC7",
    os.path.join(MODELS_DIR, "iso_forest.joblib"): "7D400CDB630205B8106804FABCD6B049F8E254C74DC402C03C3D8683F759B83A",
    os.path.join(MODELS_DIR, "rf_classifier.joblib"): "E5EB37CC1D16F93BCA636832A59605A2DF3D60983AE6EFC75B5C919863BD36A7",
    os.path.join(BACKEND_DIR, "datasets", "security_events_training.csv"): "4D4D97B380EDB03E1399F9866330E50AF811D32F564D1557E991DADE1B87644D",
}


class _IsolatedDbManager(DatabaseManager):
    """In-memory + temp-file isolated DB manager so tests never touch live MongoDB."""

    def __init__(self, tmp_file: str):
        self._tmp_file = tmp_file
        self._storage = {}
        self.is_connected_to_mongo = False
        self.client = None
        self.db = None

    def save(self):
        with open(self._tmp_file, "w", encoding="utf-8") as f:
            json.dump(self._storage, f, indent=2, default=str)


def _sha256_upper(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest().upper()


def test_phase5_version_aware_loading_v1_default_and_v2_explicit():
    assert settings.ML_MODEL_VERSION == "v1"
    assert settings.ML_SHADOW_MODE is False
    assert not os.path.exists(os.path.join(MODELS_DIR, "active.json"))

    # Default V1 instance
    svc_v1 = MLPredictionService()
    status_v1 = svc_v1.get_status()
    assert status_v1["active_version"] == "v1"
    assert status_v1["model_version"] == V1_MODEL_VERSION
    assert status_v1["is_loaded"] is True
    assert status_v1["v1_loaded"] is True
    assert status_v1["shadow_mode"] is False

    # Explicit V2 instance
    svc_v2 = MLPredictionService(model_version="v2")
    status_v2 = svc_v2.get_status()
    assert status_v2["active_version"] == "v2"
    assert status_v2["model_version"] == V2_MODEL_VERSION
    assert status_v2["is_loaded"] is True
    assert status_v2["v2_loaded"] is True
    assert status_v2["v1_loaded"] is True


def test_phase5_missing_and_invalid_artifacts_never_return_normal(tmp_path):
    evt = {
        "timestamp": "2026-09-22T10:02:30Z",
        "event_type": "DNS Query",
        "source_ip": "10.0.1.25",
        "destination_ip": "10.0.1.1",
        "username": "sarah_m",
        "device": "workstation-01",
        "status": "Success",
        "bytes_transferred": 256,
    }

    # 1. Missing V1 artifacts must NOT return Normal
    svc_missing_v1 = MLPredictionService(model_version="v1", models_dir=str(tmp_path / "no_v1"))
    assert svc_missing_v1.is_loaded is False
    res_v1 = svc_missing_v1.predict_event(evt)
    assert res_v1["service_status"] == "MODELS_UNAVAILABLE"
    assert res_v1["model_available"] is False
    assert res_v1["attack_type"] is None
    assert res_v1["prediction"] == "Unavailable"

    # 2. Missing V2 artifacts: V2 refuses to fake Normal AND V1 remains usable
    svc_missing_v2 = MLPredictionService(model_version="v2", v2_artifacts_dir=str(tmp_path / "no_v2"))
    assert svc_missing_v2.is_loaded is False
    assert svc_missing_v2.v1_loaded is True
    res_v2 = svc_missing_v2.predict_event(evt)
    assert res_v2["service_status"] == "MODELS_UNAVAILABLE"
    assert res_v2["model_available"] is False
    assert res_v2["rf_predicted_class"] is None
    assert res_v2["attack_type"] is None
    assert str(tmp_path) not in (res_v2.get("error") or "")

    # Immediate fallback to V1 remains usable
    rb = svc_missing_v2.rollback_to_v1()
    assert rb["v1_loaded"] is True
    assert svc_missing_v2.predict_event(evt)["service_status"] == "ACTIVE"

    # 3. Invalid V2 feature schema version / ordering rejected
    bad_schema_dir = tmp_path / "bad_schema_v2"
    bad_schema_dir.mkdir()
    shutil.copy(os.path.join(V2_ARTIFACT_DIR, "rf_pipeline.joblib"), bad_schema_dir / "rf_pipeline.joblib")
    shutil.copy(os.path.join(V2_ARTIFACT_DIR, "iso_pipeline.joblib"), bad_schema_dir / "iso_pipeline.joblib")
    with open(bad_schema_dir / "feature_schema.json", "w", encoding="utf-8") as f:
        json.dump(
            {
                "schema_version": FEATURE_SCHEMA_VERSION,
                "feature_columns": list(reversed(FEATURE_COLUMNS_V2)),
            },
            f,
        )
    svc_bad_schema = MLPredictionService(model_version="v2", v2_artifacts_dir=str(bad_schema_dir))
    assert svc_bad_schema.is_loaded is False
    res_bad = svc_bad_schema.predict_event(evt)
    assert res_bad["service_status"] == "MODELS_UNAVAILABLE"
    assert "mismatch" in (res_bad.get("error") or "").lower()

    # 4. Corrupt V2 joblib rejected safely without raising raw stack trace
    corrupt_dir = tmp_path / "corrupt_v2"
    corrupt_dir.mkdir()
    with open(corrupt_dir / "rf_pipeline.joblib", "wb") as f:
        f.write(b"not-a-valid-pickle-or-joblib")
    shutil.copy(os.path.join(V2_ARTIFACT_DIR, "iso_pipeline.joblib"), corrupt_dir / "iso_pipeline.joblib")
    shutil.copy(os.path.join(V2_ARTIFACT_DIR, "feature_schema.json"), corrupt_dir / "feature_schema.json")
    svc_corrupt = MLPredictionService(model_version="v2", v2_artifacts_dir=str(corrupt_dir))
    assert svc_corrupt.is_loaded is False
    assert svc_corrupt.predict_event(evt)["service_status"] == "MODELS_UNAVAILABLE"


def test_phase5_v2_independent_outputs_and_contract():
    svc = MLPredictionService(model_version="v2")
    brute_evt = {
        "timestamp": "2026-09-22T10:02:30Z",
        "source_ip": "198.51.100.42",
        "destination_ip": "10.0.4.15",
        "username": "user01",
        "device": "endpoint-03",
        "event_type": "Failed Login",
        "status": "Failure",
        "port": 22,
        "bytes_transferred": 1280,
        "failed_attempts_count": 7,
    }
    res = svc.predict_event(brute_evt, history=[])
    assert res["model_version"] == "v2.0.0"
    assert res["model_available"] is True
    assert res["service_status"] == "ACTIVE"
    assert res["rf_predicted_class"] == "Brute Force"
    assert isinstance(res["rf_confidence"], float)
    assert isinstance(res["iso_anomaly_score"], float)
    assert res["iso_anomaly_threshold"] == 0.5
    assert isinstance(res["iso_anomaly_decision"], bool)
    assert res["iso_score_is_calibrated_probability"] is False
    # RF and IsoForest outputs stay mapped cleanly without overwriting each other
    assert res["attack_type"] == res["rf_predicted_class"]
    assert res["is_anomaly"] == res["iso_anomaly_decision"]


def test_phase5_history_retrieval_scoping_ordering_and_duplicates():
    current = {
        "id": "EVT-CUR",
        "timestamp": "2026-09-22T10:07:50Z",
        "source_ip": "10.0.4.15",
        "destination_ip": "198.51.100.42",
        "username": "user01",
        "device": "endpoint-03",
        "event_type": "Large Data Transfer",
        "bytes_transferred": 82450000,
    }
    candidates = [
        # Valid earlier events (deliberately out of chronological order)
        {"id": "EVT-2", "timestamp": "2026-09-22T10:05:10Z", "username": "user01", "source_ip": "10.0.4.15", "event_type": "Privileged Activity"},
        {"id": "EVT-1", "timestamp": "2026-09-22T09:58:00Z", "username": "user01", "source_ip": "198.51.100.42", "event_type": "Failed Login"},
        # Outside 15-min window (too old)
        {"id": "EVT-OLD", "timestamp": "2026-09-22T09:40:00Z", "username": "user01", "source_ip": "10.0.4.15", "event_type": "User Logon"},
        # Future event (must be excluded)
        {"id": "EVT-FUTURE", "timestamp": "2026-09-22T10:08:00Z", "username": "user01", "source_ip": "10.0.4.15", "event_type": "DNS Query"},
        # Unrelated user & IP (must be excluded even with same time window)
        {"id": "EVT-OTHER", "timestamp": "2026-09-22T10:04:00Z", "username": "sarah_m", "source_ip": "10.0.1.25", "device": "workstation-01", "event_type": "DNS Query"},
        # Duplicate of current event by ID and identical repeated record
        dict(current),
        {"id": "EVT-2", "timestamp": "2026-09-22T10:05:10Z", "username": "user01", "source_ip": "10.0.4.15", "event_type": "Privileged Activity"},
        # Missing/malformed timestamp in candidate
        {"id": "EVT-BADTS", "timestamp": "not-a-timestamp", "username": "user01", "source_ip": "10.0.4.15", "event_type": "DNS Query"},
    ]

    filtered = filter_entity_history(current, candidates, window_minutes=15, max_history=10)
    assert [e["id"] for e in filtered] == ["EVT-1", "EVT-2"]

    # Bounded limit keeps the most recent `max_history` prior events
    limited = filter_entity_history(current, candidates, window_minutes=15, max_history=1)
    assert [e["id"] for e in limited] == ["EVT-2"]

    # Duplicate without IDs (fingerprint match before DB insert) is excluded
    pre_insert = {k: v for k, v in current.items() if k != "id"}
    dup_without_id = dict(pre_insert)
    assert filter_entity_history(pre_insert, [dup_without_id], window_minutes=15) == []

    # Current event with missing timestamp falls back safely to empty history
    no_ts_evt = dict(current)
    no_ts_evt["timestamp"] = None
    assert filter_entity_history(no_ts_evt, candidates) == []


@pytest.mark.asyncio
async def test_phase5_async_db_history_retrieval(tmp_path):
    db = _IsolatedDbManager(str(tmp_path / "hist_db.json"))
    coll = db.get_collection("security_events")
    await coll.insert_many([
        {"id": "EVT-A", "timestamp": "2026-09-22T10:00:00Z", "username": "admin_ops", "source_ip": "198.51.100.12", "event_type": "Failed Login"},
        {"id": "EVT-B", "timestamp": "2026-09-22T10:01:00Z", "username": "admin_ops", "source_ip": "198.51.100.12", "event_type": "Failed Login"},
        {"id": "EVT-C", "timestamp": "2026-09-22T10:05:00Z", "username": "other_user", "source_ip": "10.0.9.9", "event_type": "DNS Query"},
        {"id": "EVT-FUT", "timestamp": "2026-09-22T10:09:00Z", "username": "admin_ops", "source_ip": "198.51.100.12", "event_type": "DNS Query"},
    ])
    cur = {"id": "EVT-CUR", "timestamp": "2026-09-22T10:02:00Z", "username": "admin_ops", "source_ip": "198.51.100.12", "event_type": "Failed Login"}
    hist = await retrieve_entity_history(db, cur, window_minutes=15, max_history=50)
    assert [h["id"] for h in hist] == ["EVT-A", "EVT-B"]


def test_phase5_demo_scenarios_sequential_and_cold_start():
    svc_v2 = MLPredictionService(model_version="v2")
    normal_events, s1_events, s2_events, s3_events, s4_events = build_demo_scenario_events()
    stream = normal_events + s1_events + s2_events + s3_events + s4_events

    processed = []
    seq_results = {}
    cold_results = {}
    for evt in stream:
        hist = filter_entity_history(evt, processed)
        seq_results[evt["id"]] = svc_v2.predict_event(evt, history=hist)
        cold_results[evt["id"]] = svc_v2.predict_event(evt, history=[])
        processed.append(evt)

    # Normal background
    assert seq_results["EVT-0001"]["rf_predicted_class"] == "Normal"
    assert cold_results["EVT-0003"]["rf_predicted_class"] == "Normal"
    # CG-1015 Brute Force sequential escalation
    assert seq_results["EVT-1003"]["rf_predicted_class"] == "Brute Force"
    assert seq_results["EVT-1003"]["iso_anomaly_decision"] is True
    # CG-1018 Privilege Escalation
    assert seq_results["EVT-2001"]["rf_predicted_class"] == "Privilege Escalation"
    assert cold_results["EVT-2001"]["rf_predicted_class"] == "Privilege Escalation"
    # CG-1019 Data Exfiltration
    assert seq_results["EVT-3001"]["rf_predicted_class"] == "Data Exfiltration"
    assert cold_results["EVT-3001"]["rf_predicted_class"] == "Data Exfiltration"
    # CG-1021 Multi-Stage
    assert seq_results["EVT-4003"]["rf_predicted_class"] == "Brute Force"
    assert seq_results["EVT-4005"]["rf_predicted_class"] == "Privilege Escalation"
    assert seq_results["EVT-4007"]["rf_predicted_class"] == "Data Exfiltration"
    assert seq_results["EVT-4007"]["iso_anomaly_decision"] is True


@pytest.mark.asyncio
async def test_phase5_shadow_mode_api_compatibility_and_v1_authority(tmp_path):
    iso_db = _IsolatedDbManager(str(tmp_path / "shadow_api_db.json"))
    inc_coll = iso_db.get_collection("incidents")
    await inc_coll.insert_one({"incident_id": "CG-SAFE", "severity": "Medium", "risk_score": 45, "status": "Active"})

    app.dependency_overrides[get_db] = lambda: iso_db
    prev_version = ml_service.active_version
    prev_shadow = ml_service.shadow_mode

    event_1 = {
        "timestamp": "2026-09-22T10:00:00Z",
        "source_ip": "198.51.100.42",
        "destination_ip": "10.0.4.15",
        "username": "shadow_user",
        "device": "endpoint-03",
        "event_type": "Failed Login",
        "status": "Failure",
        "severity": "Medium",
        "port": 22,
        "bytes_transferred": 1200,
        "failed_attempts_count": 3,
    }
    event_2 = {
        "timestamp": "2026-09-22T10:02:00Z",
        "source_ip": "198.51.100.42",
        "destination_ip": "10.0.4.15",
        "username": "shadow_user",
        "device": "endpoint-03",
        "event_type": "Failed Login",
        "status": "Failure",
        "severity": "High",
        "port": 22,
        "bytes_transferred": 1280,
        "failed_attempts_count": 12,
    }

    try:
        ml_service.select_model_version("v1")
        ml_service.set_shadow_mode(False)
        transport = ASGITransport(app=app)

        async with AsyncClient(transport=transport, base_url="http://test") as ac:
            r_no_shadow = await ac.post("/api/events", json=event_2)
            assert r_no_shadow.status_code == 200
            baseline_v1 = r_no_shadow.json()

            # Reset isolated db, enable shadow mode under V1, and ingest sequence
            iso_db._storage["security_events"] = []
            iso_db._storage["alerts"] = []
            ml_service.set_shadow_mode(True)

            r_h = await ac.get("/health")
            assert r_h.status_code == 200
            assert r_h.json()["ml_engine"] == "ACTIVE"
            assert r_h.json()["ml_model_version"] == V1_MODEL_VERSION
            assert r_h.json()["ml_shadow_mode"] is True

            r1 = await ac.post("/api/events", json=event_1)
            r2 = await ac.post("/api/events", json=event_2)
            assert r1.status_code == 200 and r2.status_code == 200
            shadow_v1 = r2.json()

            # V1 remains 100% authoritative (exact same V1 verdict on event_2)
            assert shadow_v1["predicted_attack_type"] == baseline_v1["predicted_attack_type"]
            assert shadow_v1["prediction_confidence"] == baseline_v1["prediction_confidence"]
            assert shadow_v1["is_anomaly"] == baseline_v1["is_anomaly"]
            assert shadow_v1["anomaly_score"] == baseline_v1["anomaly_score"]
            assert shadow_v1["model_version"] == V1_MODEL_VERSION

        # Separate non-destructive shadow collection holds comparisons including sequential history
        shadow_docs = await iso_db.get_collection(settings.ML_SHADOW_COLLECTION).find()
        assert len(shadow_docs) == 2
        assert shadow_docs[1]["primary_authoritative"] is True
        assert shadow_docs[1]["shadow_model_version"] == V2_MODEL_VERSION
        assert shadow_docs[1]["history_events_used"] == 1
        assert shadow_docs[1]["v2"]["rf_predicted_class"] == "Brute Force"

        # Existing incident was never altered by shadow mode
        inc = await iso_db.get_collection("incidents").find_one({"incident_id": "CG-SAFE"})
        assert inc["severity"] == "Medium"
        assert inc["risk_score"] == 45
        assert inc["status"] == "Active"
    finally:
        app.dependency_overrides.clear()
        ml_service.set_shadow_mode(prev_shadow)
        if prev_version == "v1":
            ml_service.rollback_to_v1()
        else:
            ml_service.select_model_version(prev_version)


def test_phase5_rollback_and_v1_sha256_preservation():
    svc = MLPredictionService(model_version="v1")
    normal_evt = {
        "timestamp": "2026-09-22T07:25:00Z",
        "source_ip": "10.0.1.55",
        "destination_ip": "10.0.5.20",
        "username": "backup_service",
        "device": "backup-node-01",
        "event_type": "File Synchronization",
        "status": "Success",
        "port": 443,
        "bytes_transferred": 1048576,
    }

    svc.select_model_version("v2")
    assert svc.active_version == "v2"
    v2_out = svc.predict_event(normal_evt)
    assert v2_out["model_version"] == V2_MODEL_VERSION

    rb = svc.rollback_to_v1()
    assert rb["rolled_back_to"] == "v1"
    assert rb["v1_loaded"] is True
    assert rb["v2_artifacts_preserved"] is True

    v1_out = svc.predict_event(normal_evt)
    assert v1_out["model_version"] == V1_MODEL_VERSION
    assert v1_out["service_status"] == "ACTIVE"

    assert not os.path.exists(os.path.join(MODELS_DIR, "active.json"))
    for path, digest in EXPECTED_V1_SHA256.items():
        assert _sha256_upper(path) == digest

