from datetime import datetime, timezone
import logging
import uuid
from fastapi import APIRouter, Depends, Query
from typing import List, Optional, Dict, Any
from backend.app.core.config import settings
from backend.app.core.database import get_db
from backend.app.schemas.event import SecurityEventResponse, SecurityEventCreate
from backend.app.ml.history_retriever import retrieve_entity_history
from backend.app.ml.predict import ml_service

logger = logging.getLogger("cyberguard.api.events")
router = APIRouter(prefix="/events", tags=["Security Events"])

@router.get("", response_model=List[SecurityEventResponse])
async def list_security_events(
    severity: Optional[str] = None,
    event_type: Optional[str] = None,
    status: Optional[str] = None,
    search: Optional[str] = None,
    limit: int = Query(50, le=200),
    offset: int = 0,
    db = Depends(get_db)
):
    coll = db.get_collection("security_events")
    events = await coll.find()

    # Filter in memory for robust multi-field search
    filtered = []
    for e in events:
        if severity and severity.lower() != "all" and e.get("severity", "").lower() != severity.lower():
            continue
        if event_type and event_type.lower() != "all" and e.get("event_type", "").lower() != event_type.lower():
            continue
        if status and status.lower() != "all" and e.get("status", "").lower() != status.lower():
            continue
        if search:
            q = search.lower()
            match = any(
                q in str(e.get(k, "")).lower() 
                for k in ["source_ip", "destination_ip", "username", "device", "event_type", "id", "command"]
            )
            if not match:
                continue
        filtered.append(e)

    # Sort descending by timestamp
    filtered.sort(key=lambda x: x.get("timestamp", ""), reverse=True)
    sliced = filtered[offset:offset+limit]

    res = []
    for e in sliced:
        res.append(SecurityEventResponse(
            id=e.get("id") or e.get("_id", ""),
            timestamp=e.get("timestamp", ""),
            source_ip=e.get("source_ip", ""),
            destination_ip=e.get("destination_ip", ""),
            username=e.get("username", ""),
            device=e.get("device", ""),
            event_type=e.get("event_type", ""),
            status=e.get("status", ""),
            severity=e.get("severity", "Medium"),
            port=e.get("port"),
            protocol=e.get("protocol", "TCP"),
            bytes_transferred=e.get("bytes_transferred", 0),
            failed_attempts_count=e.get("failed_attempts_count", 0),
            command=e.get("command"),
            process_name=e.get("process_name"),
            is_anomaly=e.get("is_anomaly", False),
            anomaly_score=e.get("anomaly_score", 0.0),
            predicted_attack_type=e.get("predicted_attack_type"),
            prediction_confidence=e.get("prediction_confidence"),
            correlated_incident_id=e.get("correlated_incident_id"),
            model_version=e.get("model_version"),
            ml_service_status=e.get("ml_service_status"),
            rf_predicted_class=e.get("rf_predicted_class"),
            rf_confidence=e.get("rf_confidence"),
            iso_anomaly_score=e.get("iso_anomaly_score"),
            iso_anomaly_threshold=e.get("iso_anomaly_threshold"),
            iso_anomaly_decision=e.get("iso_anomaly_decision"),
            combined_verdict=e.get("combined_verdict"),
        ))
    return res

@router.post("", response_model=SecurityEventResponse)
async def ingest_security_event(event_in: SecurityEventCreate, db = Depends(get_db)):
    coll = db.get_collection("security_events")
    event_dict = event_in.model_dump()

    if "id" not in event_dict or not event_dict["id"]:
        event_dict["id"] = f"EVT-{uuid.uuid4().hex[:6].upper()}"

    # Retrieve bounded chronological entity history when V2 (explicit or shadow) is involved
    v2_history: List[Dict[str, Any]] = []
    if ml_service.active_version == "v2" or ml_service.shadow_mode:
        v2_history = await retrieve_entity_history(db, event_dict)

    if ml_service.active_version == "v1":
        ml_outcome = ml_service.predict_with_shadow(
            event_dict,
            v1_history=None,
            v2_history=v2_history,
        )
        ml_res = ml_outcome["primary"]
        shadow_comparison = ml_outcome.get("shadow_comparison")
    else:
        ml_res = ml_service.predict_event(event_dict, history=v2_history)
        shadow_comparison = None

    model_available = bool(
        ml_res.get("model_available", ml_res.get("service_status") == "ACTIVE")
    )

    event_dict["model_version"] = ml_res.get("model_version")
    event_dict["ml_service_status"] = ml_res.get("service_status")

    if model_available:
        event_dict["is_anomaly"] = bool(ml_res["is_anomaly"])
        event_dict["anomaly_score"] = float(ml_res["anomaly_score"])
        event_dict["predicted_attack_type"] = ml_res["attack_type"]
        event_dict["prediction_confidence"] = float(ml_res["confidence"])
        if ml_res.get("model_version") == "v2.0.0":
            event_dict["rf_predicted_class"] = ml_res.get("rf_predicted_class")
            event_dict["rf_confidence"] = ml_res.get("rf_confidence")
            event_dict["iso_anomaly_score"] = ml_res.get("iso_anomaly_score")
            event_dict["iso_anomaly_threshold"] = ml_res.get("iso_anomaly_threshold")
            event_dict["iso_anomaly_decision"] = ml_res.get("iso_anomaly_decision")
            event_dict["combined_verdict"] = ml_res.get("combined_verdict")
    else:
        # Never fabricate a Normal classification when ML models fail or are unavailable
        event_dict["is_anomaly"] = None
        event_dict["anomaly_score"] = None
        event_dict["predicted_attack_type"] = None
        event_dict["prediction_confidence"] = None

    await coll.insert_one(event_dict)

    # Non-destructive shadow comparison logging in a separate collection (never mutates incidents/alerts)
    if shadow_comparison is not None:
        try:
            shadow_coll = db.get_collection(settings.ML_SHADOW_COLLECTION)
            await shadow_coll.insert_one({
                "event_id": event_dict["id"],
                "event_timestamp": event_dict.get("timestamp"),
                "recorded_at_utc": datetime.now(timezone.utc).isoformat(),
                **shadow_comparison,
            })
        except Exception as exc:
            logger.warning(f"Failed to record non-destructive shadow comparison: {exc}")

    # Generate Alert using authoritative ML output (V1 in shadow mode) or high/critical severity
    if bool(ml_res.get("is_suspicious")) or event_dict.get("severity") in ["High", "Critical"]:
        alerts_coll = db.get_collection("alerts")
        raw_attack_type = ml_res.get("attack_type")
        if raw_attack_type and raw_attack_type != "Normal":
            alert_attack_type = raw_attack_type
        elif ml_res.get("is_suspicious"):
            alert_attack_type = "Behavioral Anomaly"
        else:
            alert_attack_type = "High-Severity Security Event"

        alert_doc = {
            "id": f"ALT-{event_dict['id'].replace('EVT-', '')}",
            "alert_id": f"ALT-{event_dict['id'].replace('EVT-', '')}",
            "event_id": event_dict["id"],
            "prediction": ml_res.get("prediction") or "Unclassified",
            "attack_type": alert_attack_type,
            "confidence": ml_res.get("confidence") if ml_res.get("confidence") is not None else 0.0,
            "severity": event_dict["severity"],
            "source": event_dict["source_ip"],
            "device": event_dict["device"],
            "timestamp": event_dict["timestamp"],
            "status": "Open",
            "incident_id": None,
            "raw_event": event_dict
        }
        await alerts_coll.insert_one(alert_doc)

    return SecurityEventResponse(**event_dict)
