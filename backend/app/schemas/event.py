from pydantic import BaseModel, Field
from typing import Optional, Dict, Any, List
from datetime import datetime

class SecurityEventBase(BaseModel):
    timestamp: str
    source_ip: str
    destination_ip: str
    username: str
    device: str
    event_type: str
    status: str
    severity: str
    port: Optional[int] = None
    protocol: Optional[str] = "TCP"
    bytes_transferred: Optional[int] = 0
    failed_attempts_count: Optional[int] = 0
    command: Optional[str] = None
    process_name: Optional[str] = None
    details: Optional[Dict[str, Any]] = None

class SecurityEventCreate(SecurityEventBase):
    pass

class SecurityEventResponse(SecurityEventBase):
    id: str
    is_anomaly: Optional[bool] = False
    anomaly_score: Optional[float] = 0.0
    predicted_attack_type: Optional[str] = None
    prediction_confidence: Optional[float] = None
    correlated_incident_id: Optional[str] = None
    # Optional backward-compatible Phase 5 ML metadata
    model_version: Optional[str] = None
    ml_service_status: Optional[str] = None
    rf_predicted_class: Optional[str] = None
    rf_confidence: Optional[float] = None
    iso_anomaly_score: Optional[float] = None
    iso_anomaly_threshold: Optional[float] = None
    iso_anomaly_decision: Optional[bool] = None
    combined_verdict: Optional[str] = None

class EventFilter(BaseModel):
    severity: Optional[str] = None
    event_type: Optional[str] = None
    status: Optional[str] = None
    search: Optional[str] = None
    limit: int = 50
    offset: int = 0
