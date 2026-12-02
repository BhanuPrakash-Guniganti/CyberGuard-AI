import ipaddress
import math
import re
from datetime import datetime, timezone
from typing import Any, Dict, Iterable, List, Optional, Tuple

import numpy as np

FEATURE_SCHEMA_VERSION = "2.0.0"
DEFAULT_TIME_WINDOW_MINUTES = 15

# Configurable default high-risk ports (includes SSH 22, FTP 21, Telnet 23, SMB 445,
# RDP 3389, PostgreSQL 5432, and common C2/backdoor ports).
DEFAULT_HIGH_RISK_PORTS: frozenset[int] = frozenset(
    {21, 22, 23, 445, 1337, 3389, 4444, 5432, 6667, 8888, 31337}
)

# Authoritative ordered feature list for ML Feature Schema V2.
# Training, validation, demo seeding, and live inference MUST use this exact order.
FEATURE_COLUMNS_V2: List[str] = [
    "failed_login_count",
    "unique_source_ips",
    "request_count",
    "distinct_dst_ports",
    "log_bytes_transferred",
    "bytes_out_ratio_window",
    "destination_count",
    "login_success_after_failures",
    "event_frequency_per_min",
    "unusual_time_indicator",
    "privileged_command_flag",
    "sensitive_resource_flag",
    "high_risk_port_flag",
    "is_external_dest_ip",
    "internal_to_external_flag",
    "is_auth_failure_event",
]

# Legacy V1 ordered feature list retained temporarily until Phase 3 retrains .joblib artifacts.
FEATURE_COLUMNS: List[str] = [
    "failed_login_count",
    "unique_source_ips",
    "request_count",
    "connection_count",
    "bytes_transferred",
    "destination_count",
    "login_success_after_failures",
    "event_frequency_per_min",
    "unusual_time_indicator",
    "privileged_command_flag",
    "high_risk_port_flag",
    "internal_to_external_flag",
]

FEATURE_SPEC_V2: Dict[str, Dict[str, str]] = {
    "failed_login_count": {
        "dtype": "float64",
        "description": "Max of explicit failed_attempts_count and entity-scoped failed login events in sliding window.",
    },
    "unique_source_ips": {
        "dtype": "float64",
        "description": "Count of distinct valid/non-empty source_ip values for the entity in the sliding window.",
    },
    "request_count": {
        "dtype": "float64",
        "description": "Total entity-scoped events in the sliding window including the current event.",
    },
    "distinct_dst_ports": {
        "dtype": "float64",
        "description": "Count of distinct valid destination ports (1-65535) observed in the sliding window.",
    },
    "log_bytes_transferred": {
        "dtype": "float64",
        "description": "Natural log1p of non-negative bytes_transferred for the current event.",
    },
    "bytes_out_ratio_window": {
        "dtype": "float64",
        "description": "Ratio of current bytes_transferred to entity historical mean bytes (floored at 1024 B, capped at 1000.0).",
    },
    "destination_count": {
        "dtype": "float64",
        "description": "Count of distinct non-empty destination_ip values observed in the sliding window.",
    },
    "login_success_after_failures": {
        "dtype": "float64",
        "description": "1.0 if current event is a successful login preceded by >=1 failed auth attempts in window, else 0.0.",
    },
    "event_frequency_per_min": {
        "dtype": "float64",
        "description": "Timestamp-derived entity event rate per minute within the sliding window (capped at 120.0).",
    },
    "unusual_time_indicator": {
        "dtype": "float64",
        "description": "1.0 if event UTC hour is < 6 or >= 22, else 0.0 (0.0 when timestamp is missing/invalid).",
    },
    "privileged_command_flag": {
        "dtype": "float64",
        "description": "1.0 if command, process_name, or event_type matches privileged/admin execution patterns.",
    },
    "sensitive_resource_flag": {
        "dtype": "float64",
        "description": "1.0 if command, process_name, event_type, or details indicate credential/DB dump/vault access.",
    },
    "high_risk_port_flag": {
        "dtype": "float64",
        "description": "1.0 if destination port is in configured high-risk ports set, else 0.0.",
    },
    "is_external_dest_ip": {
        "dtype": "float64",
        "description": "1.0 if destination_ip is a routable external (or RFC 5737/3849 demo external) IP, else 0.0.",
    },
    "internal_to_external_flag": {
        "dtype": "float64",
        "description": "1.0 if source_ip is internal/private and destination_ip is external, else 0.0.",
    },
    "is_auth_failure_event": {
        "dtype": "float64",
        "description": "1.0 if current event represents a failed authentication attempt, else 0.0.",
    },
}

# Precompiled regexes to avoid substring false positives (e.g., "su" inside "success")
_PRIVILEGED_CMD_PATTERNS = (
    re.compile(r"\bsudo\b", re.IGNORECASE),
    re.compile(r"(?:^|\s|/)su(?:\s+-|\s+root|\s*$)", re.IGNORECASE),
    re.compile(r"\bchmod\s+(?:[0-7]*7[0-7]{2}|\+s|u\+s|a\+rwx)\b", re.IGNORECASE),
    re.compile(r"\bchown\s+root\b", re.IGNORECASE),
    re.compile(r"\b(?:useradd|usermod|groupadd|adduser|visudo|passwd)\b", re.IGNORECASE),
    re.compile(r"\bwhoami\s+/priv\b", re.IGNORECASE),
    re.compile(r"\bnet\s+(?:user|localgroup|group)\b", re.IGNORECASE),
    re.compile(r"\breg\s+add\b", re.IGNORECASE),
    re.compile(r"\bpowershell(?:\.exe)?\b[^\n]*\s-(?:e|en|enc|encodedcommand)\b", re.IGNORECASE),
    re.compile(r"\b(?:runas|psexec|mimikatz|sekurlsa|icacls|setuid)\b", re.IGNORECASE),
)

_PRIVILEGED_PROCESSES = frozenset(
    {"sudo", "su", "useradd", "usermod", "groupadd", "adduser", "visudo", "runas", "psexec", "psexec.exe"}
)

_PRIVILEGED_EVENT_TYPES = frozenset(
    {"privileged activity", "privilege escalation", "security account modification"}
)

_SENSITIVE_RESOURCE_PATTERNS = (
    re.compile(r"/etc/shadow\b", re.IGNORECASE),
    re.compile(r"/etc/sudoers(?:\.d)?\b", re.IGNORECASE),
    re.compile(r"\blsass(?:\.exe)?\b", re.IGNORECASE),
    re.compile(r"\bntds\.dit\b", re.IGNORECASE),
    re.compile(r"\bid_rsa\b", re.IGNORECASE),
    re.compile(r"\.aws/credentials\b", re.IGNORECASE),
    re.compile(r"\b(?:sam|lsass)\b.*\b(?:dump|extract|copy)\b", re.IGNORECASE),
    re.compile(r"\b(?:mysqldump|pg_dump|pg_dumpall|mongodump)\b", re.IGNORECASE),
    re.compile(
        r"\b(?:vault_dump|backup_dump|db_dump|dump\.sql|customer_vault|production_vault|secret_vault|credentials_table)\b",
        re.IGNORECASE,
    ),
    re.compile(
        r"\bselect\s+\*\s+from\s+(?:customer_vault\w*|users|credentials|passwords|secrets|credit_cards|tokens|api_keys|pii\w*)\b",
        re.IGNORECASE,
    ),
    re.compile(r"\b(?:nc|ncat)\b.*<\s*\S*\.(?:sql|gz|tar|db|bak)\b", re.IGNORECASE),
    re.compile(r"\b(?:mimikatz|procdump)\b", re.IGNORECASE),
)

_SENSITIVE_EVENT_TYPES = frozenset(
    {"sensitive access", "credential dumping", "os credential dumping"}
)

_AUTH_FAILURE_EVENT_TOKENS = (
    "failed login",
    "authentication failure",
    "login failure",
    "auth failure",
    "invalid password",
    "brute force",
)

_AUTH_SUCCESS_EVENT_TYPES = frozenset(
    {"successful login", "user logon", "login success", "authentication success"}
)

# Private/internal IP ranges evaluated explicitly so RFC 5737/3849 demo blocks can be distinguished
_INTERNAL_IPV4_NETS = (
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("169.254.0.0/16"),
    ipaddress.ip_network("100.64.0.0/10"),
    ipaddress.ip_network("0.0.0.0/8"),
)

_INTERNAL_IPV6_NETS = (
    ipaddress.ip_network("::1/128"),
    ipaddress.ip_network("fc00::/7"),
    ipaddress.ip_network("fe80::/10"),
    ipaddress.ip_network("::/128"),
)

# RFC 5737 (IPv4) and RFC 3849 (IPv6) documentation prefixes used in demo/test telemetry for external actors
_DOCUMENTATION_NETS = (
    ipaddress.ip_network("192.0.2.0/24"),
    ipaddress.ip_network("198.51.100.0/24"),
    ipaddress.ip_network("203.0.113.0/24"),
    ipaddress.ip_network("2001:db8::/32"),
)


def _safe_str(value: Any) -> str:
    if value is None:
        return ""
    return str(value).strip()


def _safe_int(value: Any, default: int = 0) -> int:
    if value is None or isinstance(value, bool):
        return default
    try:
        num = float(value)
        if not math.isfinite(num):
            return default
        return int(num)
    except (ValueError, TypeError):
        return default


def _safe_float(value: Any, default: float = 0.0) -> float:
    if value is None or isinstance(value, bool):
        return default
    try:
        num = float(value)
        if not math.isfinite(num):
            return default
        return num
    except (ValueError, TypeError):
        return default


def _parse_timestamp(ts: Any) -> Optional[datetime]:
    """Parses ISO-8601 or common datetime strings into timezone-aware UTC datetime."""
    if isinstance(ts, datetime):
        return ts.replace(tzinfo=timezone.utc) if ts.tzinfo is None else ts.astimezone(timezone.utc)
    ts_str = _safe_str(ts)
    if not ts_str:
        return None
    normalized = ts_str.replace("Z", "+00:00")
    try:
        dt = datetime.fromisoformat(normalized)
        return dt.replace(tzinfo=timezone.utc) if dt.tzinfo is None else dt.astimezone(timezone.utc)
    except ValueError:
        pass
    for fmt in ("%Y-%m-%d %H:%M:%S", "%Y/%m/%d %H:%M:%S"):
        try:
            return datetime.strptime(ts_str, fmt).replace(tzinfo=timezone.utc)
        except ValueError:
            continue
    return None


def _parse_ip(ip_val: Any) -> Optional[ipaddress._BaseAddress]:
    raw = _safe_str(ip_val)
    if not raw:
        return None
    if raw.startswith("[") and "]" in raw:
        raw = raw[1 : raw.index("]")]
    if "%" in raw:
        raw = raw.split("%", 1)[0]
    try:
        return ipaddress.ip_address(raw)
    except ValueError:
        return None


def classify_ip_scope(ip_val: Any, treat_doc_ips_as_external: bool = True) -> Tuple[bool, bool]:
    """
    Classifies an IP string into (is_internal, is_external).
    Invalid or missing IPs return (False, False) safely without raising.
    """
    ip_obj = _parse_ip(ip_val)
    if ip_obj is None:
        return False, False

    if ip_obj.is_multicast or ip_obj.is_unspecified:
        return False, False

    if ip_obj.version == 4:
        if any(ip_obj in net for net in _INTERNAL_IPV4_NETS):
            return True, False
    else:
        if any(ip_obj in net for net in _INTERNAL_IPV6_NETS):
            return True, False

    if any(ip_obj in net for net in _DOCUMENTATION_NETS):
        return (False, True) if treat_doc_ips_as_external else (False, False)

    if ip_obj.is_global:
        return False, True

    return False, False


def _is_auth_failure(event: Dict[str, Any]) -> bool:
    status = _safe_str(event.get("status")).lower()
    evt_type = _safe_str(event.get("event_type")).lower()
    if status in {"failure", "failed", "fail", "denied"}:
        return True
    return any(tok in evt_type for tok in _AUTH_FAILURE_EVENT_TOKENS)


def _is_auth_success(event: Dict[str, Any]) -> bool:
    status = _safe_str(event.get("status")).lower()
    evt_type = _safe_str(event.get("event_type")).lower()
    if status in {"failure", "failed", "fail", "denied"}:
        return False
    return evt_type in _AUTH_SUCCESS_EVENT_TYPES


def _is_same_entity(current: Dict[str, Any], candidate: Dict[str, Any]) -> bool:
    cur_user = _safe_str(current.get("username")).lower()
    cur_src = _safe_str(current.get("source_ip")).lower()
    cand_user = _safe_str(candidate.get("username")).lower()
    cand_src = _safe_str(candidate.get("source_ip")).lower()

    if cur_user or cur_src:
        user_match = bool(cur_user and cand_user and cur_user == cand_user)
        ip_match = bool(cur_src and cand_src and cur_src == cand_src)
        return user_match or ip_match

    cur_dev = _safe_str(current.get("device")).lower()
    cand_dev = _safe_str(candidate.get("device")).lower()
    return bool(cur_dev and cand_dev and cur_dev == cand_dev)


def _filter_relevant_history(
    event: Dict[str, Any],
    history: Optional[List[Dict[str, Any]]],
    current_dt: Optional[datetime],
    window_minutes: int,
) -> List[Dict[str, Any]]:
    if not history:
        return []
    window_seconds = max(1, int(window_minutes)) * 60.0
    relevant: List[Dict[str, Any]] = []
    for item in history:
        if not isinstance(item, dict):
            continue
        if not _is_same_entity(event, item):
            continue
        if current_dt is not None:
            item_dt = _parse_timestamp(item.get("timestamp"))
            if item_dt is None:
                continue
            delta_s = (current_dt - item_dt).total_seconds()
            if delta_s < 0.0 or delta_s > window_seconds:
                continue
        relevant.append(item)
    return relevant


def _detect_privileged_command(event: Dict[str, Any]) -> bool:
    evt_type = _safe_str(event.get("event_type")).lower()
    if evt_type in _PRIVILEGED_EVENT_TYPES:
        return True

    proc = _safe_str(event.get("process_name")).lower().rsplit("/", 1)[-1].rsplit("\\", 1)[-1]
    if proc in _PRIVILEGED_PROCESSES:
        return True

    cmd = _safe_str(event.get("command"))
    if cmd and any(pat.search(cmd) for pat in _PRIVILEGED_CMD_PATTERNS):
        return True

    return False


def _detect_sensitive_resource(event: Dict[str, Any]) -> bool:
    evt_type = _safe_str(event.get("event_type")).lower()
    if evt_type in _SENSITIVE_EVENT_TYPES:
        return True

    cmd = _safe_str(event.get("command"))
    proc = _safe_str(event.get("process_name"))
    details = _safe_str(event.get("details"))
    combined = " ".join(part for part in (cmd, proc, details) if part)
    if combined and any(pat.search(combined) for pat in _SENSITIVE_RESOURCE_PATTERNS):
        return True

    return False


def extract_features_dict(
    event: Optional[Dict[str, Any]],
    history: Optional[List[Dict[str, Any]]] = None,
    window_minutes: int = DEFAULT_TIME_WINDOW_MINUTES,
    high_risk_ports: Iterable[int] = DEFAULT_HIGH_RISK_PORTS,
) -> Dict[str, float]:
    """
    Extracts all 16 ML Feature Schema V2 features as a deterministic float64 dictionary.
    Used as the single source of truth for training, validation, seeding, and inference.
    """
    evt = event if isinstance(event, dict) else {}
    current_dt = _parse_timestamp(evt.get("timestamp"))
    relevant_history = _filter_relevant_history(evt, history, current_dt, window_minutes)

    # 1. Authentication failure features
    cur_is_fail = _is_auth_failure(evt)
    is_auth_failure_event = 1.0 if cur_is_fail else 0.0

    hist_fail_events = sum(1 for h in relevant_history if _is_auth_failure(h))
    hist_explicit_max = max(
        (max(0, _safe_int(h.get("failed_attempts_count"), 0)) for h in relevant_history),
        default=0,
    )
    prior_failures = max(hist_fail_events, hist_explicit_max)

    cur_explicit_fails = max(0, _safe_int(evt.get("failed_attempts_count"), 0))
    failed_login_count = float(max(cur_explicit_fails, prior_failures + (1 if cur_is_fail else 0)))

    # 2. Login success after prior failures
    login_success_after_failures = 1.0 if (_is_auth_success(evt) and prior_failures > 0) else 0.0

    # 3. Entity activity counts across window
    window_events = [*relevant_history, evt]
    src_ips = {_safe_str(e.get("source_ip")) for e in window_events if _safe_str(e.get("source_ip"))}
    dst_ips = {_safe_str(e.get("destination_ip")) for e in window_events if _safe_str(e.get("destination_ip"))}
    dst_ports = {
        p
        for p in (_safe_int(e.get("port"), 0) for e in window_events)
        if 1 <= p <= 65535
    }

    unique_source_ips = float(len(src_ips))
    destination_count = float(len(dst_ips))
    distinct_dst_ports = float(len(dst_ports))
    request_count = float(len(window_events))

    # 4. Byte volume & baseline ratio
    cur_bytes = max(0.0, _safe_float(evt.get("bytes_transferred"), 0.0))
    log_bytes_transferred = float(math.log1p(cur_bytes))

    if not relevant_history:
        bytes_out_ratio_window = 1.0 if cur_bytes > 0.0 else 0.0
    elif cur_bytes <= 0.0:
        bytes_out_ratio_window = 0.0
    else:
        hist_bytes = [max(0.0, _safe_float(h.get("bytes_transferred"), 0.0)) for h in relevant_history]
        hist_mean = sum(hist_bytes) / len(hist_bytes)
        baseline = max(hist_mean, 1024.0)
        bytes_out_ratio_window = float(min(1000.0, cur_bytes / baseline))

    # 5. Timestamp-derived event frequency per minute
    if not relevant_history:
        event_frequency_per_min = 1.0
    else:
        parsed_times = [dt for dt in (_parse_timestamp(e.get("timestamp")) for e in window_events) if dt is not None]
        if len(parsed_times) >= 2:
            elapsed_min = max(0.0, (max(parsed_times) - min(parsed_times)).total_seconds() / 60.0)
            effective_min = max(elapsed_min, 0.1)
            event_frequency_per_min = float(min(120.0, len(window_events) / effective_min))
        else:
            event_frequency_per_min = float(min(120.0, len(window_events)))

    # 6. Off-hours indicator (UTC 22:00 - 05:59)
    unusual_time_indicator = 1.0 if (current_dt is not None and (current_dt.hour < 6 or current_dt.hour >= 22)) else 0.0

    # 7. Command & resource flags
    privileged_command_flag = 1.0 if _detect_privileged_command(evt) else 0.0
    sensitive_resource_flag = 1.0 if _detect_sensitive_resource(evt) else 0.0

    # 8. Port classification
    ports_set = frozenset(int(p) for p in high_risk_ports)
    cur_port = _safe_int(evt.get("port"), 0)
    high_risk_port_flag = 1.0 if (1 <= cur_port <= 65535 and cur_port in ports_set) else 0.0

    # 9. IP classification
    src_is_internal, _ = classify_ip_scope(evt.get("source_ip"))
    _, dst_is_external = classify_ip_scope(evt.get("destination_ip"))
    is_external_dest_ip = 1.0 if dst_is_external else 0.0
    internal_to_external_flag = 1.0 if (src_is_internal and dst_is_external) else 0.0

    return {
        "failed_login_count": failed_login_count,
        "unique_source_ips": unique_source_ips,
        "request_count": request_count,
        "distinct_dst_ports": distinct_dst_ports,
        "log_bytes_transferred": log_bytes_transferred,
        "bytes_out_ratio_window": bytes_out_ratio_window,
        "destination_count": destination_count,
        "login_success_after_failures": login_success_after_failures,
        "event_frequency_per_min": event_frequency_per_min,
        "unusual_time_indicator": unusual_time_indicator,
        "privileged_command_flag": privileged_command_flag,
        "sensitive_resource_flag": sensitive_resource_flag,
        "high_risk_port_flag": high_risk_port_flag,
        "is_external_dest_ip": is_external_dest_ip,
        "internal_to_external_flag": internal_to_external_flag,
        "is_auth_failure_event": is_auth_failure_event,
    }


def extract_features(
    event: Optional[Dict[str, Any]],
    history: Optional[List[Dict[str, Any]]] = None,
    window_minutes: int = DEFAULT_TIME_WINDOW_MINUTES,
    high_risk_ports: Iterable[int] = DEFAULT_HIGH_RISK_PORTS,
) -> np.ndarray:
    """
    Canonical ML Feature Schema V2 extractor.
    Returns a deterministic (1, 16) float64 numpy array ordered by FEATURE_COLUMNS_V2.
    """
    feature_map = extract_features_dict(
        event=event,
        history=history,
        window_minutes=window_minutes,
        high_risk_ports=high_risk_ports,
    )
    ordered = [feature_map[col] for col in FEATURE_COLUMNS_V2]
    arr = np.asarray(ordered, dtype=np.float64).reshape(1, len(FEATURE_COLUMNS_V2))
    return np.nan_to_num(arr, nan=0.0, posinf=0.0, neginf=0.0)


def extract_features_from_event(
    event: Optional[Dict[str, Any]],
    history: Optional[List[Dict[str, Any]]] = None,
) -> np.ndarray:
    """
    Legacy V1 12-feature adapter for untouched V1 .joblib models (rf_classifier.joblib,
    iso_forest.joblib, feature_scaler.joblib). Delegates feature computation to
    extract_features_dict() to avoid duplicate feature-extraction logic.
    Will be retired when Phase 3 retrains models on FEATURE_COLUMNS_V2.
    """
    evt = event if isinstance(event, dict) else {}
    v2 = extract_features_dict(evt, history=history)
    raw_bytes = max(0.0, _safe_float(evt.get("bytes_transferred"), 0.0))
    evt_type = _safe_str(evt.get("event_type")).lower()

    v1_internal_to_ext = (
        1.0
        if (v2["is_external_dest_ip"] == 1.0 and (raw_bytes > 500000.0 or "exfiltrat" in evt_type or "outbound" in evt_type))
        else 0.0
    )

    v1_ordered = [
        v2["failed_login_count"],
        max(1.0, v2["unique_source_ips"]),
        v2["request_count"],
        v2["request_count"],  # legacy connection_count slot
        raw_bytes,
        max(1.0, v2["destination_count"]),
        v2["login_success_after_failures"],
        v2["event_frequency_per_min"],
        v2["unusual_time_indicator"],
        v2["privileged_command_flag"],
        v2["high_risk_port_flag"],
        v1_internal_to_ext,
    ]
    return np.asarray(v1_ordered, dtype=np.float32).reshape(1, len(FEATURE_COLUMNS))
