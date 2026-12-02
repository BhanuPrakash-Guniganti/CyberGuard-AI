"""
CyberGuard AI — Bounded Entity-Scoped Historical Event Retrieval for V2.

Retrieves prior chronological events belonging to the same entity (reusing the exact
`_is_same_entity` and `_parse_timestamp` rules from `feature_engineering.py`) within
the configured sliding time window, strictly preventing future-event leakage and
duplicate inclusion of the current event.
"""

from datetime import datetime
import logging
from typing import Any, Dict, List, Optional, Tuple

from backend.app.core.config import settings
from backend.app.ml.feature_engineering import (
    DEFAULT_TIME_WINDOW_MINUTES,
    _is_same_entity,
    _parse_timestamp,
    _safe_str,
)

logger = logging.getLogger("cyberguard.ml.history")


def _extract_event_ids(event: Dict[str, Any]) -> set[str]:
    ids: set[str] = set()
    for key in ("id", "event_id", "_id"):
        val = _safe_str(event.get(key))
        if val:
            ids.add(val)
    return ids


def _event_fingerprint(event: Dict[str, Any], parsed_dt: Optional[datetime]) -> Tuple[Any, ...]:
    ts_key = parsed_dt.isoformat() if parsed_dt is not None else _safe_str(event.get("timestamp"))
    return (
        ts_key,
        _safe_str(event.get("event_type")).lower(),
        _safe_str(event.get("source_ip")).lower(),
        _safe_str(event.get("destination_ip")).lower(),
        _safe_str(event.get("username")).lower(),
        _safe_str(event.get("device")).lower(),
        event.get("port"),
        event.get("bytes_transferred", 0),
        _safe_str(event.get("command")),
    )


def _is_duplicate_of_current(
    current: Dict[str, Any],
    current_ids: set[str],
    current_fp: Tuple[Any, ...],
    candidate: Dict[str, Any],
    cand_dt: Optional[datetime],
) -> bool:
    cand_ids = _extract_event_ids(candidate)
    if current_ids and cand_ids:
        if current_ids & cand_ids:
            return True
        # Distinct explicit IDs represent distinct events even with matching fields.
        return False

    return _event_fingerprint(candidate, cand_dt) == current_fp


def filter_entity_history(
    event: Dict[str, Any],
    candidate_events: Optional[List[Dict[str, Any]]],
    window_minutes: Optional[int] = None,
    max_history: Optional[int] = None,
) -> List[Dict[str, Any]]:
    """
    Synchronously filters and chronologically sorts candidate historical events for `event`.

    Guarantees:
    - Entity scoping matches `_is_same_entity(event, candidate)` from `feature_engineering.py`.
    - Missing/malformed timestamps are handled safely: if `event` has no valid timestamp,
      returns `[]` (cold-start) so unknown-time or future records are never mixed in.
    - Future events (`candidate_ts > current_ts`) and events older than `window_minutes` are excluded.
    - Duplicate copies of `event` are excluded.
    - Returned list is sorted chronologically ascending and bounded by `max_history`.
    """
    if not isinstance(event, dict) or not candidate_events:
        return []

    win_mins = max(
        1,
        int(
            window_minutes
            if window_minutes is not None
            else getattr(settings, "ML_HISTORY_WINDOW_MINUTES", DEFAULT_TIME_WINDOW_MINUTES)
        ),
    )
    limit = max(
        0,
        int(
            max_history
            if max_history is not None
            else getattr(settings, "ML_HISTORY_MAX_EVENTS", 200)
        ),
    )
    if limit == 0:
        return []

    current_dt = _parse_timestamp(event.get("timestamp"))
    if current_dt is None:
        return []

    window_seconds = win_mins * 60.0
    current_ids = _extract_event_ids(event)
    current_fp = _event_fingerprint(event, current_dt)

    matched: List[Tuple[datetime, int, Dict[str, Any]]] = []
    seen_ids: set[str] = set()

    for idx, item in enumerate(candidate_events):
        if not isinstance(item, dict):
            continue
        if not _is_same_entity(event, item):
            continue

        item_dt = _parse_timestamp(item.get("timestamp"))
        if item_dt is None:
            continue

        delta_s = (current_dt - item_dt).total_seconds()
        if delta_s < 0.0 or delta_s > window_seconds:
            continue

        if _is_duplicate_of_current(event, current_ids, current_fp, item, item_dt):
            continue

        item_ids = _extract_event_ids(item)
        if item_ids:
            if item_ids & seen_ids:
                continue
            seen_ids.update(item_ids)

        matched.append((item_dt, idx, item))

    # Chronological ascending order; retain the most recent `limit` prior events if exceeded
    matched.sort(key=lambda tup: (tup[0], tup[1]))
    if len(matched) > limit:
        matched = matched[-limit:]

    return [tup[2] for tup in matched]


async def retrieve_entity_history(
    db: Any,
    event: Dict[str, Any],
    window_minutes: Optional[int] = None,
    max_history: Optional[int] = None,
) -> List[Dict[str, Any]]:
    """
    Asynchronously queries bounded recent security events from `security_events` for the
    same entity and passes them through `filter_entity_history`. Falls back safely to `[]`
    (valid cold-start path) if `db` is unavailable or `event` lacks a valid timestamp.
    """
    if db is None or not isinstance(event, dict):
        return []

    current_dt = _parse_timestamp(event.get("timestamp"))
    if current_dt is None:
        return []

    limit = max(
        0,
        int(
            max_history
            if max_history is not None
            else getattr(settings, "ML_HISTORY_MAX_EVENTS", 200)
        ),
    )
    if limit == 0:
        return []

    raw_user = _safe_str(event.get("username"))
    raw_src = _safe_str(event.get("source_ip"))
    raw_dev = _safe_str(event.get("device"))

    # Match `feature_engineering._is_same_entity` query keys:
    # username OR source_ip when either is non-empty; otherwise device.
    queries: List[Dict[str, Any]] = []
    if raw_user or raw_src:
        if raw_user:
            user_variants = list({raw_user, raw_user.lower(), raw_user.upper()})
            queries.append({"username": {"$in": user_variants}})
        if raw_src:
            src_variants = list({raw_src, raw_src.lower()})
            queries.append({"source_ip": {"$in": src_variants}})
    elif raw_dev:
        dev_variants = list({raw_dev, raw_dev.lower()})
        queries.append({"device": {"$in": dev_variants}})
    else:
        return []

    per_query_cap = min(max(limit * 2, 50), 1000)
    candidates: List[Dict[str, Any]] = []

    try:
        coll = db.get_collection("security_events")
        for q in queries:
            docs = await coll.find(q, sort=[("timestamp", -1)], limit=per_query_cap)
            candidates.extend(docs)
    except TypeError:
        # Defensive fallback if mixed timestamp types caused LocalCollection.find sort to fail
        try:
            coll = db.get_collection("security_events")
            for q in queries:
                docs = await coll.find(q, limit=per_query_cap)
                candidates.extend(docs)
        except Exception as exc:
            logger.warning(f"History retrieval failed safely, falling back to cold-start: {exc}")
            return []
    except Exception as exc:
        logger.warning(f"History retrieval failed safely, falling back to cold-start: {exc}")
        return []

    return filter_entity_history(
        event=event,
        candidate_events=candidates,
        window_minutes=window_minutes,
        max_history=limit,
    )

