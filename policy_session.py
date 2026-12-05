"""Session-scoped policy collection and deterministic candidate reconstruction.

This module deliberately does not read or write policy files. The Streamlit app
keeps the returned records in st.session_state; the candidate configuration is
always rebuilt from the immutable baseline plus the current in-memory policy list.
"""

from __future__ import annotations

import copy
import json
from typing import Any

from acl_generator import build_candidate_config_many, normalize_policy_endpoints
from endpoint_utils import endpoint_label
from traffic_selector import normalize_traffic_selector


def policy_signature(intent: dict) -> str:
    """Return a stable semantic identity for duplicate detection."""
    source, destination, direction = normalize_policy_endpoints(intent)
    selector = normalize_traffic_selector(intent)

    source_key = (source["type"], source["address"], int(source["segment_vlan"]))
    destination_key = (
        destination["type"], destination["address"], int(destination["segment_vlan"])
    )
    if direction == "both_directions":
        endpoints = sorted((source_key, destination_key))
    else:
        endpoints = [source_key, destination_key]

    return json.dumps(
        {
            "action": intent.get("action"),
            "endpoints": endpoints,
            "direction": direction,
            "protocol": selector["protocol"],
            "source_port": selector["source_port"],
            "destination_port": selector["destination_port"],
        },
        sort_keys=True,
        separators=(",", ":"),
    )


def make_policy_record(
    policy_id: int,
    intent: dict,
    original_request: str,
    clarification_answers: list[str] | None = None,
) -> dict:
    """Create an in-memory policy record from a user-confirmed interpretation."""
    # Validate immediately; do not persist malformed policy objects in session state.
    normalize_policy_endpoints(intent)
    normalize_traffic_selector(intent)
    return {
        "policy_id": int(policy_id),
        "intent": copy.deepcopy(intent),
        # In the interactive workflow, clicking Validate confirms this interpretation.
        "expected_spec": copy.deepcopy(intent),
        "original_request": str(original_request).strip(),
        "clarification_answers": [str(a).strip() for a in (clarification_answers or []) if str(a).strip()],
        "signature": policy_signature(intent),
    }


def find_duplicate_policy(policy_records: list[dict], intent: dict) -> dict | None:
    signature = policy_signature(intent)
    return next((record for record in policy_records if record.get("signature") == signature), None)


def build_session_candidate(base_config: str, policy_records: list[dict]) -> tuple[str, dict]:
    """Rebuild the whole candidate from baseline and session policies."""
    if not policy_records:
        return base_config, {"policies": [], "rule_changes": [], "policy_count": 0}

    return build_candidate_config_many(
        base_config,
        [record["intent"] for record in policy_records],
        original_requests=[record.get("original_request") for record in policy_records],
        clarification_answers_list=[record.get("clarification_answers", []) for record in policy_records],
    )


def policy_record_label(record: dict) -> str:
    intent = record["intent"]
    source, destination, direction = normalize_policy_endpoints(intent)
    selector = normalize_traffic_selector(intent)
    source_text = endpoint_label(source)
    destination_text = endpoint_label(destination)
    direction_text = "↔" if direction == "both_directions" else "→"
    selector_parts = [selector["protocol"].upper()]
    for key, label in (("source_port", "src"), ("destination_port", "dst")):
        port = selector[key]
        if port:
            port_text = (
                str(port["start"])
                if port["operator"] == "eq"
                else f"{port['start']}-{port['end']}"
            )
            selector_parts.append(f"{label}:{port_text}")
    action_text = "ALLOW" if str(intent.get("action", "block")).lower() == "allow" else "BLOCK"
    return (
        f"#{record['policy_id']} {action_text}: {source_text} {direction_text} "
        f"{destination_text} ({', '.join(selector_parts)})"
    )


def remove_policy_record(policy_records: list[dict], policy_id: int) -> list[dict]:
    """Return a new collection without the selected policy ID."""
    return [record for record in policy_records if int(record["policy_id"]) != int(policy_id)]
