import ipaddress
import re

from endpoint_utils import (
    EndpointError,
    acl_address,
    endpoint_for_segment,
    endpoint_label,
    normalize_endpoint,
    same_segment,
)
from inventory import DESTINATIONS, SERVER_VLAN, VLANS
from traffic_selector import (
    normalize_traffic_selector,
    port_match_to_acl,
    validate_request_selector_coverage,
)


def _legacy_endpoints(intent: dict) -> tuple[dict, dict]:
    """Translate the established VLAN-based intent schema to generic endpoints."""
    try:
        source_vlan = int(intent["source_vlan"])
    except (KeyError, TypeError, ValueError) as exc:
        raise ValueError("A valid source_vlan is required.") from exc

    if source_vlan not in (set(VLANS) | {SERVER_VLAN.vlan_id}):
        raise ValueError(f"VLAN {source_vlan} is not in the example network.")

    source = endpoint_for_segment(source_vlan)
    destination_name = str(intent.get("destination", "")).strip().lower()

    if destination_name == "department vlan":
        try:
            destination_vlan = int(intent["destination_vlan"])
        except (KeyError, TypeError, ValueError) as exc:
            raise ValueError("A valid destination_vlan is required for department policies.") from exc
        if destination_vlan not in VLANS:
            raise ValueError(
                f"Destination VLAN {destination_vlan} is not a configured department VLAN."
            )
        destination = endpoint_for_segment(destination_vlan)
    elif destination_name in DESTINATIONS:
        if str(intent.get("direction", "one_way")) != "one_way":
            raise ValueError("The legacy server-subnet intent is one-way only; use generic endpoints for a two-way policy.")
        destination = endpoint_for_segment(SERVER_VLAN.vlan_id)
    else:
        raise ValueError(f"Unsupported destination: {destination_name}")

    return source, destination


def normalize_policy_endpoints(intent: dict) -> tuple[dict, dict, str]:
    """Validate and canonicalize either generic or legacy structured intents."""
    if not isinstance(intent, dict):
        raise ValueError("The structured intent must be a JSON object.")
    action = str(intent.get("action", "block")).strip().lower()
    if action not in {"block", "allow"}:
        raise ValueError("Supported policy actions are block and allow.")
    # Validate L3/L4 selectors before generating any device configuration.
    normalize_traffic_selector(intent)

    if "source_endpoint" in intent or "destination_endpoint" in intent:
        if "source_endpoint" not in intent or "destination_endpoint" not in intent:
            raise ValueError("Both source_endpoint and destination_endpoint are required.")
        try:
            source = normalize_endpoint(intent["source_endpoint"])
            destination = normalize_endpoint(intent["destination_endpoint"])
        except EndpointError as exc:
            raise ValueError(str(exc)) from exc
    else:
        source, destination = _legacy_endpoints(intent)

    if same_segment(source, destination):
        raise ValueError(
            "Source and destination are in the same VLAN. This PoC uses ingress ACLs "
            "on Layer-3 VLAN interfaces, so same-VLAN host traffic does not traverse "
            "the ACL and cannot be reliably filtered here."
        )

    direction = str(intent.get("direction", "one_way")).strip().lower()
    if direction not in {"one_way", "both_directions"}:
        raise ValueError("Direction must be one_way or both_directions.")

    return source, destination, direction


def validate_structured_intent(intent: dict) -> tuple[int, str, str]:
    """Backward-compatible validator return tuple, now supporting host endpoints."""
    source, destination, _ = normalize_policy_endpoints(intent)
    return (
        int(source["segment_vlan"]),
        str(destination["match_cidr"]),
        str(source["acl_name"]),
    )


def _acl_block(config: str, acl_name: str):
    pattern = rf"(?ms)^(?P<header>ip access-list {re.escape(acl_name)}\s*\n)(?P<body>.*?)(?=^!\s*$|\Z)"
    match = re.search(pattern, config)
    if not match:
        raise ValueError(
            f"Could not find ACL {acl_name} in the baseline config. "
            "Check that the source segment has an inbound ACL."
        )
    return match, match.group("header"), match.group("body")


_ACL_SEQUENCE_RE = re.compile(r"^(?P<indent>\s*)(?P<sequence>\d+)(?P<separator>\s+)(?P<command>.*)$")


def _normalize_acl_command(command: str) -> str:
    return " ".join(command.strip().lower().split())


def _acl_address_covers(tokens: list[str], index: int, endpoint: dict) -> tuple[bool, int]:
    """Check whether an existing ACL address token covers an endpoint.

    Supports the simple Arista forms used in the project baseline: ``any``,
    ``host A.B.C.D`` and IPv4 CIDR/prefix addresses.
    """
    if index >= len(tokens):
        return False, index
    token = tokens[index].lower()
    if token == "any":
        return True, index + 1
    if token == "host":
        if index + 1 >= len(tokens):
            return False, index + 1
        try:
            existing = ipaddress.ip_network(f"{tokens[index + 1]}/32", strict=False)
            requested = ipaddress.ip_network(endpoint["match_cidr"], strict=False)
            return requested.subnet_of(existing), index + 2
        except ValueError:
            return False, index + 2
    try:
        existing = ipaddress.ip_network(token, strict=False)
        requested = ipaddress.ip_network(endpoint["match_cidr"], strict=False)
        return requested.subnet_of(existing), index + 1
    except ValueError:
        return False, index + 1


def _parse_acl_port_clause(tokens: list[str], index: int) -> tuple[dict | None, int]:
    """Parse an optional Arista ACL port clause at ``index``."""
    if index >= len(tokens):
        return None, index
    operator = tokens[index].lower()
    try:
        if operator == "eq" and index + 1 < len(tokens):
            value = int(tokens[index + 1])
            if 1 <= value <= 65535:
                return {"operator": "eq", "start": value, "end": value}, index + 2
        if operator == "range" and index + 2 < len(tokens):
            start, end = int(tokens[index + 1]), int(tokens[index + 2])
            if 1 <= start <= end <= 65535:
                return {"operator": "range", "start": start, "end": end}, index + 3
    except ValueError:
        return None, index
    return None, index


def _port_selector_covers(existing: dict | None, requested: dict | None) -> bool:
    if existing is None:
        return True
    if requested is None:
        return False
    return existing["start"] <= requested["start"] and existing["end"] >= requested["end"]


def _rule_covers_selector(
    command: str,
    source_endpoint: dict,
    destination_endpoint: dict,
    selector: dict,
    *,
    required_action: str | None = None,
) -> bool:
    """Whether one existing ACL entry covers the complete requested traffic space.

    This is intentionally limited to the Arista IPv4 ACL forms used by this PoC:
    any, host, CIDR, and optional eq/range source/destination port clauses.
    """
    tokens = command.strip().lower().split()
    if len(tokens) < 4:
        return False
    action, protocol = tokens[0], tokens[1]
    if required_action and action != required_action:
        return False
    if action not in {"permit", "deny"}:
        return False
    if protocol != "ip" and protocol != selector["protocol"]:
        return False
    if selector["protocol"] == "ip" and protocol != "ip":
        return False

    source_covers, index = _acl_address_covers(tokens, 2, source_endpoint)
    if not source_covers:
        return False
    existing_source_port, index = _parse_acl_port_clause(tokens, index)
    destination_covers, index = _acl_address_covers(tokens, index, destination_endpoint)
    if not destination_covers:
        return False
    existing_destination_port, index = _parse_acl_port_clause(tokens, index)
    if index != len(tokens):
        return False
    return (
        _port_selector_covers(existing_source_port, selector["source_port"])
        and _port_selector_covers(existing_destination_port, selector["destination_port"])
    )


def _earlier_deny_covers(
    command: str,
    source_endpoint: dict,
    destination_endpoint: dict,
    selector: dict,
) -> bool:
    return _rule_covers_selector(
        command, source_endpoint, destination_endpoint, selector, required_action="deny"
    )


def _is_catch_all_deny(command: str, selector: dict) -> bool:
    """Identify a port-unconstrained explicit deny covering every endpoint."""
    tokens = command.strip().lower().split()
    return (
        len(tokens) == 4
        and tokens[0] == "deny"
        and tokens[1] in {"ip", selector["protocol"]}
        and tokens[2:] == ["any", "any"]
    )


def _insert_acl_rule(
    config: str,
    acl_name: str,
    source_endpoint: dict,
    destination_endpoint: dict,
    selector: dict,
    action: str,
) -> tuple[str, dict]:
    """Insert a permit/deny rule without destroying existing ACL entries.

    Deny rules are inserted before the first explicit permit. Permit rules are
    inserted before the first deny so they can create a scoped exception; when
    no deny exists and a covering permit already applies, the request is a no-op.
    """
    action = str(action).strip().lower()
    if action not in {"block", "allow"}:
        raise ValueError("Supported policy actions are block and allow.")

    match, header, body = _acl_block(config, acl_name)
    lines = body.splitlines()

    protocol = selector["protocol"]
    source_port_clause = port_match_to_acl(selector["source_port"])
    destination_port_clause = port_match_to_acl(selector["destination_port"])
    source_port_text = f" {source_port_clause}" if source_port_clause else ""
    destination_port_text = f" {destination_port_clause}" if destination_port_clause else ""
    acl_action = "deny" if action == "block" else "permit"
    command = (
        f"{acl_action} {protocol} {acl_address(source_endpoint)}{source_port_text} "
        f"{acl_address(destination_endpoint)}{destination_port_text}"
    )
    normalized_command = _normalize_acl_command(command)

    entries = []
    for index, line in enumerate(lines):
        parsed = _ACL_SEQUENCE_RE.match(line)
        if parsed:
            entries.append({
                "index": index,
                "sequence": int(parsed.group("sequence")),
                "command": parsed.group("command"),
                "indent": parsed.group("indent"),
                "separator": parsed.group("separator"),
            })

    duplicate = next(
        (entry for entry in entries if _normalize_acl_command(entry["command"]) == normalized_command),
        None,
    )
    if duplicate:
        return config, {
            "acl_name": acl_name,
            "status": "duplicate",
            "sequence": duplicate["sequence"],
            "rule": command,
            "message": f"An identical {acl_action} rule already exists; no duplicate was inserted.",
        }

    # For an allow request, an earlier permit that covers the complete selector
    # already implements the requested outcome. A deny appearing before that
    # permit means the permit cannot be relied upon; insert an exception before
    # the first deny instead.
    if action == "allow":
        first_deny = next(
            (entry for entry in entries if entry["command"].strip().lower().startswith("deny ")),
            None,
        )
        earlier_entries = entries if first_deny is None else [e for e in entries if e["index"] < first_deny["index"]]
        existing_permit = next(
            (
                entry for entry in earlier_entries
                if _rule_covers_selector(
                    entry["command"], source_endpoint, destination_endpoint,
                    selector, required_action="permit",
                )
            ),
            None,
        )
        if existing_permit is not None:
            return config, {
                "acl_name": acl_name,
                "status": "already_allowed_by_existing_permit",
                "sequence": existing_permit["sequence"],
                "rule": command,
                "covered_by": existing_permit["command"],
                "message": "An existing permit rule already allows the requested traffic; no rule was inserted.",
            }
        insertion_index = first_deny["index"] if first_deny is not None else len(lines)
        insertion_reference = first_deny["command"] if first_deny is not None else "implicit deny"
    else:
        permit_entry = next(
            (entry for entry in entries if entry["command"].strip().lower().startswith("permit ")),
            None,
        )
        if permit_entry is None:
            explicit_catch_all = next(
                (entry for entry in entries if _is_catch_all_deny(entry["command"], selector)),
                None,
            )
            if explicit_catch_all is not None:
                return config, {
                    "acl_name": acl_name,
                    "status": "already_enforced_by_explicit_deny",
                    "sequence": explicit_catch_all["sequence"],
                    "rule": command,
                    "covered_by": explicit_catch_all["command"],
                    "message": "An existing explicit deny ip any any already blocks this traffic; no rule was inserted.",
                }
            return config, {
                "acl_name": acl_name,
                "status": "already_enforced_by_implicit_deny",
                "sequence": None,
                "rule": command,
                "message": "No explicit permit exists in this ACL; unmatched traffic is already denied by the implicit deny.",
            }

        preceding_deny_entries = [
            entry for entry in entries
            if entry["index"] < permit_entry["index"]
            and entry["command"].strip().lower().startswith("deny ")
        ]
        covering_deny = next(
            (
                entry for entry in preceding_deny_entries
                if _earlier_deny_covers(
                    entry["command"], source_endpoint, destination_endpoint, selector
                )
            ),
            None,
        )
        if covering_deny is not None:
            return config, {
                "acl_name": acl_name,
                "status": "already_enforced_by_existing_deny",
                "sequence": covering_deny["sequence"],
                "rule": command,
                "covered_by": covering_deny["command"],
                "message": "An earlier deny rule already covers the requested traffic; no redundant rule was inserted.",
            }
        insertion_index = permit_entry["index"]
        insertion_reference = permit_entry["command"]

    preceding_sequences = [entry["sequence"] for entry in entries if entry["index"] < insertion_index]
    following_sequences = [entry["sequence"] for entry in entries if entry["index"] >= insertion_index]
    previous_sequence = max(preceding_sequences, default=0)
    next_sequence = min(following_sequences, default=65536)
    used_sequences = {entry["sequence"] for entry in entries}

    sequence = None
    if next_sequence - previous_sequence > 1:
        preferred = previous_sequence + max(1, (next_sequence - previous_sequence) // 2)
        candidates = [preferred]
        candidates.extend(range(previous_sequence + 1, next_sequence))
        sequence = next((value for value in candidates if value not in used_sequences), None)

    resequenced = sequence is None
    inserted_line = f"   {sequence} {command}" if sequence is not None else f"   __NEW_RULE__ {command}"
    lines.insert(insertion_index, inserted_line)

    if resequenced:
        next_number = 10
        resequenced_lines = []
        for line in lines:
            parsed = _ACL_SEQUENCE_RE.match(line)
            if parsed:
                resequenced_lines.append(
                    f"{parsed.group('indent')}{next_number}{parsed.group('separator')}{parsed.group('command')}"
                )
                next_number += 10
            elif line.startswith("   __NEW_RULE__ "):
                resequenced_lines.append(f"   {next_number} {command}")
                sequence = next_number
                next_number += 10
            else:
                resequenced_lines.append(line)
        lines = resequenced_lines

    new_body = "\n".join(lines)
    if body.endswith("\n") or new_body:
        new_body += "\n"
    updated_block = header + new_body
    updated_config = config[:match.start()] + updated_block + config[match.end():]

    verb = "permit" if action == "allow" else "deny"
    return updated_config, {
        "acl_name": acl_name,
        "status": "inserted",
        "sequence": sequence,
        "rule": command,
        "resequenced": resequenced,
        "inserted_before": insertion_reference,
        "message": (
            f"Inserted {verb} before {insertion_reference} to enforce the requested {action} policy."
        ),
    }


def _insert_deny_rule(
    config: str,
    acl_name: str,
    source_endpoint: dict,
    destination_endpoint: dict,
    selector: dict,
) -> tuple[str, dict]:
    """Backward-compatible deny insertion helper used by existing tests."""
    return _insert_acl_rule(
        config, acl_name, source_endpoint, destination_endpoint, selector, "block"
    )


def _policy_specificity(intent: dict) -> tuple:
    """Return a sortable score: broad policies first, more-specific exceptions last."""
    source, destination, _ = normalize_policy_endpoints(intent)
    selector = normalize_traffic_selector(intent)
    source_prefix = ipaddress.ip_network(source["match_cidr"], strict=False).prefixlen
    destination_prefix = ipaddress.ip_network(destination["match_cidr"], strict=False).prefixlen
    protocol_specificity = 0 if selector["protocol"] == "ip" else 1
    port_values = [selector["source_port"], selector["destination_port"]]
    constrained = [port for port in port_values if port is not None]
    port_width = sum(port["end"] - port["start"] + 1 for port in constrained)
    # A narrower range gets a higher score. Keep an empty-port policy broader.
    port_narrowness = -port_width if constrained else 0
    return (
        source_prefix + destination_prefix,
        protocol_specificity,
        len(constrained),
        port_narrowness,
    )


def _selector_is_subset(inner: dict, outer: dict) -> bool:
    """Whether the inner protocol/port selector is contained in the outer one."""
    inner_selector = normalize_traffic_selector(inner)
    outer_selector = normalize_traffic_selector(outer)
    if outer_selector["protocol"] != "ip" and inner_selector["protocol"] != outer_selector["protocol"]:
        return False
    for field in ("source_port", "destination_port"):
        outer_port = outer_selector[field]
        inner_port = inner_selector[field]
        if outer_port is None:
            continue
        if inner_port is None:
            return False
        if inner_port["start"] < outer_port["start"] or inner_port["end"] > outer_port["end"]:
            return False
    return True


def _leg_is_subset(inner: dict, outer: dict) -> bool:
    if inner["acl_name"] != outer["acl_name"]:
        return False
    try:
        inner_source = ipaddress.ip_network(inner["source_cidr"], strict=False)
        outer_source = ipaddress.ip_network(outer["source_cidr"], strict=False)
        inner_destination = ipaddress.ip_network(inner["destination_cidr"], strict=False)
        outer_destination = ipaddress.ip_network(outer["destination_cidr"], strict=False)
    except ValueError:
        return False
    return (
        inner_source.subnet_of(outer_source)
        and inner_destination.subnet_of(outer_destination)
        and _selector_is_subset(inner, outer)
    )


def _leg_spaces_overlap(first: dict, second: dict) -> bool:
    if first["acl_name"] != second["acl_name"]:
        return False
    try:
        first_source = ipaddress.ip_network(first["source_cidr"], strict=False)
        second_source = ipaddress.ip_network(second["source_cidr"], strict=False)
        first_destination = ipaddress.ip_network(first["destination_cidr"], strict=False)
        second_destination = ipaddress.ip_network(second["destination_cidr"], strict=False)
    except ValueError:
        return False
    if not first_source.overlaps(second_source) or not first_destination.overlaps(second_destination):
        return False
    a, b = first["protocol"], second["protocol"]
    if a != "ip" and b != "ip" and a != b:
        return False
    for field in ("source_port", "destination_port"):
        ap, bp = first[field], second[field]
        if ap is not None and bp is not None:
            if ap["end"] < bp["start"] or bp["end"] < ap["start"]:
                return False
    return True


def _reject_ambiguous_policy_conflicts(policies: list[dict]) -> None:
    """Reject opposite-action overlaps unless one policy is a strict exception."""
    for left_index, left in enumerate(policies):
        left_legs = left["directions"]
        for right in policies[left_index + 1:]:
            if left["action"] == right["action"]:
                continue
            for left_leg in left_legs:
                for right_leg in right["directions"]:
                    if not _leg_spaces_overlap(left_leg, right_leg):
                        continue
                    left_subset = _leg_is_subset(left_leg, right_leg)
                    right_subset = _leg_is_subset(right_leg, left_leg)
                    if left_subset and right_subset:
                        raise ValueError(
                            "Conflicting allow/block policies have identical traffic scope. "
                            "Remove or replace one policy before validating the session."
                        )
                    if not left_subset and not right_subset:
                        raise ValueError(
                            "Conflicting allow/block policies overlap without a clear specificity hierarchy. "
                            "Refine the host, subnet, protocol, or port selector."
                        )

def _direction_policy(source: dict, destination: dict, selector: dict) -> dict:
    return {
        "source_type": source["type"],
        "source_address": source["address"],
        "source_cidr": source["match_cidr"],
        "source_label": (f"Host {source['address']} ({source['segment_name']})" if source["type"] == "host" else source["segment_name"]),
        "source_vlan": int(source["segment_vlan"]),
        "source_segment_subnet": source["segment_subnet"],
        "destination_type": destination["type"],
        "destination_address": destination["address"],
        "destination_cidr": destination["match_cidr"],
        "destination_label": (f"Host {destination['address']} ({destination['segment_name']})" if destination["type"] == "host" else destination["segment_name"]),
        "destination_vlan": int(destination["segment_vlan"]),
        "destination_segment_subnet": destination["segment_subnet"],
        "acl_name": source["acl_name"],
        "protocol": selector["protocol"],
        "source_port": selector["source_port"],
        "destination_port": selector["destination_port"],
        "node": "dist-sw01",
    }


def build_candidate_config(
    base_config: str,
    intent: dict,
    *,
    original_request: str | None = None,
    clarification_answers: list[str] | None = None,
) -> tuple[str, dict]:
    """Build a candidate config for subnet/host endpoints, optionally both ways.

    When the original natural-language request is supplied, enforce a final
    selector-coverage check before generating ACL text. This prevents a model
    from silently dropping a requested protocol/port or broadening a named
    service into an unrestricted protocol rule.
    """
    source, destination, direction = normalize_policy_endpoints(intent)
    selector = normalize_traffic_selector(intent)
    if original_request is not None:
        validate_request_selector_coverage(
            original_request,
            intent,
            clarification_answers=clarification_answers,
        )

    action = str(intent.get("action", "block")).strip().lower()
    endpoint_pairs = [(source, destination)]
    if direction == "both_directions":
        endpoint_pairs.append((destination, source))

    candidate = base_config
    directional_policies = []
    rule_changes = []
    for leg_source, leg_destination in endpoint_pairs:
        candidate, change = _insert_acl_rule(
            candidate,
            leg_source["acl_name"],
            leg_source,
            leg_destination,
            selector,
            action,
        )
        rule_changes.append(change)
        directional_policies.append(_direction_policy(leg_source, leg_destination, selector))

    policy = dict(directional_policies[0])
    policy.update({
        "source_endpoint": source,
        "destination_endpoint": destination,
        "direction": direction,
        "directions": directional_policies,
        "is_bidirectional": direction == "both_directions",
        "action": action,
        "rule_changes": rule_changes,
        **selector,
    })
    return candidate, policy


def build_candidate_config_many(
    base_config: str,
    intents: list[dict],
    *,
    original_requests: list[str | None] | None = None,
    clarification_answers_list: list[list[str] | None] | None = None,
) -> tuple[str, dict]:
    """Build one cumulative candidate from an immutable baseline and many intents."""
    if not isinstance(intents, list) or not intents:
        raise ValueError("At least one policy intent is required to build a candidate configuration.")

    count = len(intents)
    original_requests = original_requests or [None] * count
    clarification_answers_list = clarification_answers_list or [None] * count
    if len(original_requests) != count or len(clarification_answers_list) != count:
        raise ValueError("Policy intents, original_requests and clarification answer lists must have equal lengths.")

    # Prepare policy metadata first so opposite-action overlaps can be checked
    # before any candidate text is produced. Less-specific policies are applied
    # first; more-specific policies are inserted later and therefore take
    # precedence as explicit exceptions (e.g. allow one host inside a blocked subnet).
    prepared = []
    for index, (intent, original_request, clarification_answers) in enumerate(zip(
        intents, original_requests, clarification_answers_list
    )):
        source, destination, direction = normalize_policy_endpoints(intent)
        selector = normalize_traffic_selector(intent)
        endpoint_pairs = [(source, destination)]
        if direction == "both_directions":
            endpoint_pairs.append((destination, source))
        action = str(intent.get("action", "block")).strip().lower()
        if action not in {"block", "allow"}:
            raise ValueError("Supported policy actions are block and allow.")
        prepared.append({
            "index": index,
            "intent": intent,
            "original_request": original_request,
            "clarification_answers": clarification_answers,
            "action": action,
            "specificity": _policy_specificity(intent),
            "directions": [_direction_policy(a, b, selector) for a, b in endpoint_pairs],
        })

    _reject_ambiguous_policy_conflicts(prepared)
    ordered = sorted(prepared, key=lambda item: (item["specificity"], item["index"]))

    candidate = base_config
    policies_by_index = {}
    all_rule_changes = []
    for item in ordered:
        candidate, policy = build_candidate_config(
            candidate,
            item["intent"],
            original_request=item["original_request"],
            clarification_answers=item["clarification_answers"],
        )
        policies_by_index[item["index"]] = policy
        all_rule_changes.extend(policy.get("rule_changes", []))

    policies = [policies_by_index[index] for index in range(count)]

    return candidate, {
        "policies": policies,
        "rule_changes": all_rule_changes,
        "policy_count": count,
    }
