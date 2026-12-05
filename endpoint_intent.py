"""Deterministic endpoint extraction and clarification for host/subnet ACL policies."""

from __future__ import annotations

import re
from typing import Any

from endpoint_utils import EndpointError, endpoint_for_ip, endpoint_for_segment, endpoint_label, same_segment
from inventory import HOSTS, SEGMENTS, SERVER_VLAN, VLANS

IPV4_TOKEN = re.compile(
    r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?:/\d{1,2})?(?=$|[\s,;\)\]}!?\.])"
)


def _segment_endpoint_mentions(text: str) -> list[tuple[int, int, dict]]:
    mentions: list[tuple[int, int, dict]] = []

    # Department labels. Bare "IT" is case-sensitive to avoid matching the
    # common English pronoun; qualified forms may be case-insensitive.
    department_vlan_by_name = {segment.label.casefold(): vlan for vlan, segment in VLANS.items()}
    for name, vlan_id in department_vlan_by_name.items():
        if name == "it":
            patterns = [
                re.compile(r"\bIT\b"),
                re.compile(r"\bIT\s+(?:department|team|network|VLAN|subnet)\b", re.IGNORECASE),
            ]
        else:
            patterns = [re.compile(rf"\b{re.escape(name)}(?:\s+(?:department|network|subnet|VLAN))?\b", re.IGNORECASE)]
        for pattern in patterns:
            for match in pattern.finditer(text):
                mentions.append((match.start(), match.end(), endpoint_for_segment(vlan_id)))

    # Explicit hostnames from the implemented endpoint inventory.
    for hostname, address in HOSTS.items():
        pattern = re.compile(rf"(?<![A-Za-z0-9_-]){re.escape(hostname)}(?![A-Za-z0-9_-])", re.IGNORECASE)
        for match in pattern.finditer(text):
            mentions.append((match.start(), match.end(), endpoint_for_ip(address)))

    # Server-segment aliases.
    for pattern in (
        r"\bserver\s+(?:subnet|network|farm)\b",
        r"\binternal\s+servers?\b",
        r"\bservers\b",
        r"\bVLAN\s*100\b",
    ):
        for match in re.finditer(pattern, text, re.IGNORECASE):
            mentions.append((match.start(), match.end(), endpoint_for_segment(SERVER_VLAN.vlan_id)))

    # Explicit VLAN references (including VLAN 10/20/30/40/100).
    for match in re.finditer(r"\bVLAN\s*(10|20|30|40|100)\b", text, re.IGNORECASE):
        mentions.append((match.start(), match.end(), endpoint_for_segment(int(match.group(1)))))

    return mentions


def endpoint_mentions(text: str) -> list[tuple[int, int, dict]]:
    """Return endpoint mentions in text, resolving each against the inventory."""
    mentions = _segment_endpoint_mentions(text)

    for match in IPV4_TOKEN.finditer(text):
        try:
            endpoint = endpoint_for_ip(match.group(0))
        except EndpointError as exc:
            raise EndpointError(str(exc)) from exc
        mentions.append((match.start(), match.end(), endpoint))

    mentions.sort(key=lambda item: (item[0], -(item[1] - item[0])))

    # Remove exact duplicate aliases. If a department label and a host IP from
    # that same segment are adjacent without a directional connector, treat
    # them as one more-specific host endpoint (e.g. "IT host 10.40.40.25").
    result: list[tuple[int, int, dict]] = []
    for start, end, endpoint in mentions:
        duplicate_index = next(
            (
                index for index, (_, _, existing) in enumerate(result)
                if existing["segment_vlan"] == endpoint["segment_vlan"]
                and existing["type"] == endpoint["type"]
                and existing["address"] == endpoint["address"]
            ),
            None,
        )
        if duplicate_index is not None:
            continue

        alias_index = None
        for index, (old_start, old_end, existing) in enumerate(result):
            if existing["segment_vlan"] != endpoint["segment_vlan"]:
                continue
            if {existing["type"], endpoint["type"]} != {"host", "subnet"}:
                continue
            gap_start, gap_end = min(old_end, end), max(start, old_start)
            if gap_end - gap_start > 40:
                continue
            between = text[min(old_end, end):max(start, old_start)]
            if re.search(r"\bto\b|->|→|\bfrom\b|\band\b|\bbetween\b", between, re.IGNORECASE):
                continue
            alias_index = index
            break
        if alias_index is not None:
            old = result[alias_index]
            if endpoint["type"] == "host":
                result[alias_index] = (min(old[0], start), max(old[1], end), endpoint)
            continue

        result.append((start, end, endpoint))

    result.sort(key=lambda item: item[0])
    return result


def _has_bidirectional_marker(text: str) -> bool:
    return bool(re.search(
        r"\bbidirectional\b|\bboth\s+directions?\b|\bboth\s+ways\b|"
        r"\bin\s+both\s+directions?\b|\beach\s+direction\b|\beach\s+way\b|"
        r"\bmutual(?:ly)?\b|\bvice\s+versa\b",
        text,
        re.IGNORECASE,
    ))


def _direction_between(text: str, first: tuple[int, int, dict], second: tuple[int, int, dict]) -> str | None:
    between = text[first[1]:second[0]].lower()
    prefix = text[max(0, first[0] - 25):first[0]].lower()

    # "Block host A from accessing/reaching B" means A -> B. By contrast,
    # "Block access to A from B" means B -> A.
    if re.search(r"\bfrom\s+(?:access(?:ing)?|reach(?:ing)?|communicat(?:e|ing))", between):
        return "forward"
    if re.search(r"\bfrom\b", between) and not re.search(r"\bto\b|->|→", between):
        # Allow articles and endpoint qualifiers in inverted constructions such
        # as "block access to the server subnet from Sales". The first-mentioned
        # endpoint is the destination in that wording.
        destination_prefix = (
            r"\bto\s+(?:(?:the|a|an)\s+)?(?:host\s+|subnet\s+)?$|"
            r"\baccess\s+to\s+(?:(?:the|a|an)\s+)?(?:host\s+|subnet\s+)?$"
        )
        if re.search(destination_prefix, prefix):
            return "reverse"
        return "forward"
    if re.search(
        r"\bto\b|->|→|\btoward(?:s)?\b|\bdestined\s+for\b|"
        r"\boriginating\s+in\b|\baccess(?:es|ing)?\b|\breach(?:es|ing)?\b|"
        r"\bcommunicat(?:e|es|ing)\s+with\b",
        between,
    ):
        return "forward"
    # "Block traffic from A ... B" may use a bare "access" after A.
    if re.search(r"\bfrom\s*$", prefix) and re.search(r"\baccess|\breach|\bcommunicat", between):
        return "forward"
    return None


def _simple_label(endpoint: dict) -> str:
    if endpoint["type"] == "host":
        return f"Host {endpoint['address']} ({endpoint['segment_name']})"
    return endpoint["segment_name"]


def _build_intent(source: dict, destination: dict, direction: str = "one_way") -> dict:
    if same_segment(source, destination):
        raise EndpointError(
            "Source and destination are in the same VLAN. This PoC uses ingress ACLs "
            "on Layer-3 VLAN interfaces, so same-VLAN host traffic does not traverse "
            "the ACL and cannot be reliably blocked here."
        )
    if direction not in {"one_way", "both_directions"}:
        raise EndpointError("Direction must be one_way or both_directions.")

    destination_legacy = (
        "server subnet"
        if destination["segment_vlan"] == SERVER_VLAN.vlan_id and destination["type"] == "subnet"
        else "department VLAN"
        if destination["type"] == "subnet"
        else "host endpoint"
    )
    return {
        "action": "block",
        "source_endpoint": source,
        "destination_endpoint": destination,
        "source_type": source["type"],
        "source_address": source["address"],
        "source_name": endpoint_label(source),
        "source_department": source["segment_name"],
        "source_vlan": int(source["segment_vlan"]),
        "source_subnet": source["segment_subnet"],
        "source_match": source["match_cidr"],
        "destination": destination_legacy,
        "destination_type": destination["type"],
        "destination_address": destination["address"],
        "destination_name": endpoint_label(destination),
        "destination_department": destination["segment_name"],
        "destination_vlan": int(destination["segment_vlan"]),
        "destination_subnet": destination["segment_subnet"],
        "destination_match": destination["match_cidr"],
        "direction": direction,
        "protocol": "ip",
        "source_port": None,
        "destination_port": None,
    }


def _unsupported(reason: str) -> dict:
    return {"status": "unsupported", "reason": reason}



def resolve_named_server_request(text: str) -> dict | None:
    """Resolve department/server segment wording using grammatical endpoint roles.

    This is deliberately separate from the department-only legacy resolver:
    Servers is a valid source as well as a destination. We only claim requests
    that mention the configured server segment and contain no literal IPv4
    address; host-address requests continue through ``resolve_endpoint_request``.
    """
    if IPV4_TOKEN.search(text):
        return None

    try:
        mentions = endpoint_mentions(text)
    except EndpointError as exc:
        return _unsupported(str(exc))

    if not any(item[2]["segment_vlan"] == SERVER_VLAN.vlan_id for item in mentions):
        return None
    if len(mentions) > 2:
        return _unsupported("This PoC supports exactly two endpoints per policy.")

    if len(mentions) == 2:
        first, second = mentions
        if same_segment(first[2], second[2]):
            return _unsupported(
                "Both endpoints are in the same VLAN. The current PoC validates ingress ACLs "
                "on Layer-3 VLAN interfaces and cannot reliably block same-VLAN traffic."
            )
        if _has_bidirectional_marker(text):
            try:
                return {"status": "ready", "intent": _build_intent(first[2], second[2], "both_directions")}
            except EndpointError as exc:
                return _unsupported(str(exc))

        direction = _direction_between(text, first, second)
        if direction is None:
            # "Inbound block on VLAN X for the server network" is a common
            # ACL-oriented phrasing: inbound on X means traffic entering from X.
            if (
                first[2]["segment_vlan"] != SERVER_VLAN.vlan_id
                and second[2]["segment_vlan"] == SERVER_VLAN.vlan_id
                and re.search(r"\binbound\b", text, re.IGNORECASE)
            ):
                direction = "forward"

        if direction == "forward":
            source, destination = first[2], second[2]
        elif direction == "reverse":
            source, destination = second[2], first[2]
        else:
            return {
                "status": "clarification_required",
                "question": (
                    f"Should traffic be blocked from {_simple_label(first[2])} to "
                    f"{_simple_label(second[2])}, in the reverse direction, or both directions?"
                ),
                "missing_fields": ["direction"],
                "known_endpoints": [first[2], second[2]],
            }
        try:
            return {"status": "ready", "intent": _build_intent(source, destination)}
        except EndpointError as exc:
            return _unsupported(str(exc))

    if len(mentions) == 1:
        start, end, endpoint = mentions[0]
        before = text[:start].lower()
        after = text[end:].lower()
        if re.search(r"\b(?:from|source)\s+(?:the\s+)?(?:host\s+|subnet\s+)?$", before):
            role = "source"
        elif re.search(r"\b(?:to|destination|access\s+to)\s+(?:(?:the|a|an)\s+)?(?:host\s+|subnet\s+)?$", before):
            role = "destination"
        elif re.search(r"\bfrom\b", after):
            role = "destination"
        else:
            role = None

        if role == "source":
            return {
                "status": "clarification_required",
                "question": f"What destination should {_simple_label(endpoint)} be blocked from reaching? Provide a configured department subnet.",
                "missing_fields": ["destination_endpoint"],
                "known_endpoint": endpoint,
                "known_endpoint_role": "source",
            }
        if role == "destination":
            # Preserve the established department-to-Servers clarification
            # contract (missing source_vlan) for the most common request form.
            if endpoint["segment_vlan"] == SERVER_VLAN.vlan_id:
                return None
            return {
                "status": "clarification_required",
                "question": f"Which source department or subnet should be blocked from reaching {_simple_label(endpoint)}?",
                "missing_fields": ["source_endpoint"],
                "known_endpoint": endpoint,
                "known_endpoint_role": "destination",
            }
        if role is None:
            # Do not reinterpret a bare server mention as either source or
            # destination. Keep the existing department-to-Servers fallback.
            return None
        return {
            "status": "clarification_required",
            "question": f"Should {_simple_label(endpoint)} be the source or destination of the block policy?",
            "missing_fields": ["endpoint_role"],
            "known_endpoint": endpoint,
        }

    return {
        "status": "clarification_required",
        "question": "Which configured department should be paired with the server subnet, and in which direction should traffic be blocked?",
        "missing_fields": ["source_endpoint", "destination_endpoint"],
    }


def resolve_endpoint_request(text: str) -> dict | None:
    """Resolve any request containing at least one explicit IPv4 endpoint.

    Requests without IP literals are left to the existing department-level
    resolver, preserving its clarification behaviour.
    """
    if not IPV4_TOKEN.search(text):
        if re.search(r"\bhost\b|\bsingle\s+device\b|\bendpoint\b", text, re.IGNORECASE):
            return _unsupported(
                "A host-level ACL requires an explicit host IPv4 address for each host endpoint. "
                "For example: 'Block host 10.40.40.25 from accessing the server subnet'."
            )
        return None

    try:
        mentions = endpoint_mentions(text)
    except EndpointError as exc:
        return _unsupported(str(exc))
    if len(mentions) > 2:
        return _unsupported("This PoC supports exactly two endpoints per policy.")
    if not mentions:
        return {
            "status": "clarification_required",
            "question": "Which source and destination IP addresses or configured subnets should be blocked?",
            "missing_fields": ["source_endpoint", "destination_endpoint"],
        }

    if len(mentions) == 2:
        first, second = mentions
        if same_segment(first[2], second[2]):
            return _unsupported(
                "Both endpoints are in the same VLAN. The current PoC validates ingress ACLs "
                "on Layer-3 VLAN interfaces and cannot reliably block same-VLAN traffic."
            )

        if _has_bidirectional_marker(text):
            try:
                return {"status": "ready", "intent": _build_intent(first[2], second[2], "both_directions")}
            except EndpointError as exc:
                return _unsupported(str(exc))

        direction = _direction_between(text, first, second)
        if direction is None:
            # "Inbound block on VLAN X for the server network" is a common
            # ACL-oriented phrasing: inbound on X means traffic entering from X.
            if (
                first[2]["segment_vlan"] != SERVER_VLAN.vlan_id
                and second[2]["segment_vlan"] == SERVER_VLAN.vlan_id
                and re.search(r"\binbound\b", text, re.IGNORECASE)
            ):
                direction = "forward"

        if direction == "forward":
            source, destination = first[2], second[2]
        elif direction == "reverse":
            source, destination = second[2], first[2]
        else:
            return {
                "status": "clarification_required",
                "question": (
                    f"Should traffic be blocked from {_simple_label(first[2])} to "
                    f"{_simple_label(second[2])}, in the reverse direction, or both directions?"
                ),
                "missing_fields": ["direction"],
                "known_endpoints": [first[2], second[2]],
            }
        try:
            return {"status": "ready", "intent": _build_intent(source, destination)}
        except EndpointError as exc:
            return _unsupported(str(exc))

    # One endpoint is explicit. Infer its role only from directional language;
    # otherwise ask whether it is the source or destination.
    start, end, endpoint = mentions[0]
    before = text[:start].lower()
    after = text[end:].lower()
    if re.search(r"\b(?:from|source)\s+(?:host\s+|subnet\s+)?$", before) or re.search(
        r"\bfrom\s*$", before
    ):
        role = "source"
    elif re.search(r"\b(?:to|destination|access\s+to)\s+(?:host\s+|subnet\s+)?$", before):
        role = "destination"
    elif re.search(r"\bfrom\b", after):
        role = "destination"
    else:
        role = None

    if role == "source":
        return {
            "status": "clarification_required",
            "question": f"What destination should {endpoint_label(endpoint)} be blocked from reaching? Provide a host IP or configured subnet.",
            "missing_fields": ["destination_endpoint"],
            "known_endpoint": endpoint,
            "known_endpoint_role": "source",
        }
    if role == "destination":
        return {
            "status": "clarification_required",
            "question": f"Which source host or configured subnet should be blocked from reaching {endpoint_label(endpoint)}?",
            "missing_fields": ["source_endpoint"],
            "known_endpoint": endpoint,
            "known_endpoint_role": "destination",
        }

    return {
        "status": "clarification_required",
        "question": f"Should {endpoint_label(endpoint)} be the source or destination of the block policy?",
        "missing_fields": ["endpoint_role"],
        "known_endpoint": endpoint,
    }


def resolve_endpoint_clarification(original_request: str, previous_result: dict, answer: str) -> dict | None:
    """Resolve host/subnet endpoint or direction clarifications deterministically."""
    missing = set(previous_result.get("missing_fields", []))
    if not missing.intersection({"source_endpoint", "destination_endpoint", "endpoint_role", "direction"}):
        return None

    answer = str(answer or "").strip()
    if not answer:
        return {
            "status": "clarification_required",
            "question": previous_result.get("question", "Please provide the missing endpoint information."),
            "missing_fields": list(missing),
        }

    if "endpoint_role" in missing:
        role_answer = answer.casefold()
        endpoint = previous_result.get("known_endpoint")
        if not isinstance(endpoint, dict):
            return _unsupported("The pending endpoint clarification has lost its context; please submit the original request again.")
        if role_answer in {"source", "source endpoint", "from", "sender"}:
            next_role = "source"
            missing_field = "destination_endpoint"
            question = f"What destination should {endpoint_label(endpoint)} be blocked from reaching? Provide a host IP or configured subnet."
        elif role_answer in {"destination", "destination endpoint", "target", "to"}:
            next_role = "destination"
            missing_field = "source_endpoint"
            question = f"Which source host or configured subnet should be blocked from reaching {endpoint_label(endpoint)}?"
        else:
            return {
                "status": "clarification_required",
                "question": previous_result.get("question", "Should this endpoint be the source or destination?"),
                "missing_fields": ["endpoint_role"],
                "known_endpoint": endpoint,
            }
        return {
            "status": "clarification_required",
            "question": question,
            "missing_fields": [missing_field],
            "known_endpoint": endpoint,
            "known_endpoint_role": next_role,
        }

    if "direction" in missing:
        endpoints = previous_result.get("known_endpoints") or [m[2] for m in endpoint_mentions(original_request)]
        if len(endpoints) != 2:
            return _unsupported("The pending direction clarification does not contain two endpoints.")
        if _has_bidirectional_marker(answer) or answer.casefold() in {"both", "both directions", "both ways"}:
            source, destination = endpoints
            try:
                return {"status": "ready", "intent": _build_intent(source, destination, "both_directions")}
            except EndpointError as exc:
                return _unsupported(str(exc))

        try:
            answer_mentions = endpoint_mentions(answer)
        except EndpointError as exc:
            return {
                "status": "clarification_required",
                "question": f"That endpoint is not in the configured network: {exc}",
                "missing_fields": ["direction"],
                "known_endpoints": endpoints,
            }
        if len(answer_mentions) == 2:
            directed = _direction_between(answer, answer_mentions[0], answer_mentions[1])
            if directed == "forward":
                source, destination = answer_mentions[0][2], answer_mentions[1][2]
            elif directed == "reverse":
                source, destination = answer_mentions[1][2], answer_mentions[0][2]
            else:
                source = destination = None
        else:
            source = destination = None
            lowered = answer.casefold()
            if lowered in {"first to second", "first -> second", "first to the second"}:
                source, destination = endpoints
            elif lowered in {"second to first", "second -> first", "second to the first"}:
                destination, source = endpoints

        original_ids = {(ep["type"], ep["address"], ep["segment_vlan"]) for ep in endpoints}
        answer_ids = (
            {(source["type"], source["address"], source["segment_vlan"]), (destination["type"], destination["address"], destination["segment_vlan"])}
            if source and destination else set()
        )
        if not source or not destination or answer_ids != original_ids:
            return {
                "status": "clarification_required",
                "question": previous_result.get("question", "Please choose the direction or both directions."),
                "missing_fields": ["direction"],
                "known_endpoints": endpoints,
            }
        try:
            return {"status": "ready", "intent": _build_intent(source, destination)}
        except EndpointError as exc:
            return _unsupported(str(exc))

    known = previous_result.get("known_endpoint")
    if not isinstance(known, dict):
        return _unsupported("The pending endpoint clarification has lost its context; please submit the original request again.")
    try:
        answers = endpoint_mentions(answer)
    except EndpointError as exc:
        return {
            "status": "clarification_required",
            "question": f"That endpoint is not in the configured network: {exc}",
            "missing_fields": list(missing),
            "known_endpoint": known,
            "known_endpoint_role": previous_result.get("known_endpoint_role"),
        }
    if len(answers) != 1:
        expected = "one host IP or configured subnet"
        return {
            "status": "clarification_required",
            "question": f"Please provide exactly {expected} for the missing endpoint.",
            "missing_fields": list(missing),
            "known_endpoint": known,
            "known_endpoint_role": previous_result.get("known_endpoint_role"),
        }
    other = answers[0][2]
    known_role = previous_result.get("known_endpoint_role")
    source, destination = (known, other) if known_role == "source" else (other, known)
    try:
        return {"status": "ready", "intent": _build_intent(source, destination)}
    except EndpointError as exc:
        return _unsupported(str(exc))
