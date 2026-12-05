import json
import os
import re
from typing import Any

import requests

from inventory import HOSTS, SERVER_VLAN, VLANS
from endpoint_intent import (
    resolve_endpoint_request, resolve_named_server_request,
    resolve_endpoint_clarification, _build_intent,
)
from endpoint_utils import normalize_endpoint, endpoint_for_ip, endpoint_for_segment, EndpointError
from traffic_selector import (
    normalize_traffic_selector,
    parse_traffic_selector,
    validate_request_selector_coverage,
)

# Runtime configuration. Environment variables override the local defaults, so the
# same code runs locally and in the hosted container (see Dockerfile).
FALLBACK_OLLAMA_URL = "http://localhost:11434/api/chat"
FALLBACK_MODEL = "llama3.2:3b"
OLLAMA_URL = os.getenv("OLLAMA_URL", "").strip() or FALLBACK_OLLAMA_URL
DEFAULT_MODEL = os.getenv("OLLAMA_MODEL", "").strip() or FALLBACK_MODEL

# Ollama's structured-output mode constrains generation to this JSON Schema.
# Port selectors are explicitly nullable, but both properties are required in
# every ready intent. This prevents a model from omitting an unconstrained port.
PORT_SELECTOR_SCHEMA = {
    "anyOf": [
        {"type": "null"},
        {
            "type": "object",
            "properties": {
                "operator": {"type": "string", "enum": ["eq", "range"]},
                "start": {"type": "integer", "minimum": 1, "maximum": 65535},
                "end": {"type": "integer", "minimum": 1, "maximum": 65535},
            },
            "required": ["operator", "start", "end"],
            "additionalProperties": False,
        },
    ]
}

ENDPOINT_SCHEMA = {
    "type": "object",
    "properties": {
        "type": {"type": "string", "enum": ["host", "subnet"]},
        "address": {"type": "string"},
    },
    "required": ["type", "address"],
    "additionalProperties": False,
}

READY_INTENT_SCHEMA = {
    "type": "object",
    "properties": {
        "action": {"type": "string", "enum": ["block", "allow"]},
        "source_endpoint": ENDPOINT_SCHEMA,
        "destination_endpoint": ENDPOINT_SCHEMA,
        "direction": {"type": "string", "enum": ["one_way", "both_directions"]},
        "protocol": {"type": "string", "enum": ["ip", "tcp", "udp", "icmp"]},
        "source_port": PORT_SELECTOR_SCHEMA,
        "destination_port": PORT_SELECTOR_SCHEMA,
    },
    "required": [
        "action", "source_endpoint", "destination_endpoint", "direction",
        "protocol", "source_port", "destination_port",
    ],
    "additionalProperties": False,
}

# Keep the top-level schema deliberately simple for compatibility across Ollama
# versions. The nested intent schema enforces both port keys (nullable) whenever
# an intent object is emitted; Python enforces the status-specific requirements.
OLLAMA_RESPONSE_SCHEMA = {
    "type": "object",
    "properties": {
        "status": {"type": "string", "enum": ["ready", "clarification_required", "unsupported"]},
        "intent": READY_INTENT_SCHEMA,
        "question": {"type": "string"},
        "missing_fields": {"type": "array", "items": {"type": "string"}},
        "reason": {"type": "string"},
    },
    "required": ["status"],
    "additionalProperties": False,
}

SYSTEM_PROMPT = """
You are the primary intent interpreter for a network firewall change assistant.
Interpret the natural-language request and return a structured policy intent only.
Do not generate device configuration and do not assume missing information.

SUPPORTED SCOPE
- Actions: block and allow (permit).
- A positive request to allow or permit traffic must return action="allow".
- A request to block, deny, prevent, disallow, or "not allow" traffic must return action="block".
- Do not confuse "do not allow" with a positive allow request.
- IPv4 only.
- Source and destination are independently either one usable host IPv4 address or
  one exact configured subnet/VLAN.
- Configured segments:
  Finance VLAN 10: 10.10.10.0/24
  Marketing VLAN 20: 10.20.20.0/24
  Sales VLAN 30: 10.30.30.0/24
  IT VLAN 40: 10.40.40.0/24
  Servers VLAN 100: 10.0.100.0/24
Configured server hostnames (these are individual /32 endpoints, not subnets):
  srv-app02: 10.0.100.20/32
When one of these exact configured hostnames appears, resolve it to its listed
IPv4 address and interpret it as a host endpoint. Do not ask whether it is a
host or subnet. Unknown hostnames are not configured endpoints.
- Source and destination must belong to different VLANs.
- Direction: one_way or both_directions.
- Protocol: ip, tcp, udp, or icmp (all ICMP messages only).
- If the user does not explicitly mention TCP, UDP, or ICMP, default to protocol="ip"
  (all IP traffic). Never infer TCP or UDP merely because the endpoints are hosts,
  departments, or servers. For protocol="ip" or protocol="icmp", both port fields
  must be JSON null.
- TCP/UDP may have one source_port and/or one destination_port. Each port is
  null or {"operator":"eq","start":443,"end":443} or
  {"operator":"range","start":8000,"end":8100}.
- Port values must be 1..65535. A generic numeric port without source/destination
  role is ambiguous and must request clarification. This includes "port 443",
  "TCP 443", "TCP on 443", "TCP/443", "443/TCP", and "TCP 8000-8100".
  Never assume a shorthand port is a destination port.
- A port without TCP/UDP must request clarification of protocol. If both protocol
  and port role are missing, ask for both rather than inventing either.

SEMANTICS
- "from A to B" means A -> B. This applies when A or B is the Servers segment.
- Servers (VLAN 100, 10.0.100.0/24) can be either source or destination.
- A mere mention of Servers does not make it the destination. Determine its role
  from the directional grammar. If the wording does not establish direction, ask.
- Determine the role of Servers from the directional grammar, not from the fact
  that the word "server" appears. For example:
  * "from the server subnet to Sales" means Servers -> Sales.
  * "from Sales to the server subnet" means Sales -> Servers.
  * "access to Sales from the server subnet" means Servers -> Sales.
  * "access to the server subnet from Sales" means Sales -> Servers.
- "between A and B" without a direction asks which direction, or both.
- Explicit both-direction requests produce one intent with direction="both_directions".
- For a bidirectional port policy, apply the same selector to both legs; a
  destination-port condition remains a destination-port condition in each leg.
- Never infer a host's network; validate only by choosing the exact supplied IP.
- Never invent endpoints, subnets, VLANs, protocols, or port roles.
- If the request says a host but gives no usable IPv4 address, do not broaden it
  to the whole subnet.

OUT OF SCOPE — return unsupported, never broaden:
- IPv6, Internet, DMZ, Guest Wi-Fi;
- named service aliases such as SSH, HTTPS, DNS, HTTP, or RDP (the user must
  specify protocol and numeric port explicitly);
- ICMP message/type/code specificity (only all-ICMP is supported);
- multiple protocols in one policy;
- same-VLAN source/destination pairs;
- arbitrary subnets not exactly present in the configured inventory.

OUTPUT REQUIREMENTS
- Return exactly one JSON object, with no Markdown fences or surrounding prose.
- status must be exactly one of: ready, clarification_required, unsupported.
- A ready response must include an intent object with action, source_endpoint,
  destination_endpoint, direction, protocol, source_port, and destination_port.
- Both source_port and destination_port must always be present in a ready intent.
  Use JSON null for an unconstrained port; never omit either property.
- A clarification_required response must include a concise question and a
  missing_fields array containing only the information genuinely absent.
- An unsupported response must include a concise reason and must not broaden
  the requested policy.

Return exactly one JSON object. JSON only, no Markdown fences or extra prose.
Python validates endpoints and selector values against the inventory and rebuilds all
metadata. Do not return or invent department labels, VLAN metadata, ACL names, or subnets
that are not explicit endpoint addresses from the supported inventory.
""".strip()

# Keep examples as actual chat turns, separate from the system instructions.
# These examples are intentionally phrased differently from the frozen benchmark.
FEW_SHOT_EXAMPLES = [
    (
        "Block traffic between Finance and Marketing.",
        {
            "status": "clarification_required",
            "question": "Which direction should be blocked: Finance to Marketing, Marketing to Finance, or both directions?",
            "missing_fields": ["direction"],
        },
    ),
    (
        "Block traffic from host 10.20.20.40 to host 10.30.30.90.",
        {
            "status": "ready",
            "intent": {
                "action": "block",
                "source_endpoint": {"type": "host", "address": "10.20.20.40"},
                "destination_endpoint": {"type": "host", "address": "10.30.30.90"},
                "direction": "one_way",
                "protocol": "ip",
                "source_port": None,
                "destination_port": None,
            },
        },
    ),
    (
        "Block SSH from IT to Finance.",
        {
            "status": "unsupported",
            "reason": "Named service aliases are not supported. Specify TCP or UDP and a numeric port.",
        },
    ),
    (
        "Permit traffic from Sales VLAN to host 10.10.10.25.",
        {
            "status": "ready",
            "intent": {
                "action": "allow",
                "source_endpoint": {"type": "subnet", "address": "10.30.30.0/24"},
                "destination_endpoint": {"type": "host", "address": "10.10.10.25"},
                "direction": "one_way",
                "protocol": "ip",
                "source_port": None,
                "destination_port": None,
            },
        },
    ),
    (
        "Block traffic originating from VLAN 20.",
        {
            "status": "clarification_required",
            "question": "Which destination should be blocked from Marketing (VLAN 20)?",
            "missing_fields": ["destination"],
        },
    ),
    (
        "Block TCP traffic from host 10.10.10.50 to host 10.30.30.90 on destination port 9443.",
        {
            "status": "ready",
            "intent": {
                "action": "block",
                "source_endpoint": {"type": "host", "address": "10.10.10.50"},
                "destination_endpoint": {"type": "host", "address": "10.30.30.90"},
                "direction": "one_way",
                "protocol": "tcp",
                "source_port": None,
                "destination_port": {"operator": "eq", "start": 9443, "end": 9443},
            },
        },
    ),
    (
        "Block HTTPS traffic from Sales to the server subnet.",
        {
            "status": "unsupported",
            "reason": "Named service aliases are not supported. Specify TCP or UDP and an explicit numeric port.",
        },
    ),
    (
        "Block UDP from host 10.10.10.45 to Sales subnet, source port 5300 and destination port range 6000-6010.",
        {
            "status": "ready",
            "intent": {
                "action": "block",
                "source_endpoint": {"type": "host", "address": "10.10.10.45"},
                "destination_endpoint": {"type": "subnet", "address": "10.30.30.0/24"},
                "direction": "one_way",
                "protocol": "udp",
                "source_port": {"operator": "eq", "start": 5300, "end": 5300},
                "destination_port": {"operator": "range", "start": 6000, "end": 6010},
            },
        },
    ),
    (
        "Block traffic from Finance to Sales on port 5353.",
        {
            "status": "clarification_required",
            "question": "Should port 5353 use TCP or UDP, and is it the source or destination port?",
            "missing_fields": ["protocol", "port_role"],
        },
    ),
    (
        "Block traffic between Marketing subnet and host 10.0.100.15 in both directions using TCP destination port 8443.",
        {
            "status": "ready",
            "intent": {
                "action": "block",
                "source_endpoint": {"type": "subnet", "address": "10.20.20.0/24"},
                "destination_endpoint": {"type": "host", "address": "10.0.100.15"},
                "direction": "both_directions",
                "protocol": "tcp",
                "source_port": None,
                "destination_port": {"operator": "eq", "start": 8443, "end": 8443},
            },
        },
    ),
    (
        "Block ICMP echo requests from Marketing to Servers.",
        {
            "status": "unsupported",
            "reason": "ICMP type-specific matching is not supported; only all ICMP traffic can be blocked.",
        },
    ),
    (
        "Block traffic from the server subnet to IT.",
        {
            "status": "ready",
            "intent": {
                "action": "block",
                "source_endpoint": {"type": "subnet", "address": "10.0.100.0/24"},
                "destination_endpoint": {"type": "subnet", "address": "10.40.40.0/24"},
                "direction": "one_way",
                "protocol": "ip",
                "source_port": None,
                "destination_port": None,
            },
        },
    ),
]


def _build_few_shot_messages() -> list[dict[str, str]]:
    """Convert paired examples into alternating user/assistant chat turns."""
    messages: list[dict[str, str]] = []
    for user_text, assistant_result in FEW_SHOT_EXAMPLES:
        messages.append({"role": "user", "content": user_text})
        messages.append({
            "role": "assistant",
            "content": json.dumps(assistant_result, separators=(",", ":")),
        })
    return messages


FEW_SHOT_MESSAGES = _build_few_shot_messages()


class IntentInterpretationError(ValueError):
    """Raised when the model response is malformed or violates the supported schema."""


DEPARTMENTS = {vlan.label.casefold(): vlan_id for vlan_id, vlan in VLANS.items()}


def _user_messages(conversation: list[dict[str, str]]) -> list[str]:
    return [
        str(message.get("content", ""))
        for message in conversation
        if message.get("role") == "user"
    ]


def _department_occurrences(text: str) -> list[tuple[int, str]]:
    """Return department mentions in textual order, including configured VLAN IDs."""
    occurrences: list[tuple[int, str]] = []

    for name in ("finance", "marketing", "sales"):
        for match in re.finditer(rf"\b{re.escape(name)}\b", text, re.IGNORECASE):
            occurrences.append((match.start(), name))

    # Keep bare "IT" case-sensitive to avoid treating the English pronoun "it"
    # as a department. Longer department phrases can be matched case-insensitively.
    for match in re.finditer(r"\bIT\b", text):
        occurrences.append((match.start(), "it"))
    for match in re.finditer(r"\bIT\s+(?:department|team|network|VLAN)\b", text, re.IGNORECASE):
        occurrences.append((match.start(), "it"))

    vlan_to_department = {vlan_id: name for name, vlan_id in DEPARTMENTS.items()}
    for match in re.finditer(r"\bVLAN\s*(10|20|30|40)\b", text, re.IGNORECASE):
        occurrences.append((match.start(), vlan_to_department[int(match.group(1))]))

    # Also accept an explicitly stated department subnet as an endpoint.
    for vlan_id, vlan in VLANS.items():
        for match in re.finditer(re.escape(vlan.subnet), text, re.IGNORECASE):
            occurrences.append((match.start(), vlan_to_department[vlan_id]))

    occurrences.sort(key=lambda item: item[0])
    ordered: list[tuple[int, str]] = []
    # Collapse adjacent aliases for the same endpoint (for example "IT VLAN 40")
    # but retain later repetitions. Repeated A -> B and B -> A wording must not
    # be silently reduced to a single one-way rule.
    for position, name in occurrences:
        if ordered and ordered[-1][1] == name:
            continue
        ordered.append((position, name))
    return ordered


def _department_mentions(user_text: str) -> set[str]:
    return {name for _, name in _department_occurrences(user_text)}


def _has_explicit_one_way_marker(text_between_endpoints: str) -> bool:
    return bool(re.search(
        r"\bto\b|->|→|\btoward(?:s)?\b|\bdestined\s+for\b|"
        r"\baccess(?:es|ing)?\b|\breach(?:es|ing)?\b|\bcommunicat(?:e|es|ing)\s+with\b",
        text_between_endpoints,
        re.IGNORECASE,
    ))


def _extract_one_way_department_pair(text: str) -> tuple[str, str] | None:
    occurrences = _department_occurrences(text)
    if len(occurrences) != 2:
        return None
    (source_pos, source_name), (destination_pos, destination_name) = occurrences
    between = text[source_pos + len(source_name):destination_pos]
    if _has_explicit_one_way_marker(between):
        return source_name, destination_name
    return None


def _has_server_destination(text: str) -> bool:
    """Return whether the request names a configured server destination.

    In addition to the server subnet/VLAN terminology, recognize individual
    hostnames from the configured inventory. Unknown hostnames deliberately do
    not satisfy this completeness check; they must still be clarified.
    """
    known_host_mentioned = any(
        re.search(
            rf"(?<![A-Za-z0-9_-]){re.escape(hostname)}(?![A-Za-z0-9_-])",
            text,
            re.IGNORECASE,
        )
        for hostname in HOSTS
    )

    return known_host_mentioned or bool(re.search(
        r"\b(server[-\s]+(subnet|network|farm)|servers|internal\s+server)\b|"
        r"10\.0\.100\.0/24|\bVLAN\s*100\b",
        text,
        re.IGNORECASE,
    ))


def _is_affirmative(text: str) -> bool:
    return text.strip().lower() in {
        "yes", "yes please", "y", "correct", "that's right", "that is right",
        "server subnet", "the server subnet", "internal server subnet",
    }


def _has_bidirectional_marker(text: str) -> bool:
    return bool(re.search(
        r"\bbidirectional\b|\bboth\s+directions?\b|\bboth\s+ways\b|"
        r"\bin\s+both\s+directions?\b|\beach\s+direction\b|"
        r"\beach\s+way\b|\breciprocal\b|\bmutual(?:ly)?\b",
        text,
        re.IGNORECASE,
    ))


def _is_explicit_block(text: str) -> bool:
    """Recognize explicit block verbs and the supported "keep A away from B" form."""
    if re.search(
        r"\b(block\w*|prevent\w*|deny\w*|deni(?:es|ed)|disallow\w*|restrict\w*|"
        r"drop\w*|reject\w*|stop\w*|filter\w*|isolat\w*|cannot|can't)\b",
        text,
        re.IGNORECASE,
    ) or re.search(
        r"\bdo\s+not\s+(?:allow|permit)\b|\bdon't\s+(?:allow|permit)\b",
        text,
        re.IGNORECASE,
    ):
        return True

    # "Keep Sales away from Finance" is a natural-language deny request.
    # Only treat it as in-scope when exactly two configured departments are
    # present, so generic uses of "keep ... away from ..." are not accepted.
    return bool(
        re.search(r"\bkeep\b.*?\baway\s+from\b", text, re.IGNORECASE)
        and len(_department_occurrences(text)) == 2
    )


def _is_explicit_allow(text: str) -> bool:
    if not re.search(r"\b(allow|permit|whitelist)\b", text, re.IGNORECASE):
        return False
    # "Do not allow" and "don't allow" are deny requests, not allow policies.
    return not re.search(
        r"\b(?:do\s+not|don't|does\s+not|doesn't|cannot|can't|not)\s+(?:allow|permit)\b",
        text,
        re.IGNORECASE,
    )


def _unsupported_reason(message: str | None = None) -> dict:
    return {
        "status": "unsupported",
        "reason": message or (
            "This PoC supports blocking from one department to the server subnet, "
            "or between two departments in one or both directions."
        ),
    }


def _build_ready_intent(source_vlan: int, action: str = "block") -> dict:
    """Build the display-rich intent for department -> internal servers."""
    if source_vlan not in VLANS:
        raise IntentInterpretationError(f"VLAN {source_vlan} is not a configured department VLAN.")

    source = VLANS[source_vlan]
    return {
        "action": action,
        "source_department": source.label,
        "source_vlan": source.vlan_id,
        "source_subnet": source.subnet,
        "destination": "server subnet",
        "destination_name": SERVER_VLAN.label,
        "destination_vlan": SERVER_VLAN.vlan_id,
        "destination_subnet": SERVER_VLAN.subnet,
        "protocol": "ip",
        "source_port": None,
        "destination_port": None,
    }


def _build_department_intent(
    source_vlan: int,
    destination_vlan: int,
    direction: str = "one_way",
    action: str = "block",
) -> dict:
    """Build authoritative metadata for one-way or bidirectional department blocking."""
    if source_vlan not in VLANS or destination_vlan not in VLANS:
        raise IntentInterpretationError("Both endpoints must be configured department VLANs.")
    if source_vlan == destination_vlan:
        raise IntentInterpretationError("Source and destination departments must be different.")
    if direction not in {"one_way", "both_directions"}:
        raise IntentInterpretationError("Direction must be one_way or both_directions.")

    source = VLANS[source_vlan]
    destination = VLANS[destination_vlan]
    return {
        "action": action,
        "source_department": source.label,
        "source_vlan": source.vlan_id,
        "source_subnet": source.subnet,
        "destination": "department VLAN",
        "destination_department": destination.label,
        "destination_vlan": destination.vlan_id,
        "destination_subnet": destination.subnet,
        "direction": direction,
        "protocol": "ip",
        "source_port": None,
        "destination_port": None,
    }


def _resolve_supported_request_core(conversation: list[dict[str, str]]) -> dict | None:
    """Deterministically resolve endpoints and policy direction."""
    user_turns = _user_messages(conversation)
    if not user_turns:
        raise ValueError("The request cannot be empty.")

    user_text = " ".join(user_turns)
    lowered = user_text.lower()
    action = "allow" if _is_explicit_allow(user_turns[0]) else "block"
    if re.search(r"\binternet\b|\bdmz\b|\bguest\s*wi-?fi\b|\bipv6\b", lowered):
        return _unsupported_reason()
    if re.search(r"\b(https?|ssh|dns|ftp|rdp)\b", lowered):
        return _unsupported_reason(
            "Named service aliases are not yet supported. Specify TCP or UDP and a numeric source/destination port instead."
        )
    if not (_is_explicit_block(lowered) or _is_explicit_allow(lowered)):
        return None

    # Explicit IP literals switch to the generic endpoint parser. This allows
    # source and destination to independently be hosts or configured subnets.
    endpoint_result = resolve_endpoint_request(user_text)
    if endpoint_result is not None:
        if endpoint_result.get("status") == "ready":
            endpoint_result["intent"]["action"] = action
        else:
            endpoint_result["requested_action"] = action
        return endpoint_result

    # Resolve named Servers as either source or destination from sentence
    # structure. This must run before the legacy server-destination shortcut,
    # which historically treated every server mention as a destination.
    named_server_result = resolve_named_server_request(user_text)
    if named_server_result is not None:
        if named_server_result.get("status") == "ready":
            named_server_result["intent"]["action"] = action
        else:
            named_server_result["requested_action"] = action
        return named_server_result

    mentions = _department_mentions(user_text)
    ordered_mentions = [name for _, name in _department_occurrences(user_text)]
    server_destination = _has_server_destination(user_text)

    if server_destination and _has_bidirectional_marker(user_text):
        return _unsupported_reason(
            "Bidirectional blocking is currently supported only between two department VLANs, not between a department and the server subnet."
        )

    if len(mentions) > 2:
        return _unsupported_reason("Policies involving more than two departments are not yet supported.")

    if len(mentions) == 2:
        if server_destination:
            return _unsupported_reason(
                "A single request cannot combine department-to-department and server-subnet destinations."
            )

        # Explicit reciprocal phrasing or a bidirectional marker means the two
        # complementary one-way ACL rules should be generated as one policy.
        reciprocal_clauses = (
            len(ordered_mentions) == 3
            and ordered_mentions[0] == ordered_mentions[-1]
            and ordered_mentions[0] != ordered_mentions[1]
        )
        if _has_bidirectional_marker(user_text) or reciprocal_clauses:
            first = ordered_mentions[0]
            second = next(name for name in ordered_mentions if name != first)
            return {
                "status": "ready",
                "intent": _build_department_intent(
                    DEPARTMENTS[first], DEPARTMENTS[second], direction="both_directions", action=action
                ),
            }

        pair = _extract_one_way_department_pair(user_text)
        if pair:
            source_vlan = DEPARTMENTS[pair[0]]
            destination_vlan = DEPARTMENTS[pair[1]]
            if source_vlan == destination_vlan:
                return _unsupported_reason("Source and destination departments must be different.")
            return {"status": "ready", "intent": _build_department_intent(source_vlan, destination_vlan, action=action)}

        names = [VLANS[DEPARTMENTS[name]].label for name in ordered_mentions]
        return {
            "status": "clarification_required",
            "question": (
                f"Should we {'allow' if action == 'allow' else 'block'} {names[0]} to {names[1]}, {names[1]} to {names[0]}, "
                "or both directions?"
            ),
            "missing_fields": ["direction"],
        }

    if len(mentions) == 1:
        department = next(iter(mentions))
        source_vlan = DEPARTMENTS[department]
        if server_destination:
            return {"status": "ready", "intent": _build_ready_intent(source_vlan, action=action)}
        known_source = endpoint_for_segment(source_vlan)
        return {
            "status": "clarification_required",
            "question": (
                f"Which destination should be {'allowed' if action == 'allow' else 'blocked'} "
                f"from {VLANS[source_vlan].label}? Specify another configured department, "
                "the server subnet, or a host IP."
            ),
            "missing_fields": ["destination_endpoint"],
            "known_endpoint": known_source,
            "known_endpoint_role": "source",
            "requested_action": action,
        }

    if server_destination:
        return {
            "status": "clarification_required",
            "question": f"Which department should be {'allowed' if action == 'allow' else 'blocked'} from accessing the server subnet: Finance, Marketing, Sales, or IT?",
            "missing_fields": ["source_vlan"],
            "requested_action": action,
        }

    return {
        "status": "clarification_required",
        "question": "Which department should be blocked, and what is the destination department or server subnet?",
        "missing_fields": ["source_vlan", "destination_vlan"],
    }


def _apply_traffic_selector(result: dict | None, request_text: str) -> dict | None:
    """Attach deterministic protocol/port parsing to a ready endpoint intent."""
    if result is None or result.get("status") != "ready":
        return result
    parsed = parse_traffic_selector(request_text)
    if parsed["status"] == "ready":
        intent = dict(result["intent"])
        intent.update(parsed["selector"])
        return {"status": "ready", "intent": intent}
    if parsed["status"] == "clarification_required":
        return {
            **parsed,
            "partial_intent": dict(result["intent"]),
        }
    return parsed


def _resolve_supported_request(conversation: list[dict[str, str]]) -> dict | None:
    """Resolve endpoints and then parse the optional L4 traffic selector."""
    result = _resolve_supported_request_core(conversation)
    request_text = " ".join(_user_messages(conversation))
    return _apply_traffic_selector(result, request_text)


def _apply_selector_clarification(original: str, previous_result: dict, answer: str) -> dict:
    missing = set(previous_result.get("missing_fields", []))
    context = previous_result.get("selector_context", {})
    protocol_override = answer if "protocol" in missing else context.get("protocol")
    port_role_override = answer if "port_role" in missing else context.get("port_role")
    text = str(context.get("clarified_request") or original)
    if "port_value" in missing:
        text = f"{text} {answer}"
    parsed = parse_traffic_selector(
        text,
        protocol_override=protocol_override,
        port_role_override=port_role_override,
    )
    if parsed["status"] == "ready":
        intent = dict(previous_result.get("partial_intent", {}))
        if not intent:
            return _unsupported_reason("The pending traffic-selector clarification has lost its original policy context.")
        intent.update(parsed["selector"])
        return {"status": "ready", "intent": intent, "_selector_resolved": True}
    if parsed["status"] == "clarification_required":
        merged_context = dict(context)
        merged_context.update(parsed.get("selector_context", {}))
        merged_context["clarified_request"] = text
        return {
            **parsed,
            "partial_intent": dict(previous_result.get("partial_intent", {})),
            "selector_context": merged_context,
        }
    return parsed


def _resolve_clarification_core(original_request: str, previous_result: dict, answer: str) -> dict:
    """Resolve one known missing field deterministically from the user's answer."""
    answer = str(answer or "").strip()
    if not answer:
        return {
            "status": "clarification_required",
            "question": previous_result.get("question", "Please provide the missing information."),
            "missing_fields": previous_result.get("missing_fields", []),
        }
    if previous_result.get("status") != "clarification_required":
        raise ValueError("There is no pending clarification to resolve.")

    original = str(original_request or "").strip()
    original_lower = original.lower()
    missing_fields = set(previous_result.get("missing_fields", []))
    question = str(previous_result.get("question", "")).strip()

    if "interpretation_confirmation" in missing_fields:
        choice = answer.strip().lower()
        if choice in {"llm", "model", "llm interpretation"}:
            selected = previous_result.get("interpretations", {}).get("llm")
        elif choice in {"regex", "deterministic", "regex interpretation"}:
            selected = previous_result.get("interpretations", {}).get("regex")
        else:
            return {
                "status": "clarification_required",
                "question": "Please choose 'LLM' or 'regex' to select the interpretation you intended.",
                "missing_fields": ["interpretation_confirmation"],
                "interpretations": previous_result.get("interpretations", {}),
            }
        if not isinstance(selected, dict):
            return _unsupported_reason("The selected interpretation is unavailable.")
        # A user selection is explicit. Return the selected status without
        # re-running the regex parser or changing any interpreted fields.
        selected_result = dict(selected)
        selected_result["_interpretation_selected"] = True
        return selected_result

    if re.search(
        r"\binternet\b|\bdmz\b|\bguest\s*wi-?fi\b|\bipv6\b|\b(https?|ssh|dns|ftp|rdp)\b",
        original_lower,
    ):
        return _unsupported_reason()

    # A model may ask whether a named endpoint is a host or a subnet even when
    # the original request contains a configured hostname. The user’s answer
    # confirms the endpoint type; it does not supply a new endpoint. Rebuild
    # the policy from the original request using the authoritative inventory,
    # before handling model-supplied selector metadata (which may be unreliable).
    action = "allow" if _is_explicit_allow(original_lower) else "block"
    endpoint_type_answers = {"host", "hostname", "server", "subnet", "network", "cidr"}
    is_endpoint_type_question = bool(re.search(
        r"\bhost\b.*\bsubnet\b|\bsubnet\b.*\bhost\b",
        question,
        re.IGNORECASE,
    ))
    if is_endpoint_type_question and answer.casefold() in endpoint_type_answers:
        deterministic_result = _resolve_supported_request([
            {"role": "user", "content": original}
        ])
        if deterministic_result is not None:
            deterministic_result = dict(deterministic_result)
            if deterministic_result.get("status") == "ready":
                deterministic_result["intent"]["action"] = action
            elif deterministic_result.get("status") == "clarification_required":
                deterministic_result["requested_action"] = action
            return deterministic_result

    if missing_fields.intersection({"protocol", "port_role", "port_value"}):
        return _apply_selector_clarification(original, previous_result, answer)
    is_block_request = _is_explicit_block(original_lower) or bool(re.search(
        r"\bdo\s+not\s+(?:allow|permit)\b|\bdon't\s+(?:allow|permit)\b",
        original_lower,
    ))
    is_allow_request = _is_explicit_allow(original_lower)
    if not (is_block_request or is_allow_request):
        return _unsupported_reason("The original request must explicitly ask to block or allow traffic.")
    action = "allow" if is_allow_request else "block"

    # Some model responses ask whether a configured endpoint should be named
    # by VLAN or by IP address. That distinction is presentation-only in this
    # PoC: both identifiers resolve through the same authoritative inventory.
    # Re-parse the ORIGINAL request deterministically and recover only when the
    # parser can establish an unambiguous supported result. If it finds a real
    # missing field (for example direction), return that clarification instead.
    endpoint_format_answer = answer.casefold().strip()
    endpoint_format_answers = {
        "ip", "ip address", "ipv4", "ipv4 address", "address", "subnet", "cidr",
        "vlan", "vlan id", "vlan number",
    }
    is_endpoint_format_question = (
        bool(re.search(r"\bvlan\b", question, re.IGNORECASE))
        and bool(re.search(r"\bip(?:v4)?(?:\s+address)?\b", question, re.IGNORECASE))
        and bool(re.search(r"\b(?:specified|identified|represented|expressed|provided)\b", question, re.IGNORECASE))
    )
    is_endpoint_format_answer = (
        endpoint_format_answer in endpoint_format_answers
        or bool(re.fullmatch(r"vlan\s+(?:10|20|30|40|100)", endpoint_format_answer))
        or bool(re.fullmatch(r"(?:10|20|30|40|100)", endpoint_format_answer))
    )
    if is_endpoint_format_question and is_endpoint_format_answer:
        deterministic_result = _resolve_supported_request([
            {"role": "user", "content": original}
        ])
        if deterministic_result is not None:
            deterministic_result = dict(deterministic_result)
            if deterministic_result.get("status") == "ready":
                deterministic_result["intent"]["action"] = action
            return deterministic_result

    # A short affirmative answer to the historical "from X" clarification
    # means the default server subnet. Other answers may name any configured
    # destination segment or a specific host IP.
    if "destination_endpoint" in missing_fields and _is_affirmative(answer):
        answer = "server subnet"

    # Generic host/subnet endpoint clarifications are resolved deterministically.
    endpoint_clarification = resolve_endpoint_clarification(original, previous_result, answer)
    if endpoint_clarification is not None:
        if endpoint_clarification.get("status") == "ready":
            endpoint_clarification["intent"]["action"] = action
        else:
            endpoint_clarification["requested_action"] = action
        return endpoint_clarification

    # Resolve ambiguous two-department requests by requiring an explicit direction.
    if "direction" in missing_fields:
        original_departments = _department_occurrences(original)
        if len(original_departments) != 2:
            return {
                "status": "clarification_required",
                "question": question or "Please specify the intended direction.",
                "missing_fields": ["direction"],
            }
        original_order = [name for _, name in original_departments]
        original_pair = set(original_order)
        if _has_bidirectional_marker(answer) or answer.strip().lower() in {"both", "both ways", "either way"}:
            if len(original_pair) != 2:
                return _unsupported_reason("A bidirectional policy requires exactly two different departments.")
            first = original_order[0]
            second = next(name for name in original_order if name != first)
            return {
                "status": "ready",
                "intent": _build_department_intent(
                    DEPARTMENTS[first], DEPARTMENTS[second], direction="both_directions", action=action
                ),
            }

        answer_pair = _extract_one_way_department_pair(answer)
        if not answer_pair or set(answer_pair) != original_pair:
            return {
                "status": "clarification_required",
                "question": question or "Please choose IT to Sales, Sales to IT, or both directions.",
                "missing_fields": ["direction"],
            }
        return {
            "status": "ready",
            "intent": _build_department_intent(
                DEPARTMENTS[answer_pair[0]],
                DEPARTMENTS[answer_pair[1]],
                action=action,
            ),
        }

    # Legacy clarification: the source department was missing.
    if "source_vlan" in missing_fields or "department" in question.lower():
        answer_departments = _department_mentions(answer)
        if len(answer_departments) != 1:
            return {
                "status": "clarification_required",
                "question": "Please specify exactly one department: Finance, Marketing, Sales, or IT.",
                "missing_fields": ["source_vlan"],
            }
        department = next(iter(answer_departments))
        source_vlan = DEPARTMENTS[department]
        if not _has_server_destination(original):
            return {
                "status": "clarification_required",
                "question": f"Should traffic from {VLANS[source_vlan].label} be {'allowed' if action == 'allow' else 'blocked'} to the internal server subnet?",
                "missing_fields": ["destination"],
                "requested_action": action,
            }
        return {"status": "ready", "intent": _build_ready_intent(source_vlan, action=action)}

    # Legacy clarification: confirm the server-subnet destination.
    if "destination" in missing_fields or "server subnet" in question.lower():
        original_departments = _department_mentions(original)
        if len(original_departments) != 1:
            return {
                "status": "clarification_required",
                "question": f"Which department should be {'allowed' if action == 'allow' else 'blocked'} from accessing the internal server subnet?",
                "missing_fields": ["source_vlan"],
            }
        if not (_is_affirmative(answer) or _has_server_destination(answer)):
            return {
                "status": "clarification_required",
                "question": "Please confirm whether the destination is the internal server subnet.",
                "missing_fields": ["destination"],
            }
        department = next(iter(original_departments))
        return {"status": "ready", "intent": _build_ready_intent(DEPARTMENTS[department], action=action)}

    return {
        "status": "clarification_required",
        "question": question or "Please clarify the missing policy detail.",
        "missing_fields": list(missing_fields),
    }


def _validate_model_result(result: Any) -> dict:
    if not isinstance(result, dict):
        raise IntentInterpretationError("The LLM response must be a JSON object.")

    status = result.get("status")
    if status == "clarification_required":
        question = result.get("question")
        missing_fields = result.get("missing_fields", [])
        if not isinstance(question, str) or not question.strip():
            raise IntentInterpretationError("The LLM returned a clarification without a question.")
        if not isinstance(missing_fields, list):
            raise IntentInterpretationError("missing_fields must be a JSON array.")
        return {
            "status": "clarification_required",
            "question": question.strip(),
            "missing_fields": [str(field) for field in missing_fields],
        }

    if status == "unsupported":
        reason = result.get("reason", "This request is outside the current PoC scope.")
        if not isinstance(reason, str) or not reason.strip():
            reason = "This request is outside the current PoC scope."
        return {"status": "unsupported", "reason": reason.strip()}

    if status != "ready":
        raise IntentInterpretationError("The LLM returned an unknown or missing status.")

    intent = result.get("intent")
    if not isinstance(intent, dict):
        raise IntentInterpretationError("A ready response must contain an intent object.")
    action = str(intent.get("action", "")).strip().lower()
    if action not in {"block", "allow"}:
        raise IntentInterpretationError("The intent action must be block or allow.")

    required_selector_fields = {"protocol", "source_port", "destination_port"}
    missing_selector_fields = sorted(required_selector_fields.difference(intent))
    if missing_selector_fields:
        raise IntentInterpretationError(
            "A ready intent must explicitly include protocol, source_port, and destination_port; "
            f"missing: {', '.join(missing_selector_fields)}."
        )
    try:
        selector = normalize_traffic_selector(intent)
    except ValueError as exc:
        raise IntentInterpretationError(str(exc)) from exc

    if "source_endpoint" not in intent or "destination_endpoint" not in intent:
        raise IntentInterpretationError(
            "A ready intent must contain source_endpoint and destination_endpoint objects."
        )
    if "direction" not in intent:
        raise IntentInterpretationError("A ready intent must explicitly include direction.")

    try:
        source_endpoint = normalize_endpoint(intent["source_endpoint"])
        destination_endpoint = normalize_endpoint(intent["destination_endpoint"])
        direction = str(intent["direction"])
        canonical = _build_intent(source_endpoint, destination_endpoint, direction)
        canonical["action"] = action
        canonical.update(selector)
    except (EndpointError, TypeError, ValueError) as exc:
        raise IntentInterpretationError(str(exc)) from exc
    return {"status": "ready", "intent": canonical}


def resolve_clarification(original_request: str, previous_result: dict, answer: str) -> dict:
    """Resolve a pending clarification and attach selector constraints if ready."""
    result = _resolve_clarification_core(original_request, previous_result, answer)
    if result.get("status") == "ready":
        result.setdefault("intent", {})["action"] = "allow" if _is_explicit_allow(original_request) else "block"
        if result.pop("_selector_resolved", False) or result.pop("_interpretation_selected", False):
            return result
        return _apply_traffic_selector(result, original_request)
    return result


def _resolve_recent_conversation_clarification(
    conversation: list[dict[str, str]],
) -> dict | None:
    """Resolve a serialized clarification exchange for backward compatibility.

    The Streamlit UI calls resolve_clarification() directly. Older callers and
    tests may still pass the full chat history to interpret_request(); recognize
    the app's JSON-serialized assistant clarification and apply the following
    user answer to the original request without asking the LLM to reinterpret it.
    """
    user_messages = [
        (index, str(message.get("content", "")))
        for index, message in enumerate(conversation)
        if message.get("role") == "user"
    ]
    if len(user_messages) < 2:
        return None

    original_request = user_messages[0][1].strip()
    if not original_request:
        return None

    # Find the most recent serialized clarification emitted by the application.
    for index in range(len(conversation) - 1, -1, -1):
        message = conversation[index]
        if message.get("role") != "assistant":
            continue
        try:
            payload = json.loads(str(message.get("content", "")))
        except (json.JSONDecodeError, TypeError):
            continue
        if not isinstance(payload, dict) or payload.get("status") != "clarification_required":
            continue

        later_answers = [
            str(item.get("content", "")).strip()
            for item in conversation[index + 1:]
            if item.get("role") == "user" and str(item.get("content", "")).strip()
        ]
        if not later_answers:
            continue
        return resolve_clarification(original_request, payload, later_answers[-1])

    return None


def _call_llm(conversation: list[dict[str, str]], model: str) -> dict:
    """Call Ollama and validate its response without regex fallback or overrides."""
    try:
        response = requests.post(
            OLLAMA_URL,
            json={
                "model": model,
                "stream": False,
                "format": OLLAMA_RESPONSE_SCHEMA,
                "messages": [
                    {"role": "system", "content": SYSTEM_PROMPT},
                    *FEW_SHOT_MESSAGES,
                    *conversation,
                ],
                "options": {"temperature": 0, "seed": 42, "num_ctx": 8192},
            },
            timeout=300,
        )
        response.raise_for_status()
    except requests.RequestException as exc:
        raise RuntimeError(
            f"The Ollama service/model is unavailable in LLM interpretation mode: {exc}"
        ) from exc

    try:
        content = response.json()["message"]["content"]
        raw_result = json.loads(content)
    except (KeyError, TypeError, json.JSONDecodeError) as exc:
        return {
            "status": "unsupported",
            "reason": f"The LLM returned a malformed response that could not be validated: {exc}",
        }

    try:
        return _validate_model_result(raw_result)
    except IntentInterpretationError as exc:
        message = str(exc)
        lower = message.lower()
        if any(term in lower for term in ("missing", "must contain", "must explicitly include")):
            return {
                "status": "clarification_required",
                "question": (
                    "I could not extract a complete policy from the model response. "
                    "Please clarify the missing endpoint, direction, protocol, or port details."
                ),
                "missing_fields": ["intent_completion"],
                "validation_error": message,
            }
        return {"status": "unsupported", "reason": f"The LLM intent failed validation: {message}"}


def _regex_interpret(conversation: list[dict[str, str]]) -> dict:
    """Run the deterministic parser as a separate baseline, not as an override."""
    result = _resolve_supported_request(conversation)
    if result is None:
        return {
            "status": "unsupported",
            "reason": "The deterministic regex baseline could not resolve this request within the supported scope.",
        }
    return result


def _comparison_endpoint(intent: dict, role: str) -> tuple[str, str] | None:
    """Return a canonical endpoint identity for nested or legacy flat intents.

    Hybrid comparison is semantic, not structural: inventory metadata, legacy
    aliases, and whether an endpoint is represented in a nested object or a
    flattened field set must not create a false disagreement.
    """
    nested = intent.get(f"{role}_endpoint")
    if isinstance(nested, dict):
        try:
            endpoint = normalize_endpoint(nested)
            return str(endpoint["type"]), str(endpoint["address"])
        except (EndpointError, TypeError, ValueError):
            # Keep comparison fail-closed: a malformed endpoint gets a stable
            # invalid marker and cannot accidentally compare equal to a valid one.
            return "invalid", repr(nested)

    kind_value = intent.get(f"{role}_type")
    address_value = (
        intent.get(f"{role}_address")
        or intent.get(f"{role}_match")
        or intent.get(f"{role}_subnet")
    )

    if address_value:
        try:
            endpoint = endpoint_for_ip(str(address_value))
            if kind_value and str(kind_value).strip().lower() != endpoint["type"]:
                return "invalid", f"{kind_value}:{address_value}"
            return str(endpoint["type"]), str(endpoint["address"])
        except (EndpointError, TypeError, ValueError):
            return "invalid", str(address_value)

    # Some older flat intents contain only a VLAN identifier.
    vlan_value = intent.get(f"{role}_vlan")
    if vlan_value is not None:
        try:
            endpoint = endpoint_for_segment(int(vlan_value))
            return str(endpoint["type"]), str(endpoint["address"])
        except (KeyError, TypeError, ValueError, EndpointError):
            return "invalid", str(vlan_value)

    return None


def _comparison_port(value: Any) -> tuple | None:
    """Canonicalize a nullable port selector for semantic comparison."""
    if value is None:
        return None
    if not isinstance(value, dict):
        return ("invalid", repr(value))
    try:
        normalized = normalize_traffic_selector({
            "protocol": "tcp",
            "source_port": value,
            "destination_port": None,
        })["source_port"]
    except (TypeError, ValueError):
        return ("invalid", repr(value))
    if normalized is None:
        return None
    return (
        normalized["operator"],
        int(normalized["start"]),
        int(normalized["end"]),
    )


def _canonical_direction(value: Any) -> str:
    direction = str(value or "one_way").strip().lower().replace("-", "_").replace(" ", "_")
    if direction in {"both", "bidirectional", "both_way", "two_way", "both_directions"}:
        return "both_directions"
    if direction in {"oneway", "one_way", "forward"}:
        return "one_way"
    return direction


def _intent_semantics(result: dict) -> dict | None:
    """Extract normalized policy semantics from canonical or legacy intents."""
    if result.get("status") != "ready":
        return None
    intent = result.get("intent", {})
    if not isinstance(intent, dict):
        return None

    try:
        selector = normalize_traffic_selector(intent)
        protocol = selector["protocol"]
        source_port = selector["source_port"]
        destination_port = selector["destination_port"]
    except (TypeError, ValueError):
        # Preserve evidence of malformed selectors so a malformed result does
        # not compare equal to a valid interpretation.
        protocol = str(intent.get("protocol", "ip")).strip().lower()
        source_port = intent.get("source_port", "<missing>")
        destination_port = intent.get("destination_port", "<missing>")

    return {
        "action": str(intent.get("action", "block")).strip().lower(),
        "source_endpoint": _comparison_endpoint(intent, "source"),
        "destination_endpoint": _comparison_endpoint(intent, "destination"),
        "direction": _canonical_direction(intent.get("direction", "one_way")),
        "protocol": protocol,
        "source_port": _comparison_port(source_port),
        "destination_port": _comparison_port(destination_port),
    }


def _intent_signature(result: dict) -> tuple | None:
    semantics = _intent_semantics(result)
    if semantics is None:
        return None
    return tuple(semantics[field] for field in (
        "action", "source_endpoint", "destination_endpoint", "direction", "protocol",
        "source_port", "destination_port",
    ))


def _mismatched_fields(llm_result: dict, regex_result: dict) -> list[str]:
    llm_semantics = _intent_semantics(llm_result)
    regex_semantics = _intent_semantics(regex_result)
    if llm_semantics is None or regex_semantics is None:
        return ["status"] if llm_result.get("status") != regex_result.get("status") else []
    return [
        field for field in llm_semantics
        if llm_semantics[field] != regex_semantics[field]
    ]


def _hybrid_disagreement(llm_result: dict, regex_result: dict) -> dict:
    return {
        "status": "clarification_required",
        "question": (
            "The LLM and the regex baseline interpreted this request differently. "
            "Review both interpretations and answer 'LLM' or 'regex' to select one."
        ),
        "missing_fields": ["interpretation_confirmation"],
        "mismatched_fields": _mismatched_fields(llm_result, regex_result),
        "hybrid_check": {
            "status": "disagreement",
            "llm_status": llm_result.get("status"),
            "regex_status": regex_result.get("status"),
        },
        "interpretations": {
            "llm": llm_result,
            "regex": regex_result,
        },
    }


def _hybrid_one_sided(llm_result: dict, regex_result: dict, available: str) -> dict:
    """Require explicit confirmation when only one interpreter is ready."""
    unavailable = "regex" if available == "llm" else "llm"
    return {
        "status": "clarification_required",
        "question": (
            f"Only the {available.upper()} interpreter produced a complete policy; "
            f"the {unavailable} interpreter returned {('unsupported' if (regex_result if unavailable == 'regex' else llm_result).get('status') == 'unsupported' else 'an incomplete result')}. "
            f"Review the results and enter '{available.upper()}' to confirm, or revise the request."
        ),
        "missing_fields": ["interpretation_confirmation"],
        "hybrid_check": {
            "status": f"{available}_only",
            "llm_status": llm_result.get("status"),
            "regex_status": regex_result.get("status"),
        },
        "interpretations": {
            "llm": llm_result,
            "regex": regex_result,
        },
    }


def _hybrid_neither(llm_result: dict, regex_result: dict) -> dict:
    """Report when neither interpreter produced a complete ready intent."""
    statuses = {llm_result.get("status"), regex_result.get("status")}
    if "clarification_required" in statuses:
        outer_status = "clarification_required"
        question = (
            "Neither interpreter produced a complete policy. Please provide the missing "
            "information or rephrase the request; do not select an interpretation yet."
        )
        missing_fields = sorted(set(
            list(llm_result.get("missing_fields", []))
            + list(regex_result.get("missing_fields", []))
        ))
    else:
        outer_status = "unsupported"
        question = "Neither interpreter could resolve this request within the supported policy scope."
        missing_fields = []

    return {
        "status": outer_status,
        "question": question if outer_status == "clarification_required" else None,
        "reason": question if outer_status == "unsupported" else None,
        "missing_fields": missing_fields,
        "hybrid_check": {
            "status": "neither_interprets",
            "llm_status": llm_result.get("status"),
            "regex_status": regex_result.get("status"),
        },
        "interpretations": {
            "llm": llm_result,
            "regex": regex_result,
        },
    }


def _request_completeness_guard(request_text: str) -> dict | None:
    """Enforce two well-defined clarification cases that a small LLM may guess.

    This is a semantic completeness constraint, not endpoint inference: it
    returns a question and never constructs or substitutes an intent.
    """
    occurrences = _department_occurrences(request_text)
    action = "allow" if _is_explicit_allow(request_text) else "block"
    action_verb = "allowed" if action == "allow" else "blocked"

    # "Between A and B" does not specify direction unless the user explicitly
    # says both directions or separately states a from/to direction.
    if (
        len(occurrences) == 2
        and re.search(r"\bbetween\b", request_text, re.IGNORECASE)
        and not _has_bidirectional_marker(request_text)
        and not re.search(r"\bfrom\b.+?\bto\b", request_text, re.IGNORECASE)
    ):
        first = VLANS[DEPARTMENTS[occurrences[0][1]]].label
        second = VLANS[DEPARTMENTS[occurrences[1][1]]].label
        return {
            "status": "clarification_required",
            "question": (
                f"Which direction should be {action_verb}: {first} to {second}, "
                f"{second} to {first}, or both directions?"
            ),
            "missing_fields": ["direction"],
        }

    # A single department explicitly introduced by "from" with no destination
    # endpoint is incomplete. Do not accept an LLM-invented destination subnet.
    if len(occurrences) == 1:
        position, name = occurrences[0]
        prefix = request_text[:position]
        source_marker = re.search(
            r"\bfrom\s+(?:(?:the|department|subnet|VLAN)\s*)?$",
            prefix,
            re.IGNORECASE,
        )
        has_ip_literal = bool(re.search(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?:/\d{1,2})?(?!\d)", request_text))
        has_server_endpoint = _has_server_destination(request_text)
        if source_marker and not has_ip_literal and not has_server_endpoint:
            label = VLANS[DEPARTMENTS[name]].label
            return {
                "status": "clarification_required",
                "question": f"Which destination should be {action_verb} from {label}? Please specify another department, host, or configured subnet.",
                "missing_fields": ["destination_endpoint"],
                "known_endpoint": endpoint_for_segment(DEPARTMENTS[name]),
                "known_endpoint_role": "source",
            }

    return None


def _selector_preflight_result(request_text: str, llm_result: dict) -> dict:
    """Apply protocol/port safety checks without replacing LLM endpoint interpretation."""
    if llm_result.get("status") != "ready":
        return llm_result

    parsed = parse_traffic_selector(request_text)
    if parsed.get("status") == "unsupported":
        return parsed
    if parsed.get("status") == "clarification_required":
        return {
            **parsed,
            "partial_intent": dict(llm_result["intent"]),
        }
    try:
        validate_request_selector_coverage(request_text, llm_result["intent"])
    except ValueError as exc:
        return {
            "status": "unsupported",
            "reason": str(exc),
        }
    return llm_result


def interpret_request(
    conversation: list[dict[str, str]],
    model: str = DEFAULT_MODEL,
    mode: str = "llm",
) -> dict:
    """Interpret a request in LLM, deterministic-regex, or hybrid mode.

    Hybrid outcomes explicitly distinguish agreement, disagreement, one-sided
    interpretation, and cases where neither interpreter can produce a ready
    policy. Deterministic guards may request clarification, but never invent or
    replace endpoint/protocol/port intent.
    """
    if not conversation:
        raise ValueError("The request cannot be empty.")

    selected_mode = str(mode).strip().lower()
    if selected_mode not in {"llm", "regex", "hybrid"}:
        raise ValueError("mode must be one of: 'llm', 'regex', or 'hybrid'.")

    first_user_turns = _user_messages(conversation)

    clarification_result = _resolve_recent_conversation_clarification(conversation)
    if clarification_result is not None:
        return clarification_result

    request_text = first_user_turns[0]
    selector_parse = parse_traffic_selector(request_text)
    # Reject named services and other unsupported selector specificity before
    # the model has an opportunity to broaden them or ask a misleading question.
    if selector_parse.get("status") == "unsupported":
        return selector_parse

    if selected_mode == "regex":
        return _regex_interpret(conversation)

    llm_result = _call_llm(conversation, model)
    request_guard = _request_completeness_guard(request_text)

    if selected_mode == "llm":
        if selector_parse.get("status") == "clarification_required":
            return {
                **selector_parse,
                **({"partial_intent": dict(llm_result["intent"])} if llm_result.get("status") == "ready" else {}),
                "llm_diagnostic": llm_result,
            }
        if request_guard is not None:
            return {**request_guard, "llm_diagnostic": llm_result}
        return _selector_preflight_result(request_text, llm_result)

    regex_result = _regex_interpret(conversation)

    # These deterministic checks establish missing information, not a competing
    # interpretation. They prevent a model from guessing a direction or endpoint.
    if selector_parse.get("status") == "clarification_required":
        return {
            **selector_parse,
            **({"partial_intent": dict(llm_result["intent"])} if llm_result.get("status") == "ready" else {}),
            "hybrid_check": {
                "status": "guarded_clarification",
                "llm_status": llm_result.get("status"),
                "regex_status": regex_result.get("status"),
            },
        }
    if request_guard is not None:
        return {
            **request_guard,
            "hybrid_check": {
                "status": "guarded_clarification",
                "llm_status": llm_result.get("status"),
                "regex_status": regex_result.get("status"),
            },
            "llm_diagnostic": llm_result,
            "regex_diagnostic": regex_result,
        }

    llm_ready = llm_result.get("status") == "ready"
    regex_ready = regex_result.get("status") == "ready"

    if llm_ready and regex_ready:
        if _intent_signature(llm_result) != _intent_signature(regex_result):
            return _hybrid_disagreement(llm_result, regex_result)
        agreed = dict(llm_result)
        agreed["hybrid_check"] = {
            "status": "both_agree",
            "llm_status": "ready",
            "regex_status": "ready",
        }
        return agreed

    if llm_ready and not regex_ready:
        return _hybrid_one_sided(llm_result, regex_result, available="llm")

    if regex_ready and not llm_ready:
        return _hybrid_one_sided(llm_result, regex_result, available="regex")

    return _hybrid_neither(llm_result, regex_result)

def parse_intent(user_text: str, model: str = DEFAULT_MODEL, mode: str = "llm") -> dict:
    """Backward-compatible helper for evaluation scripts: ready intents only."""
    result = interpret_request([{"role": "user", "content": user_text}], model=model, mode=mode)
    if result["status"] == "clarification_required":
        raise ValueError(result["question"])
    if result["status"] == "unsupported":
        raise ValueError(result["reason"])
    return result["intent"]
