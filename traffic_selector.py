"""Deterministic parsing and validation of L3/L4 ACL traffic selectors.

Supported protocols: ip (any IP protocol), tcp, udp, and icmp.
TCP/UDP selectors can include one exact or inclusive-range source port and/or
one exact or inclusive-range destination port.
"""

from __future__ import annotations

import re
from typing import Any

PROTOCOLS = {"ip", "tcp", "udp", "icmp"}
PORT_MIN = 1
PORT_MAX = 65535

# Explicit role/port syntax, e.g. "destination port 443" or "src ports 8000-8100".
_PORT_RE = re.compile(
    r"(?:(?P<role>source|src|destination|dest|dst)\s+)?"
    r"port(?:s)?\s*(?:range\s+)?(?:from\s+)?(?:=|:)?\s*"
    r"(?P<start>\d+)"
    r"(?:\s*(?:-|–|—|to|through)\s*(?P<end>\d+))?",
    re.IGNORECASE,
)

# Common shorthand accepted by the PoC. The port role remains intentionally
# unspecified, so the parser asks whether it is a source or destination port:
#   TCP 443, TCP on 443, TCP/443, 443/TCP, TCP 8000-8100.
_PROTOCOL_PREFIX_PORT_RE = re.compile(
    r"\b(?P<proto>tcp|udp)\s*(?:/\s*|on\s+)?"
    r"(?P<start>\d+)"
    r"(?:\s*(?:-|–|—|to|through)\s*(?P<end>\d+))?\b",
    re.IGNORECASE,
)
_PORT_SUFFIX_PROTOCOL_RE = re.compile(
    r"\b(?P<start>\d+)"
    r"(?:\s*(?:-|–|—|to|through)\s*(?P<end>\d+))?"
    r"\s*/\s*(?P<proto>tcp|udp)\b",
    re.IGNORECASE,
)

# Named application services imply narrower selectors than a plain IP/TCP/UDP
# rule. They are intentionally rejected until the product supports service
# objects or a documented service-to-port mapping.
_SERVICE_ALIASES = (
    "https", "http", "ssh", "dns", "rdp", "ping", "web", "ftp", "sftp",
    "smtp", "snmp", "telnet", "ntp", "dhcp", "ldap", "ldaps", "smb",
    "imap", "imaps", "pop3", "pop3s",
)
_SERVICE_ALIAS_RE = re.compile(
    r"\b(?:" + "|".join(re.escape(item) for item in _SERVICE_ALIASES) + r")\b",
    re.IGNORECASE,
)

_UNSUPPORTED_PROTOCOLS = {"sctp", "gre", "esp", "ah", "igmp"}
_IPV4_LITERAL_RE = re.compile(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?:/\d{1,2})?(?!\d)(?!\.\d)")
_VLAN_LITERAL_RE = re.compile(r"\bVLAN\s*\d+\b", re.IGNORECASE)
_BARE_RANGE_RE = re.compile(r"(?<!\d)(?P<start>\d+)\s*(?:-|–|—|to|through)\s*(?P<end>\d+)(?!\d)", re.IGNORECASE)


def _normalize_port_match(value: Any, field_name: str) -> dict | None:
    if value is None:
        return None
    if not isinstance(value, dict):
        raise ValueError(f"{field_name} must be an object with start/end values or null.")
    try:
        start = int(value["start"])
        end = int(value.get("end", start))
    except (KeyError, TypeError, ValueError) as exc:
        raise ValueError(f"{field_name} must contain a numeric start port and optional end port.") from exc
    if not (PORT_MIN <= start <= PORT_MAX and PORT_MIN <= end <= PORT_MAX):
        raise ValueError(f"{field_name} values must be between {PORT_MIN} and {PORT_MAX}.")
    if start > end:
        raise ValueError(f"{field_name} range start cannot be greater than its end.")
    operator = "eq" if start == end else "range"
    supplied_operator = str(value.get("operator", operator)).lower()
    if supplied_operator not in {"eq", "range"}:
        raise ValueError(f"{field_name} operator must be eq or range.")
    if supplied_operator == "eq" and start != end:
        raise ValueError(f"{field_name} eq operator requires identical start and end values.")
    if supplied_operator == "range" and start == end:
        # Canonicalize degenerate ranges as a single-port equality.
        supplied_operator = "eq"
    return {"operator": supplied_operator, "start": start, "end": end}


def normalize_traffic_selector(intent: dict) -> dict:
    """Validate protocol and port fields from a structured intent."""
    protocol = str(intent.get("protocol", "ip")).strip().lower()
    if protocol not in PROTOCOLS:
        raise ValueError("Supported protocols are IP, TCP, UDP, and ICMP.")

    source_port = _normalize_port_match(intent.get("source_port"), "source_port")
    destination_port = _normalize_port_match(intent.get("destination_port"), "destination_port")
    if protocol not in {"tcp", "udp"} and (source_port or destination_port):
        raise ValueError("Source and destination ports can only be used with TCP or UDP.")

    return {
        "protocol": protocol,
        "source_port": source_port,
        "destination_port": destination_port,
    }


def _port_from_match(match: re.Match) -> tuple[str | None, dict]:
    start = int(match.group("start"))
    end_text = match.group("end")
    end = int(end_text) if end_text else start
    if not (PORT_MIN <= start <= PORT_MAX and PORT_MIN <= end <= PORT_MAX):
        raise ValueError(f"Port numbers must be between {PORT_MIN} and {PORT_MAX}.")
    if start > end:
        raise ValueError("A port range must start at or below its ending port.")
    role_text = (match.group("role") or "").lower()
    role = None
    if role_text in {"source", "src"}:
        role = "source"
    elif role_text in {"destination", "dest", "dst"}:
        role = "destination"
    return role, {
        "operator": "eq" if start == end else "range",
        "start": start,
        "end": end,
    }


def _parse_port_values(start_text: str, end_text: str | None, role_text: str | None):
    start = int(start_text)
    end = int(end_text) if end_text else start
    if not (PORT_MIN <= start <= PORT_MAX and PORT_MIN <= end <= PORT_MAX):
        raise ValueError(f"Port numbers must be between {PORT_MIN} and {PORT_MAX}.")
    if start > end:
        raise ValueError("A port range must start at or below its ending port.")
    role_text = (role_text or "").lower()
    if role_text in {"source", "src"}:
        role = "source"
    elif role_text in {"destination", "dest", "dst"}:
        role = "destination"
    else:
        role = None
    return role, {
        "operator": "eq" if start == end else "range",
        "start": start,
        "end": end,
    }


def _collect_port_mentions(text: str) -> list[tuple[str | None, dict, tuple[int, int]]]:
    """Collect explicit and protocol-adjacent numeric port mentions without duplicates."""
    mentions: list[tuple[str | None, dict, tuple[int, int]]] = []
    for match in _PORT_RE.finditer(text):
        role, value = _parse_port_values(
            match.group("start"), match.group("end"), match.group("role")
        )
        number_span = (
            match.start("start"),
            match.end("end") if match.group("end") else match.end("start"),
        )
        mentions.append((role, value, number_span))

    shorthand_matches = list(_PROTOCOL_PREFIX_PORT_RE.finditer(text))
    shorthand_matches.extend(_PORT_SUFFIX_PROTOCOL_RE.finditer(text))
    for match in shorthand_matches:
        span = (
            match.start("start"),
            match.end("end") if match.group("end") else match.end("start"),
        )
        # "TCP port 443" is already captured by _PORT_RE. Avoid counting it twice.
        if any(not (span[1] <= old_span[0] or span[0] >= old_span[1]) for _, _, old_span in mentions):
            continue
        role, value = _parse_port_values(match.group("start"), match.group("end"), None)
        mentions.append((role, value, span))

    # Treat any remaining standalone numeric value/range as port-like. This is
    # deliberately conservative: VLAN references and IPv4 literals are removed
    # first, while an unexplained number is never silently ignored. For example,
    # "Block TCP traffic to Sales 443" will still trigger a port-role question.
    excluded_spans = [
        match.span() for pattern in (_IPV4_LITERAL_RE, _VLAN_LITERAL_RE)
        for match in pattern.finditer(text)
    ]
    used_spans = [span for _, _, span in mentions]

    def overlaps(span, candidates):
        return any(not (span[1] <= other[0] or span[0] >= other[1]) for other in candidates)

    for match in _BARE_RANGE_RE.finditer(text):
        span = match.span()
        if overlaps(span, excluded_spans) or overlaps(span, used_spans):
            continue
        role, value = _parse_port_values(match.group("start"), match.group("end"), None)
        mentions.append((role, value, span))
        used_spans.append(span)

    # Only treat standalone numeric tokens as possible ports. Digits embedded
    # in identifiers (for example, the "02" in "srv-app02") are not ports.
    for match in re.finditer(r"(?<![A-Za-z0-9_])\d+(?![A-Za-z0-9_])", text):
        span = match.span()
        if overlaps(span, excluded_spans) or overlaps(span, used_spans):
            continue
        role, value = _parse_port_values(match.group(0), None, None)
        mentions.append((role, value, span))
        used_spans.append(span)

    mentions.sort(key=lambda item: item[2][0])
    return mentions


class RequestSelectorValidationError(ValueError):
    """Original request and structured selector do not describe the same traffic."""

    def __init__(self, status: str, message: str):
        super().__init__(message)
        self.status = status


def parse_traffic_selector(
    text: str,
    *,
    protocol_override: str | None = None,
    port_role_override: str | None = None,
) -> dict:
    """Parse one protocol and optional source/destination port constraints.

    Supported shorthand includes TCP 443, TCP on 443, tcp/443, 443/tcp,
    and TCP 8000-8100. A shorthand port without a source/destination qualifier
    always triggers clarification; this PoC never assumes it is a destination
    port. A bare "port N" follows the same convention.
    """
    text = str(text or "")
    lowered = text.lower()

    service_match = _SERVICE_ALIAS_RE.search(lowered)
    if service_match:
        service = service_match.group(0).upper()
        return {
            "status": "unsupported",
            "reason": (
                f"Named service '{service}' is not supported. Specify TCP or UDP "
                "and an explicit numeric source or destination port instead."
            ),
        }

    # The current ICMP implementation matches all ICMP packets only. Do not
    # silently discard a requested type/code or named ICMP message subtype.
    if re.search(
        r"\bicmp(?:v\d)?[-\s]+(?:type|code)\b|"
        r"\b(?:type|code)[-\s]+\d+\s+icmp\b|"
        r"\bicmp\s+(?:echo(?:[-\s]+(?:request|reply))?|"
        r"destination[-\s]+unreachable|time[-\s]+exceeded|"
        r"packet[-\s]+too[-\s]+big|parameter[-\s]+problem|"
        r"router[-\s]+(?:solicitation|advertisement)|"
        r"neighbor[-\s]+(?:solicitation|advertisement))\b",
        lowered,
    ):
        return {
            "status": "unsupported",
            "reason": "ICMP type/code and message-specific matching are not yet supported; this PoC can block all ICMP traffic only.",
        }

    protocol_tokens = set(re.findall(r"\b(tcp|udp|icmp)\b", lowered))
    unsupported_protocol_tokens = set(re.findall(
        r"\b(" + "|".join(sorted(_UNSUPPORTED_PROTOCOLS)) + r")\b", lowered
    ))
    if unsupported_protocol_tokens:
        names = ", ".join(sorted(token.upper() for token in unsupported_protocol_tokens))
        return {
            "status": "unsupported",
            "reason": f"Protocol(s) {names} are outside the supported IP/TCP/UDP/ICMP scope.",
        }
    if re.search(r"\b(?:all\s+)?ip\s+(?:traffic|packets?|protocols?)\b", lowered):
        protocol_tokens.add("ip")
    if len(protocol_tokens) > 1:
        return {
            "status": "unsupported",
            "reason": "A single policy currently supports one protocol at a time. Submit separate TCP and UDP policies.",
        }

    protocol = next(iter(protocol_tokens), None)
    if protocol_override:
        override = str(protocol_override).strip().lower()
        if override not in {"tcp", "udp"}:
            return {
                "status": "clarification_required",
                "question": "Please choose TCP or UDP for this port-specific policy.",
                "missing_fields": ["protocol"],
            }
        if protocol and protocol != override:
            return {
                "status": "unsupported",
                "reason": f"The clarification '{override.upper()}' conflicts with the original {protocol.upper()} request.",
            }
        protocol = override

    try:
        mentions = _collect_port_mentions(text)
    except ValueError as exc:
        return {"status": "unsupported", "reason": str(exc)}

    # Detect malformed shorthand such as "TCP/" or "UDP on" rather than
    # accidentally treating it as unrestricted TCP/UDP.
    malformed_shorthand = re.search(r"\b(?:tcp|udp)\s*(?:/|on\s+)$", lowered)
    if malformed_shorthand and not mentions:
        return {
            "status": "clarification_required",
            "question": "Please provide the numeric TCP/UDP port or inclusive range.",
            "missing_fields": ["port_value"],
        }

    if re.search(r"\bports?\b", lowered) and not mentions:
        return {
            "status": "clarification_required",
            "question": "Please provide a numeric port, such as 443, or an inclusive range, such as 8000-8100.",
            "missing_fields": ["port_value"],
            "selector_context": {"protocol": protocol},
        }

    if len(mentions) > 2:
        return {
            "status": "unsupported",
            "reason": "A policy can currently contain at most one source-port and one destination-port condition.",
        }

    if mentions and protocol is None:
        port_descriptions = ", ".join(
            f"{item['start']}-{item['end']}" if item["operator"] == "range" else str(item["start"])
            for _, item, _ in mentions
        )
        return {
            "status": "clarification_required",
            "question": f"Should port condition {port_descriptions} use TCP or UDP?",
            "missing_fields": ["protocol"],
            "selector_context": {
                "protocol": None,
                "ports": [
                    {"role": role, "match": port_match}
                    for role, port_match, _ in mentions
                ],
            },
        }

    if protocol is None:
        protocol = "ip"

    if mentions and protocol not in {"tcp", "udp"}:
        return {
            "status": "unsupported",
            "reason": "Port conditions are supported only with TCP or UDP, not IP-wide or ICMP policies.",
        }

    source_port = None
    destination_port = None
    generic_ports = []
    for role, port_match, _ in mentions:
        if role is None:
            generic_ports.append(port_match)
        elif role == "source":
            if source_port is not None:
                return {"status": "unsupported", "reason": "Only one source-port value or range is supported per policy."}
            source_port = port_match
        else:
            if destination_port is not None:
                return {"status": "unsupported", "reason": "Only one destination-port value or range is supported per policy."}
            destination_port = port_match

    if generic_ports:
        if len(generic_ports) > 1:
            return {
                "status": "unsupported",
                "reason": "Please identify each port condition explicitly as a source port or destination port.",
            }
        if port_role_override:
            role = str(port_role_override).strip().lower()
            if role in {"source", "src", "source port", "src port"}:
                role = "source"
            elif role in {"destination", "dest", "dst", "destination port", "dst port"}:
                role = "destination"
            else:
                role = ""
            if role == "source" and source_port is None:
                source_port = generic_ports[0]
            elif role == "destination" and destination_port is None:
                destination_port = generic_ports[0]
            else:
                return {
                    "status": "clarification_required",
                    "question": "Is this the source port or the destination port?",
                    "missing_fields": ["port_role"],
                }
        else:
            port_match = generic_ports[0]
            display = (
                f"{port_match['start']}-{port_match['end']}"
                if port_match["operator"] == "range" else str(port_match["start"])
            )
            return {
                "status": "clarification_required",
                "question": f"Should port {display} be matched as the source port or the destination port?",
                "missing_fields": ["port_role"],
                "selector_context": {
                    "protocol": protocol,
                    "ports": [{"role": None, "match": port_match}],
                    "source_port": source_port,
                    "destination_port": destination_port,
                },
            }

    selector = {
        "protocol": protocol,
        "source_port": source_port,
        "destination_port": destination_port,
    }
    try:
        normalized = normalize_traffic_selector(selector)
    except ValueError as exc:
        return {"status": "unsupported", "reason": str(exc)}
    return {"status": "ready", "selector": normalized}


def _clarification_overrides(answers: list[str] | None) -> tuple[str | None, str | None, str | None]:
    protocol_override = None
    role_override = None
    numeric_answer = None
    for answer in answers or []:
        text = str(answer).strip().lower()
        if re.fullmatch(r"(?:use\s+)?(tcp|udp)(?:\s+please)?[.!]?", text):
            protocol_override = re.search(r"tcp|udp", text).group(0)
        if re.fullmatch(r"(?:the\s+)?(source|src|destination|dest|dst)(?:\s+port)?[.!]?", text):
            role_word = re.search(r"source|src|destination|dest|dst", text).group(0)
            role_override = "source" if role_word in {"source", "src"} else "destination"
        if re.fullmatch(r"\d+(?:\s*(?:-|–|—|to|through)\s*\d+)?", text):
            numeric_answer = text
    return protocol_override, role_override, numeric_answer


def validate_request_selector_coverage(
    request_text: str,
    intent: dict,
    clarification_answers: list[str] | None = None,
) -> dict:
    """Ensure the final selector preserves every protocol/port constraint in the request.

    Clarification answers may supply a missing protocol, port role, or numeric
    port value. This is a final guard immediately before ACL generation; it
    intentionally does not infer a service mapping.
    """
    protocol_override, role_override, numeric_answer = _clarification_overrides(clarification_answers)
    selector_text = str(request_text or "")
    if numeric_answer and re.search(r"\bports?\b", selector_text, re.IGNORECASE):
        selector_text = f"{selector_text} {numeric_answer}"

    requested = parse_traffic_selector(
        selector_text,
        protocol_override=protocol_override,
        port_role_override=role_override,
    )
    if requested.get("status") == "unsupported":
        raise RequestSelectorValidationError(
            "unsupported", requested.get("reason", "The requested traffic selector is unsupported.")
        )
    if requested.get("status") == "clarification_required":
        raise RequestSelectorValidationError(
            "clarification_required",
            requested.get("question", "The protocol or port selector needs clarification."),
        )

    actual = normalize_traffic_selector(intent)
    expected = requested["selector"]
    if actual != expected:
        differences = [
            field for field in ("protocol", "source_port", "destination_port")
            if actual[field] != expected[field]
        ]
        raise RequestSelectorValidationError(
            "unsupported",
            "The structured intent does not preserve the selector stated or clarified in the request "
            f"(mismatched: {', '.join(differences)}). Refusing to generate a broader or different ACL.",
        )
    return expected


def port_match_to_acl(value: dict | None) -> str:
    if value is None:
        return ""
    if value["operator"] == "eq":
        return f"eq {value['start']}"
    return f"range {value['start']} {value['end']}"


def port_match_to_batfish(value: dict | None) -> str | None:
    if value is None:
        return None
    if value["operator"] == "eq":
        return str(value["start"])
    return f"{value['start']}-{value['end']}"
