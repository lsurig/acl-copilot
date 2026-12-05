"""Evaluate LLM, regex, and hybrid interpretation against a frozen benchmark.

For every ready benchmark case, the candidate configuration is generated from
what the selected interpretation mode returned, while Batfish validates it
against the benchmark's independent expected traffic specification.

Examples:
    python evaluation.py --mode llm
    python evaluation.py --mode all --model llama3.2:3b --model mistral:7b
    python evaluation.py --mode regex --intents data/test_intents.json
    python evaluation.py --mode hybrid --retries 1
"""

from __future__ import annotations

import argparse
import csv
import json
import sys
import time
from collections import defaultdict
from pathlib import Path
from typing import Any, Callable

from batfish_validator import BatfishValidator
from endpoint_utils import EndpointError, endpoint_for_ip, endpoint_for_segment
from llm import DEFAULT_MODEL, interpret_request

VALID_MODES = ("llm", "regex", "hybrid")
CSV_FIELDS = (
    "mode",
    "model",
    "id",
    "category",
    "intent",
    "expected_status",
    "returned_status",
    "returned_result",
    "hybrid_check_status",
    "interpretation_ok",
    "mismatched_fields",
    "batfish_ok",
    "success",
    "generated_acl_lines",
    "error",
    "latency_ms",
    "attempts",
    "retries_used",
)


def _port_matches(actual: Any, expected: Any) -> bool:
    if actual is None or expected is None:
        return actual is None and expected is None
    if not isinstance(actual, dict) or not isinstance(expected, dict):
        return False
    try:
        actual_start = int(actual["start"])
        actual_end = int(actual.get("end", actual_start))
        expected_start = int(expected["start"])
        expected_end = int(expected.get("end", expected_start))
        actual_operator = str(actual.get("operator", "eq" if actual_start == actual_end else "range")).lower()
        expected_operator = str(expected.get("operator", "eq" if expected_start == expected_end else "range")).lower()
        return (
            actual_start == expected_start
            and actual_end == expected_end
            and actual_operator == expected_operator
        )
    except (KeyError, TypeError, ValueError):
        return False


def _canonical_direction(value: Any) -> str:
    text = str(value or "one_way").strip().lower().replace("-", "_").replace(" ", "_")
    if text in {"both", "bidirectional", "two_way", "both_way", "both_directions"}:
        return "both_directions"
    if text in {"oneway", "forward", "one_way"}:
        return "one_way"
    return text


def _actual_endpoint(intent: dict, role: str) -> dict:
    """Canonicalize endpoint shapes emitted by LLM and legacy regex parsers.

    Older regex results may contain only source_vlan/destination_vlan, while
    newer LLM results use nested endpoint objects. Both must be compared by
    their actual host/subnet identity, not by their JSON representation.
    """
    nested = intent.get(f"{role}_endpoint")
    if isinstance(nested, dict):
        kind = nested.get("type")
        address = nested.get("address") or nested.get("match_cidr")
    else:
        kind = intent.get(f"{role}_type")
        address = (
            intent.get(f"{role}_address")
            or intent.get(f"{role}_match")
            or intent.get(f"{role}_subnet")
        )

    if address:
        try:
            endpoint = endpoint_for_ip(str(address))
            if kind and str(kind).strip().lower() != endpoint["type"]:
                return {"type": "invalid", "address": f"{kind}:{address}"}
            return {"type": endpoint["type"], "address": endpoint["address"]}
        except (EndpointError, TypeError, ValueError):
            return {"type": "invalid", "address": str(address)}

    vlan_value = intent.get(f"{role}_vlan")
    if vlan_value is not None:
        try:
            endpoint = endpoint_for_segment(int(vlan_value))
            return {"type": endpoint["type"], "address": endpoint["address"]}
        except (EndpointError, TypeError, ValueError):
            return {"type": "invalid", "address": f"VLAN:{vlan_value}"}

    return {"type": None, "address": None}


def _field_mismatches(parsed: dict, expected: dict) -> list[str]:
    """Return canonical field paths that differ from one frozen ready case.

    For a bidirectional policy, source/destination are merely the two members
    of an unordered endpoint pair. Either ordering describes the same policy.
    One-way policies remain directional and must match the expected ordering.
    If either side says bidirectional, compare the endpoint pair without order
    so that a direction mismatch is reported as such rather than as two extra
    endpoint mismatches.
    """
    actual_source = _actual_endpoint(parsed, "source")
    actual_destination = _actual_endpoint(parsed, "destination")
    expected_source = expected["source"]
    expected_destination = expected["destination"]
    mismatches: list[str] = []

    actual_direction = _canonical_direction(parsed.get("direction"))
    expected_direction = _canonical_direction(expected.get("direction"))
    unordered_endpoints = (
        actual_direction == "both_directions"
        or expected_direction == "both_directions"
    )

    actual_pair = (
        (actual_source.get("type"), actual_source.get("address")),
        (actual_destination.get("type"), actual_destination.get("address")),
    )
    expected_pair = (
        (expected_source.get("type"), expected_source.get("address")),
        (expected_destination.get("type"), expected_destination.get("address")),
    )
    endpoints_match = (
        actual_pair == expected_pair
        or (unordered_endpoints and actual_pair == expected_pair[::-1])
    )

    if not endpoints_match:
        for role, actual_endpoint, expected_endpoint in (
            ("source", actual_source, expected_source),
            ("destination", actual_destination, expected_destination),
        ):
            if actual_endpoint.get("type") != expected_endpoint.get("type"):
                mismatches.append(f"{role}.type")
            if actual_endpoint.get("address") != expected_endpoint.get("address"):
                mismatches.append(f"{role}.address")

    if actual_direction != expected_direction:
        mismatches.append("direction")
    if str(parsed.get("protocol", "ip")).lower() != str(expected.get("protocol", "ip")).lower():
        mismatches.append("protocol")
    if not _port_matches(parsed.get("source_port"), expected.get("source_port")):
        mismatches.append("source_port")
    if not _port_matches(parsed.get("destination_port"), expected.get("destination_port")):
        mismatches.append("destination_port")
    if str(parsed.get("action", "block")).lower() != "block":
        mismatches.append("action")
    return mismatches


def _interpretation_matches(parsed: dict, case: dict) -> bool:
    """Compare a canonical intent with a frozen or legacy benchmark case."""
    expected = case.get("expected")
    if isinstance(expected, dict):
        if expected.get("status") != "ready":
            return False
        return not _field_mismatches(parsed, expected)

    # Legacy 38-case compatibility. These cases are regression data, not the
    # reported 20-case benchmark, but retaining this helper eases development.
    if "expected_source_endpoint" in case:
        expected_legacy = {
            "source": case["expected_source_endpoint"],
            "destination": case["expected_destination_endpoint"],
            "direction": case.get("expected_direction", "one_way"),
            "protocol": case.get("expected_protocol", "ip"),
            "source_port": case.get("expected_source_port"),
            "destination_port": case.get("expected_destination_port"),
        }
        return not _field_mismatches(parsed, expected_legacy)

    expected_vlan = case.get("expected_source_vlan", case.get("expected_vlan"))
    if int(parsed.get("source_vlan", -1)) != int(expected_vlan):
        return False
    if "expected_destination_vlan" in case:
        return (
            int(parsed.get("destination_vlan", -1)) == int(case["expected_destination_vlan"])
            and parsed.get("direction", "one_way") == case.get("expected_direction", "one_way")
        )
    return parsed.get("destination") == case.get("expected_destination", "server subnet")


def _expected_spec_from_case(case: dict) -> dict:
    """Return the benchmark's expected traffic specification for Batfish."""
    expected = case.get("expected", {})
    if expected.get("status") != "ready":
        raise ValueError(f"Case {case.get('id')} has no ready expected traffic specification.")
    required = {"source", "destination", "direction", "protocol", "source_port", "destination_port"}
    missing = required.difference(expected)
    if missing:
        raise ValueError(f"Case {case.get('id')} is missing expected fields: {', '.join(sorted(missing))}")
    return {key: expected[key] for key in required}


def _rule_change_lines(validation: dict | None) -> str:
    """Serialize newly inserted or already-enforced rule decisions for the CSV."""
    if not isinstance(validation, dict):
        return "[]"
    policy = validation.get("policy", {})
    changes = policy.get("rule_changes", []) if isinstance(policy, dict) else []
    rendered = []
    for change in changes if isinstance(changes, list) else []:
        if not isinstance(change, dict):
            continue
        sequence = change.get("sequence")
        rule = str(change.get("rule", "")).strip()
        rendered.append({
            "acl": change.get("acl_name", ""),
            "status": change.get("status", "unknown"),
            "line": f"{sequence} {rule}" if sequence is not None and rule else rule,
            "message": change.get("message", ""),
        })
    return json.dumps(rendered, ensure_ascii=False)


def _build_run_matrix(mode: str, models: list[str]) -> list[tuple[str, str]]:
    """Expand CLI mode/model selection into (mode, model) runs.

    Regex does not use an LLM model, so it is run once with model=N/A even
    when --mode all and several --model values are supplied.
    """
    if mode not in {*VALID_MODES, "all"}:
        raise ValueError(f"Unsupported mode {mode!r}; choose llm, regex, hybrid, or all.")
    selected_models = models or [DEFAULT_MODEL]
    modes = list(VALID_MODES) if mode == "all" else [mode]
    runs: list[tuple[str, str]] = []
    for selected in modes:
        if selected == "regex":
            runs.append((selected, "N/A"))
        else:
            runs.extend((selected, model) for model in selected_models)
    return runs


def _mismatches_for_result(result: dict, expected_status: str, expected: dict) -> list[str]:
    returned_status = result.get("status", "unknown")
    if expected_status != "ready":
        return [] if returned_status == expected_status else ["status"]
    if returned_status == "ready" and isinstance(result.get("intent"), dict):
        return _field_mismatches(result["intent"], expected)

    mismatches = ["status"]
    # Hybrid disagreement results expose both candidates. Include concrete
    # fields that differ between the LLM and regex interpretations.
    for field in result.get("mismatched_fields", []) or []:
        if field not in mismatches:
            mismatches.append(str(field))
    return mismatches


def run_evaluation(
    cases: list[dict],
    *,
    mode: str = "llm",
    models: list[str] | None = None,
    retries: int = 0,
    interpreter: Callable | None = None,
    validator_factory: Callable | None = None,
) -> list[dict]:
    """Run the selected benchmark matrix and return detailed result rows.

    ``retries`` is the number of additional attempts after a raised exception.
    Semantic outcomes (ready/clarification/unsupported) are never retried.
    Dependencies are injectable so the offline test suite needs neither Ollama
    nor Batfish.
    """
    if retries < 0:
        raise ValueError("retries must be zero or a positive integer.")
    interpreter = interpreter or interpret_request
    validator_factory = validator_factory or BatfishValidator
    run_matrix = _build_run_matrix(mode, models or [])

    validator = None
    validator_initialization_attempted = False
    validator_initialization_error: str | None = None
    rows: list[dict] = []

    for run_mode, run_model in run_matrix:
        for case in cases:
            started = time.perf_counter()
            expected = case["expected"]
            expected_status = expected["status"]
            attempts = 0
            interpretation = None
            interpretation_error = ""

            for attempt in range(retries + 1):
                attempts += 1
                try:
                    interpretation = interpreter(
                        [{"role": "user", "content": case["intent"]}],
                        model=run_model if run_model != "N/A" else DEFAULT_MODEL,
                        mode=run_mode,
                    )
                    break
                except Exception as exc:  # Retry only exceptions, never semantic outcomes.
                    interpretation_error = f"{type(exc).__name__}: {exc}"
                    if attempt >= retries:
                        break

            returned_status = (
                interpretation.get("status", "unknown")
                if isinstance(interpretation, dict)
                else "error"
            )
            interpretation_ok = False
            mismatches: list[str] = []
            batfish_ok: bool | str = "N/A"
            generated_acl_lines = "[]"
            error = interpretation_error

            if isinstance(interpretation, dict):
                mismatches = _mismatches_for_result(interpretation, expected_status, expected)
                if expected_status == "ready":
                    if returned_status == "ready" and isinstance(interpretation.get("intent"), dict):
                        interpretation_ok = not mismatches
                    else:
                        interpretation_ok = False
                else:
                    # No candidate generation/validation is attempted for a
                    # non-ready expected case. Any non-ready exact status is a
                    # successful no-rules outcome.
                    interpretation_ok = returned_status == expected_status

                if expected_status == "ready" and returned_status == "ready" and isinstance(interpretation.get("intent"), dict):
                    try:
                        if not validator_initialization_attempted:
                            validator_initialization_attempted = True
                            try:
                                validator = validator_factory()
                            except Exception as exc:
                                validator_initialization_error = f"{type(exc).__name__}: {exc}"
                        if validator is None:
                            raise RuntimeError(
                                f"Batfish initialization failed: {validator_initialization_error or 'unknown error'}"
                            )

                        # Important: validate even if interpretation_ok is false.
                        # Candidate comes from the interpreter; reference comes
                        # independently from the frozen benchmark case.
                        validation = validator.validate(
                            interpretation["intent"],
                            expected_spec=_expected_spec_from_case(case),
                            original_request=case["intent"],
                        )
                        batfish_ok = bool(validation.get("passed"))
                        generated_acl_lines = _rule_change_lines(validation)
                        if not batfish_ok:
                            failed_checks = [name for name, passed in validation.get("checks", {}).items() if not passed]
                            error = "; ".join(f"Batfish check failed: {name}" for name in failed_checks) or "Batfish validation failed."
                    except Exception as exc:
                        batfish_ok = False
                        if error:
                            error += " | "
                        error += f"{type(exc).__name__}: {exc}"

                elif expected_status == "ready" and not error:
                    error = interpretation.get("question") or interpretation.get("reason") or "Expected a ready interpretation."

            elapsed_ms = (time.perf_counter() - started) * 1000.0
            if expected_status == "ready":
                success = bool(interpretation_ok and batfish_ok is True)
            else:
                success = bool(interpretation_ok)

            rows.append({
                "mode": run_mode,
                "model": run_model,
                "id": case.get("id", ""),
                "category": case.get("category", ""),
                "intent": case.get("intent", ""),
                "expected_status": expected_status,
                "returned_status": returned_status,
                # Preserve the complete structured response (including both
                # interpretations in hybrid mode) for later error analysis.
                "returned_result": (
                    json.dumps(interpretation, ensure_ascii=False, sort_keys=True)
                    if isinstance(interpretation, dict) else ""
                ),
                "hybrid_check_status": (
                    interpretation.get("hybrid_check", {}).get("status", "")
                    if isinstance(interpretation, dict) and isinstance(interpretation.get("hybrid_check"), dict)
                    else ""
                ),
                "interpretation_ok": interpretation_ok,
                "mismatched_fields": json.dumps(mismatches, ensure_ascii=False),
                "batfish_ok": batfish_ok,
                "success": success,
                "generated_acl_lines": generated_acl_lines,
                "error": error,
                "latency_ms": round(elapsed_ms, 2),
                "attempts": attempts,
                "retries_used": max(0, attempts - 1),
            })
            print(
                f"[{run_mode}/{run_model}] {case.get('id', '')}: "
                f"success={success} interpretation={interpretation_ok} batfish={batfish_ok}"
            )

    return rows


def _group_summary(rows: list[dict], key: str) -> list[tuple[str, int, int, float]]:
    groups: dict[str, list[dict]] = defaultdict(list)
    for row in rows:
        groups[str(row.get(key, ""))].append(row)
    summary = []
    for name in sorted(groups):
        members = groups[name]
        successes = sum(bool(row["success"]) for row in members)
        summary.append((name, successes, len(members), successes / len(members) if members else 0.0))
    return summary


def print_summary(rows: list[dict]) -> None:
    if not rows:
        print("No evaluation rows to summarize.")
        return
    successes = sum(bool(row["success"]) for row in rows)
    print("\n=== Overall ===")
    print(f"Success rate: {successes}/{len(rows)} = {successes / len(rows):.1%}")

    for key, title in (("category", "Per category"), ("mode", "Per mode"), ("model", "Per model")):
        print(f"\n=== {title} ===")
        for name, count, total, rate in _group_summary(rows, key):
            print(f"{name}: {count}/{total} = {rate:.1%}")

    hybrid_rows = [row for row in rows if row.get("mode") == "hybrid"]
    if hybrid_rows:
        states: dict[str, int] = defaultdict(int)
        for row in hybrid_rows:
            state = str(row.get("hybrid_check_status") or "not_recorded")
            states[state] += 1
        print("\n=== Hybrid cross-check states ===")
        for state in sorted(states):
            print(f"{state}: {states[state]}")


def write_results_csv(rows: list[dict], output_path: str | Path) -> Path:
    output = Path(output_path)
    output.parent.mkdir(parents=True, exist_ok=True)
    with output.open("w", newline="", encoding="utf-8-sig") as handle:
        writer = csv.DictWriter(handle, fieldnames=CSV_FIELDS, extrasaction="ignore")
        writer.writeheader()
        writer.writerows(rows)
    return output


def load_cases(path: str | Path) -> list[dict]:
    input_path = Path(path)
    with input_path.open("r", encoding="utf-8") as handle:
        cases = json.load(handle)
    if not isinstance(cases, list) or not cases:
        raise ValueError("The intents file must contain a non-empty JSON array.")
    for index, case in enumerate(cases, start=1):
        if not isinstance(case, dict) or not isinstance(case.get("expected"), dict):
            raise ValueError(f"Invalid case at index {index}: expected an object with an expected specification.")
        if case["expected"].get("status") not in {"ready", "clarification_required", "unsupported"}:
            raise ValueError(f"Invalid expected status in case {case.get('id', index)}.")
    return cases


def build_argument_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Evaluate firewall policy interpretation and Batfish validation.")
    parser.add_argument("--mode", choices=("llm", "regex", "hybrid", "all"), default="llm")
    parser.add_argument(
        "--model", action="append", dest="models", metavar="MODEL",
        help="Ollama model to evaluate; repeat for multiple models. Defaults to the configured model.",
    )
    parser.add_argument(
        "--intents", default=str(Path(__file__).parent / "data" / "test_intents.json"),
        help="Path to the frozen evaluation JSON file (default: data/test_intents.json).",
    )
    parser.add_argument("--retries", type=int, default=0, help="Additional retries after raised errors (default: 0).")
    parser.add_argument("--output", default="evaluation_results.csv", help="CSV output path (default: evaluation_results.csv).")
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_argument_parser()
    args = parser.parse_args(argv)
    if args.retries < 0:
        parser.error("--retries must be zero or a positive integer")

    try:
        cases = load_cases(args.intents)
        rows = run_evaluation(
            cases,
            mode=args.mode,
            models=args.models,
            retries=args.retries,
        )
        output = write_results_csv(rows, args.output)
        print_summary(rows)
        print(f"\nDetailed results written to: {output.resolve()}")
        return 0
    except Exception as exc:
        print(f"Evaluation could not be completed: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
