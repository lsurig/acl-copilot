"""Batfish validation against an independently supplied traffic specification."""

from __future__ import annotations

import difflib
import ipaddress
import re
import shutil
import tempfile
from pathlib import Path

import pandas as pd

from inventory import (
    BASE_SNAPSHOT_NAME, BASE_SNAPSHOT_PATH, BATFISH_NODE, POLICY_NODES, NETWORK_NAME, SEGMENTS
)
from acl_generator import (
    build_candidate_config, build_candidate_config_many, normalize_policy_endpoints,
)
from endpoint_utils import endpoint_label
from traffic_selector import normalize_traffic_selector, port_match_to_batfish


class BatfishValidator:
    def __init__(self, host="localhost"):
        from pybatfish.client.session import Session

        self.bf = Session(host=host)
        self.bf.set_network(NETWORK_NAME)
        self.bf.init_snapshot(
            str(BASE_SNAPSHOT_PATH),
            name=BASE_SNAPSHOT_NAME,
            overwrite=True,
        )

    @staticmethod
    def _format_candidate_configs(candidate_configs: dict[str, str]) -> str:
        """Render per-device candidate configs for display in Streamlit."""
        sections = []
        for node in POLICY_NODES:
            config = candidate_configs[node].rstrip()
            sections.append(f"! ==================== DEVICE: {node} ====================\n{config}")
        return "\n\n".join(sections) + "\n"

    @staticmethod
    def _build_config_diffs(candidate_configs: dict[str, str]) -> list[dict]:
        """Build baseline-to-candidate unified diffs for the policy devices.

        Candidate generation starts from the immutable baseline, so comparing
        these two complete config strings shows precisely what the validated
        candidate adds or removes without changing the generation workflow.
        """
        base_dir = Path(BASE_SNAPSHOT_PATH)
        changes = []
        for node in POLICY_NODES:
            baseline_path = base_dir / "configs" / f"{node}.cfg"
            if not baseline_path.exists():
                raise FileNotFoundError(f"Missing distribution baseline configuration: {baseline_path}")

            baseline = baseline_path.read_text(encoding="utf-8")
            candidate = candidate_configs.get(node, baseline)
            diff_lines = list(difflib.unified_diff(
                baseline.splitlines(),
                candidate.splitlines(),
                fromfile=f"{node} / baseline",
                tofile=f"{node} / validated candidate",
                lineterm="",
            ))
            if not diff_lines:
                continue

            added_lines = sum(
                line.startswith("+") and not line.startswith("+++")
                for line in diff_lines
            )
            removed_lines = sum(
                line.startswith("-") and not line.startswith("---")
                for line in diff_lines
            )
            changes.append({
                "node": node,
                "diff": "\n".join(diff_lines),
                "added_lines": added_lines,
                "removed_lines": removed_lines,
            })
        return changes

    @staticmethod
    def _build_device_candidates(
        intents,
        *,
        original_requests=None,
        clarification_answers_list=None,
        single: bool = False,
    ):
        """Generate policies on the designated policy-enforcement node from its immutable baseline."""
        # Use module-level imports so unit tests can patch the same generator
        # functions used by the validator and so candidate generation remains
        # consistent across single-policy and cumulative validation.
        base_dir = Path(BASE_SNAPSHOT_PATH)
        candidates: dict[str, str] = {}
        metadata_by_node: dict[str, dict] = {}
        for node in POLICY_NODES:
            config_path = base_dir / "configs" / f"{node}.cfg"
            if not config_path.exists():
                raise FileNotFoundError(f"Missing distribution baseline configuration: {config_path}")
            base_config = config_path.read_text(encoding="utf-8")
            if single:
                candidate, metadata = build_candidate_config(
                    base_config,
                    intents[0],
                    original_request=(original_requests[0] if original_requests else None),
                    clarification_answers=(clarification_answers_list[0] if clarification_answers_list else None),
                )
            else:
                candidate, metadata = build_candidate_config_many(
                    base_config,
                    intents,
                    original_requests=original_requests,
                    clarification_answers_list=clarification_answers_list,
                )
            candidates[node] = candidate
            metadata_by_node[node] = metadata

        first_node = POLICY_NODES[0]
        combined_metadata = dict(metadata_by_node[first_node])
        changes = []
        for node in POLICY_NODES:
            for change in metadata_by_node[node].get("rule_changes", []):
                changes.append({**change, "node": node})
        combined_metadata["rule_changes"] = changes
        combined_metadata["nodes"] = list(POLICY_NODES)
        return candidates, combined_metadata

    def _delete_candidate_snapshot(self, snapshot_name: str) -> None:
        """Delete temporary candidate snapshots after queries complete.

        The candidate configuration is retained only in Streamlit session state.
        Batfish snapshots are temporary analysis artifacts and are removed after
        validation so they do not become an accidental persistence mechanism.
        """
        delete_snapshot = getattr(self.bf, "delete_snapshot", None)
        if callable(delete_snapshot):
            try:
                delete_snapshot(snapshot_name)
            except Exception:
                # Validation results remain authoritative; cleanup failures are
                # non-fatal but should not mask the original validation outcome.
                pass

    @staticmethod
    def _combine_frames(direction_frames: list[tuple[str, pd.DataFrame]]) -> pd.DataFrame:
        """Combine query frames and label each row with its traffic direction."""
        labelled = []
        for direction, frame in direction_frames:
            copy = frame.copy()
            copy.insert(0, "policy_direction", direction)
            labelled.append(copy)
        if not labelled:
            return pd.DataFrame()
        return pd.concat(labelled, ignore_index=True)

    @staticmethod
    def _expected_intent(expected_spec: dict) -> dict:
        """Convert an evaluation-style expected spec or canonical intent to intent form.

        Accepted forms:
        - evaluation expected object: source/destination {type, address}
        - canonical policy: source_endpoint/destination_endpoint {type, address}

        Extra metadata is deliberately discarded and rebuilt from inventory.
        """
        if not isinstance(expected_spec, dict):
            raise ValueError("expected_spec must be a mapping.")

        expected_status = expected_spec.get("status")
        if expected_status not in (None, "ready"):
            raise ValueError("Only a ready expected_spec can be used for Batfish validation.")

        source = expected_spec.get("source_endpoint", expected_spec.get("source"))
        destination = expected_spec.get("destination_endpoint", expected_spec.get("destination"))
        if isinstance(source, dict) and isinstance(destination, dict):
            required_reference_fields = {"direction", "protocol", "source_port", "destination_port"}
            missing = sorted(required_reference_fields.difference(expected_spec))
            if missing:
                raise ValueError(
                    "expected_spec must explicitly include direction, protocol, source_port, "
                    f"and destination_port; missing: {', '.join(missing)}."
                )
            action = str(expected_spec.get("action", "block")).strip().lower()
            if action not in {"block", "allow"}:
                raise ValueError("expected_spec action must be block or allow.")
            return {
                "action": action,
                "source_endpoint": {
                    "type": source.get("type"),
                    "address": source.get("address"),
                },
                "destination_endpoint": {
                    "type": destination.get("type"),
                    "address": destination.get("address"),
                },
                "direction": expected_spec.get("direction", "one_way"),
                "protocol": expected_spec.get("protocol", "ip"),
                "source_port": expected_spec.get("source_port"),
                "destination_port": expected_spec.get("destination_port"),
            }

        # Backwards compatibility for callers that pass the old VLAN-based
        # structured intent as expected_spec.
        try:
            source_endpoint, destination_endpoint, direction = normalize_policy_endpoints(expected_spec)
            selector = normalize_traffic_selector(expected_spec)
        except (KeyError, TypeError, ValueError) as exc:
            raise ValueError(
                "expected_spec must contain source/destination endpoint objects "
                "or a supported legacy policy intent."
            ) from exc
        return {
            "action": str(expected_spec.get("action", "block")).strip().lower(),
            "source_endpoint": {
                "type": source_endpoint["type"],
                "address": source_endpoint["address"],
            },
            "destination_endpoint": {
                "type": destination_endpoint["type"],
                "address": destination_endpoint["address"],
            },
            "direction": direction,
            **selector,
        }

    @classmethod
    def _policy_from_spec(cls, expected_spec: dict) -> dict:
        """Resolve an independent expected specification using authoritative inventory."""
        expected_intent = cls._expected_intent(expected_spec)
        source, destination, direction = normalize_policy_endpoints(expected_intent)
        selector = normalize_traffic_selector(expected_intent)

        endpoint_pairs = [(source, destination)]
        if direction == "both_directions":
            endpoint_pairs.append((destination, source))

        directions = []
        for leg_source, leg_destination in endpoint_pairs:
            directions.append({
                "source_type": leg_source["type"],
                "source_address": leg_source["address"],
                "source_cidr": leg_source["match_cidr"],
                "source_label": endpoint_label(leg_source),
                "source_vlan": int(leg_source["segment_vlan"]),
                "destination_type": leg_destination["type"],
                "destination_address": leg_destination["address"],
                "destination_cidr": leg_destination["match_cidr"],
                "destination_label": endpoint_label(leg_destination),
                "destination_vlan": int(leg_destination["segment_vlan"]),
                "acl_name": leg_source["acl_name"],
                **selector,
                "node": BATFISH_NODE,
            })

        return {
            "action": str(expected_intent.get("action", "block")).strip().lower(),
            "source_endpoint": source,
            "destination_endpoint": destination,
            "direction": direction,
            "directions": directions,
            "is_bidirectional": direction == "both_directions",
            **selector,
        }

    @staticmethod
    def _selector_is_subset(inner: dict, outer: dict) -> bool:
        if outer["protocol"] != "ip" and inner["protocol"] != outer["protocol"]:
            return False
        for field in ("source_port", "destination_port"):
            outer_port = outer.get(field)
            inner_port = inner.get(field)
            if outer_port is None:
                continue
            if inner_port is None:
                return False
            if inner_port["start"] < outer_port["start"] or inner_port["end"] > outer_port["end"]:
                return False
        return True

    @classmethod
    def _leg_is_subset(cls, inner: dict, outer: dict) -> bool:
        if inner["acl_name"] != outer["acl_name"]:
            return False
        try:
            inner_source = ipaddress.ip_network(inner["source_cidr"], strict=False)
            outer_source = ipaddress.ip_network(outer["source_cidr"], strict=False)
            inner_destination = ipaddress.ip_network(inner["destination_cidr"], strict=False)
            outer_destination = ipaddress.ip_network(outer["destination_cidr"], strict=False)
        except (KeyError, TypeError, ValueError):
            return False
        return (
            inner_source.subnet_of(outer_source)
            and inner_destination.subnet_of(outer_destination)
            and cls._selector_is_subset(inner, outer)
        )

    @classmethod
    def _strict_leg_subset(cls, inner: dict, outer: dict) -> bool:
        return cls._leg_is_subset(inner, outer) and not cls._leg_is_subset(outer, inner)

    @classmethod
    def _more_specific_opposite_action_legs(
        cls,
        policy: dict,
        all_policies: list[dict],
    ) -> dict[str, list[dict]]:
        """Find narrower opposite-action policies that intentionally override this policy."""
        overrides: dict[str, list[dict]] = {}
        for outer_leg in policy["directions"]:
            matching = []
            for other in all_policies:
                if other.get("action") == policy.get("action"):
                    continue
                for inner_leg in other["directions"]:
                    if cls._strict_leg_subset(inner_leg, outer_leg):
                        matching.append(inner_leg)
            overrides[outer_leg["acl_name"]] = matching
        return overrides

    @classmethod
    def _flows_match_any_leg(cls, frame: pd.DataFrame, legs: list[dict]) -> bool:
        """Every returned representative flow must belong to a narrower exception."""
        if frame.empty:
            return True
        if not legs or "Flow" not in frame.columns:
            return False
        return bool(frame["Flow"].apply(lambda flow: any(cls._flow_matches_leg(flow, leg) for leg in legs)).all())

    @staticmethod
    def _headers_for_leg(leg: dict, HeaderConstraints):
        header_fields = {
            "srcIps": leg["source_cidr"],
            "dstIps": leg["destination_cidr"],
        }
        # IP means every IP protocol, so ipProtocols is intentionally omitted.
        if leg["protocol"] != "ip":
            header_fields["ipProtocols"] = [leg["protocol"].upper()]
        if leg["source_port"] is not None:
            header_fields["srcPorts"] = port_match_to_batfish(leg["source_port"])
        if leg["destination_port"] is not None:
            header_fields["dstPorts"] = port_match_to_batfish(leg["destination_port"])
        return HeaderConstraints(**header_fields)

    def _search_filter_differences(
        self,
        candidate_name: str,
        filter_spec: str,
        *,
        headers=None,
        invert: bool = False,
        node: str | None = None,
    ):
        """Compare selected ACLs with baseline inside/outside a header space.

        ``filter_spec`` may name one ACL or a comma-separated set of ACLs. If
        ``headers`` is omitted, Batfish searches all traffic through those ACLs.
        """
        query = {
            "nodes": node or BATFISH_NODE,
            "filters": filter_spec,
        }
        if headers is not None:
            query["headers"] = headers
        if invert:
            query["invertSearch"] = True
        return self.bf.q.searchFilters(**query).answer(
            snapshot=candidate_name,
            reference_snapshot=BASE_SNAPSHOT_NAME,
        ).frame()

    def _collateral_differences(self, candidate_name: str, expected_policy: dict, HeaderConstraints):
        """Search the policy-enforcement node for changes outside expected traffic."""
        expected_by_acl: dict[str, list[dict]] = {}
        for leg in expected_policy["directions"]:
            expected_by_acl.setdefault(leg["acl_name"], []).append(leg)

        frames = []
        expected_acl_names = set(expected_by_acl)
        unrelated_acl_names = sorted(
            segment.acl_name
            for segment in SEGMENTS.values()
            if segment.acl_name not in expected_acl_names
        )
        for node in POLICY_NODES:
            for acl_name, legs in expected_by_acl.items():
                for leg in legs:
                    headers = self._headers_for_leg(leg, HeaderConstraints)
                    frame = self._search_filter_differences(
                        candidate_name,
                        acl_name,
                        headers=headers,
                        invert=True,
                        node=node,
                    )
                    label = (
                        f"{node}/{acl_name}: outside expected "
                        f"{leg['source_label']} -> {leg['destination_label']} selector"
                    )
                    frames.append((label, frame))

            if unrelated_acl_names:
                filter_spec = ",".join(unrelated_acl_names)
                frame = self._search_filter_differences(
                    candidate_name,
                    filter_spec,
                    node=node,
                )
                frames.append((f"{node}/other configured ACLs ({filter_spec})", frame))

        return frames

    def _reachability_differences(self, candidate_name: str, headers, invert: bool):
        """Optional network-wide reachability comparison between candidate and baseline."""
        return self.bf.q.differentialReachability(
            headers=headers,
            invertSearch=invert,
        ).answer(
            snapshot=candidate_name,
            reference_snapshot=BASE_SNAPSHOT_NAME,
        ).frame()

    @staticmethod
    def _flow_fields(value) -> dict | None:
        """Extract the packet-header fields from a pybatfish Flow or rendered Flow.

        Pybatfish currently returns a Flow data-model object in the ``Flow``
        dataframe column. The string parser is retained for test doubles and
        older answer serializers. Unknown representations fail closed.
        """
        if value is None:
            return None
        if isinstance(value, dict):
            aliases = {
                "src_ip": ("srcIp", "srcIP", "src_ip"),
                "dst_ip": ("dstIp", "dstIP", "dst_ip"),
                "src_port": ("srcPort", "src_port"),
                "dst_port": ("dstPort", "dst_port"),
                "protocol": ("ipProtocol", "protocol"),
            }
            result = {}
            for target, names in aliases.items():
                for name in names:
                    if name in value:
                        result[target] = value[name]
                        break
            return result if {"src_ip", "dst_ip", "protocol"}.issubset(result) else None

        aliases = {
            "src_ip": ("srcIp", "srcIP", "src_ip"),
            "dst_ip": ("dstIp", "dstIP", "dst_ip"),
            "src_port": ("srcPort", "src_port"),
            "dst_port": ("dstPort", "dst_port"),
            "protocol": ("ipProtocol", "protocol"),
        }
        result = {}
        for target, names in aliases.items():
            for name in names:
                if hasattr(value, name):
                    result[target] = getattr(value, name)
                    break
        if {"src_ip", "dst_ip", "protocol"}.issubset(result):
            return result

        # Example Batfish rendering: start=node [10.0.0.1:49152->10.0.0.2:443 TCP]
        text = str(value)
        match = re.search(
            r"\[(?P<src>(?:\d{1,3}\.){3}\d{1,3})(?::(?P<src_port>\d+))?"
            r"->(?P<dst>(?:\d{1,3}\.){3}\d{1,3})(?::(?P<dst_port>\d+))?\s+"
            r"(?P<protocol>[A-Za-z0-9_]+)\]",
            text,
        )
        if not match:
            return None
        return {
            "src_ip": match.group("src"),
            "dst_ip": match.group("dst"),
            "src_port": int(match.group("src_port")) if match.group("src_port") else None,
            "dst_port": int(match.group("dst_port")) if match.group("dst_port") else None,
            "protocol": match.group("protocol"),
        }

    @staticmethod
    def _port_matches(actual, expected: dict | None) -> bool:
        if expected is None:
            return True
        if actual is None:
            return False
        return int(expected["start"]) <= int(actual) <= int(expected["end"])

    @classmethod
    def _flow_matches_leg(cls, flow_value, leg: dict) -> bool:
        """Whether one changed flow is inside a particular expected policy leg."""
        fields = cls._flow_fields(flow_value)
        if fields is None:
            return False
        try:
            src_ip = ipaddress.ip_address(str(fields["src_ip"]))
            dst_ip = ipaddress.ip_address(str(fields["dst_ip"]))
            src_network = ipaddress.ip_network(leg["source_cidr"], strict=False)
            dst_network = ipaddress.ip_network(leg["destination_cidr"], strict=False)
        except (KeyError, TypeError, ValueError):
            return False
        if src_ip not in src_network or dst_ip not in dst_network:
            return False

        actual_protocol = str(fields.get("protocol", "")).upper()
        expected_protocol = str(leg["protocol"]).upper()
        if expected_protocol != "IP" and actual_protocol != expected_protocol:
            return False
        if not cls._port_matches(fields.get("src_port"), leg.get("source_port")):
            return False
        if not cls._port_matches(fields.get("dst_port"), leg.get("destination_port")):
            return False
        return True

    def _collateral_differences_many(self, candidate_name: str, expected_policies: list[dict], HeaderConstraints):
        """Find changes outside the union of expected policies on the enforcement node."""
        expected_by_acl: dict[str, list[dict]] = {}
        for policy in expected_policies:
            for leg in policy["directions"]:
                expected_by_acl.setdefault(leg["acl_name"], []).append(leg)

        frames = []
        for node in POLICY_NODES:
            for segment in SEGMENTS.values():
                acl_name = segment.acl_name
                legs = expected_by_acl.get(acl_name, [])
                if legs:
                    headers = self._headers_for_leg(legs[0], HeaderConstraints)
                    frame = self._search_filter_differences(
                        candidate_name, acl_name, headers=headers,
                        invert=True, node=node,
                    )
                    if not frame.empty and "Flow" in frame.columns:
                        expected_mask = frame["Flow"].apply(
                            lambda flow: any(self._flow_matches_leg(flow, leg) for leg in legs)
                        )
                        collateral = frame.loc[~expected_mask].copy()
                    else:
                        collateral = frame.copy()
                else:
                    collateral = self._search_filter_differences(
                        candidate_name, acl_name, node=node
                    )
                frames.append((f"{node}/{acl_name}: outside all expected session policies", collateral))
        return frames

    def validate_policies(
        self,
        intents: list[dict],
        *,
        expected_specs: list[dict] | None = None,
        check_reachability: bool = False,
        original_requests: list[str | None] | None = None,
        clarification_answers_list: list[list[str] | None] | None = None,
    ) -> dict:
        """Validate a cumulative set of policies in one candidate snapshot.

        The candidate is rebuilt from the baseline plus all supplied intents.
        Every expected policy is checked in that same snapshot. For a single
        policy this delegates to ``validate`` to preserve the established
        single-policy reporting shape and test coverage.
        """
        if not isinstance(intents, list) or not intents:
            raise ValueError("At least one session policy is required.")
        count = len(intents)
        expected_specs = expected_specs if expected_specs is not None else intents
        original_requests = original_requests or [None] * count
        clarification_answers_list = clarification_answers_list or [None] * count
        if len(expected_specs) != count:
            raise ValueError("intents and expected_specs must have equal lengths.")
        if len(original_requests) != count or len(clarification_answers_list) != count:
            raise ValueError("Policy intents, original requests and clarification answers must have equal lengths.")
        if count == 1:
            return self.validate(
                intents[0],
                expected_spec=expected_specs[0],
                check_reachability=check_reachability,
                original_request=original_requests[0],
                clarification_answers=clarification_answers_list[0],
            )

        from pybatfish.datamodel import HeaderConstraints

        base_dir = Path(BASE_SNAPSHOT_PATH)
        candidate_configs, build_metadata = self._build_device_candidates(
            intents,
            original_requests=original_requests,
            clarification_answers_list=clarification_answers_list,
        )
        candidate_config = self._format_candidate_configs(candidate_configs)
        expected_policies = [self._policy_from_spec(spec) for spec in expected_specs]

        temp_dir = Path(tempfile.mkdtemp(prefix="batfish_session_candidate_"))
        candidate_name = "candidate_session_" + next(tempfile._get_candidate_names())
        try:
            shutil.copytree(base_dir, temp_dir, dirs_exist_ok=True)
            for node, device_config in candidate_configs.items():
                (temp_dir / "configs" / f"{node}.cfg").write_text(device_config, encoding="utf-8")
            self.bf.init_snapshot(str(temp_dir), name=candidate_name, overwrite=True)

            leg_results = []
            node_direction_results = []
            permitted_frames = []
            denied_frames = []
            reachability_frames = []
            reachability_collateral_frames = []

            for policy_index, expected_policy in enumerate(expected_policies, start=1):
                for leg in expected_policy["directions"]:
                    headers = self._headers_for_leg(leg, HeaderConstraints)
                    direction_label = f"{leg['source_label']} -> {leg['destination_label']}"
                    action = expected_policy["action"]
                    exceptions = self._more_specific_opposite_action_legs(
                        expected_policy, expected_policies
                    ).get(leg["acl_name"], [])
                    peer_results = []
                    for node in POLICY_NODES:
                        permitted = self.bf.q.searchFilters(
                            nodes=node, filters=leg["acl_name"],
                            headers=headers, action="permit",
                        ).answer(snapshot=candidate_name).frame()
                        denied = self.bf.q.searchFilters(
                            nodes=node, filters=leg["acl_name"],
                            headers=headers, action="deny",
                        ).answer(snapshot=candidate_name).frame()
                        if action == "block":
                            permitted_ok = self._flows_match_any_leg(permitted, exceptions)
                            denied_ok = not denied.empty
                            action_checks = {
                                "target_traffic_not_permitted": permitted_ok,
                                "target_traffic_denied": denied_ok,
                            }
                        else:
                            permitted_ok = not permitted.empty
                            denied_ok = self._flows_match_any_leg(denied, exceptions)
                            action_checks = {
                                "target_traffic_permitted": permitted_ok,
                                "target_traffic_not_denied": denied_ok,
                            }
                        node_result = {
                            "policy_id": policy_index,
                            "node": node,
                            "action": action,
                            "direction": direction_label,
                            "acl_name": leg["acl_name"],
                            **action_checks,
                        }
                        peer_results.append(node_result)
                        node_direction_results.append(node_result)
                        permitted_frames.append((f"Policy {policy_index} {node}: {direction_label}", permitted))
                        denied_frames.append((f"Policy {policy_index} {node}: {direction_label}", denied))

                    # Preserve the public, logical-direction result shape while
                    # retaining per-node details for diagnosing asymmetric peers.
                    aggregate = {
                        "policy_id": policy_index,
                        "action": action,
                        "direction": direction_label,
                        "acl_name": leg["acl_name"],
                        "nodes": list(POLICY_NODES),
                        "node_results": peer_results,
                    }
                    for check_name in peer_results[0]:
                        if check_name.startswith("target_traffic_"):
                            aggregate[check_name] = all(item[check_name] for item in peer_results)
                    leg_results.append(aggregate)

                    if check_reachability:
                        target_diff = self._reachability_differences(candidate_name, headers, invert=False)
                        outside_diff = self._reachability_differences(candidate_name, headers, invert=True)
                        reachability_frames.append((direction_label, target_diff))
                        reachability_collateral_frames.append((direction_label, outside_diff))
                        aggregate["end_to_end_target_changed"] = not target_diff.empty
                        aggregate["end_to_end_no_collateral_change"] = outside_diff.empty

            collateral_frames = self._collateral_differences_many(
                candidate_name, expected_policies, HeaderConstraints
            )
            no_collateral_change = all(frame.empty for _, frame in collateral_frames)
            for item in leg_results:
                item["no_collateral_change"] = no_collateral_change
            for item in node_direction_results:
                item["no_collateral_change"] = no_collateral_change

            checks = {"no_collateral_change": no_collateral_change}
            block_legs = [item for item in leg_results if item["action"] == "block"]
            allow_legs = [item for item in leg_results if item["action"] == "allow"]
            if block_legs and not allow_legs:
                checks["all_session_policies_not_permitted"] = all(
                    item["target_traffic_not_permitted"] for item in block_legs
                )
                checks["all_session_policies_denied"] = all(
                    item["target_traffic_denied"] for item in block_legs
                )
            else:
                if block_legs:
                    checks["all_block_policies_not_permitted_outside_allow_exceptions"] = all(
                        item["target_traffic_not_permitted"] for item in block_legs
                    )
                    checks["all_block_policies_denied"] = all(
                        item["target_traffic_denied"] for item in block_legs
                    )
                if allow_legs:
                    checks["all_allow_policies_permitted"] = all(
                        item["target_traffic_permitted"] for item in allow_legs
                    )
                    checks["all_allow_policies_not_denied_outside_block_exceptions"] = all(
                        item["target_traffic_not_denied"] for item in allow_legs
                    )
            if check_reachability:
                checks["end_to_end_target_reachability_changed"] = all(
                    item.get("end_to_end_target_changed", False) for item in leg_results
                )
                checks["end_to_end_no_collateral_reachability_change"] = all(
                    item.get("end_to_end_no_collateral_change", False) for item in leg_results
                )

            return {
                "passed": all(checks.values()),
                "checks": checks,
                "direction_results": leg_results,
                "node_direction_results": node_direction_results,
                "policies": build_metadata["policies"],
                "expected_policies": expected_policies,
                "rule_changes": build_metadata["rule_changes"],
                "candidate_config": candidate_config,
                "candidate_configs": candidate_configs,
                "config_diffs": self._build_config_diffs(candidate_configs),
                "permitted_examples": self._combine_frames(permitted_frames),
                "denied_examples": self._combine_frames(denied_frames),
                "collateral_examples": self._combine_frames(collateral_frames),
                "reachability_examples": self._combine_frames(reachability_frames),
                "reachability_collateral_examples": self._combine_frames(reachability_collateral_frames),
                "reachability": {
                    "enabled": bool(check_reachability),
                    "status": "completed" if check_reachability else "skipped",
                    "reason": None if check_reachability else (
                        "Disabled by default: access switches and endpoint devices are not yet in the "
                        "implemented snapshot, so end-to-end host reachability remains experimental."
                    ),
                },
                "candidate_snapshot": candidate_name,
                "policy_count": count,
                "policy_summary": f"Validated {count} accumulated allow/block session policies in one candidate snapshot.",
            }
        finally:
            self._delete_candidate_snapshot(candidate_name)
            shutil.rmtree(temp_dir, ignore_errors=True)

    def validate(
        self,
        intent: dict,
        expected_spec: dict | None = None,
        *,
        check_reachability: bool = False,
        original_request: str | None = None,
        clarification_answers: list[str] | None = None,
    ) -> dict:
        """Validate candidate ACLs against an independent expected traffic specification.

        ``intent`` determines the candidate configuration. ``expected_spec`` determines
        which traffic must be denied and which traffic must remain unchanged. In the
        interactive app, the user confirms the displayed intent by clicking Validate.
        In evaluation, expected_spec must come from the frozen test case, not the LLM.

        Differential reachability is optional because the current PoC snapshot models
        one router with connected SVIs but no explicit endpoint/device Layer-1 links.
        """
        from pybatfish.datamodel import HeaderConstraints

        base_dir = Path(BASE_SNAPSHOT_PATH)

        # The candidate is generated on dist-sw01, the sole SVI gateway and
        # policy-enforcement node in this simplified gateway design.
        candidate_configs, candidate_policy = self._build_device_candidates(
            [intent],
            original_requests=[original_request],
            clarification_answers_list=[clarification_answers],
            single=True,
        )
        candidate_config = self._format_candidate_configs(candidate_configs)

        # The expected policy is separately normalized from the supplied reference.
        # Backwards compatibility: callers that omit it validate against the intent.
        reference_spec = expected_spec if expected_spec is not None else intent
        expected_policy = self._policy_from_spec(reference_spec)

        temp_dir = Path(tempfile.mkdtemp(prefix="batfish_candidate_"))
        candidate_name = "candidate_" + next(tempfile._get_candidate_names())
        try:
            shutil.copytree(base_dir, temp_dir, dirs_exist_ok=True)
            for node, device_config in candidate_configs.items():
                (temp_dir / "configs" / f"{node}.cfg").write_text(
                    device_config, encoding="utf-8"
                )

            self.bf.init_snapshot(
                str(temp_dir),
                name=candidate_name,
                overwrite=True,
            )

            leg_results = []
            node_direction_results = []
            permitted_frames = []
            denied_frames = []
            collateral_frames = []
            reachability_frames = []
            reachability_collateral_frames = []

            # Every expected traffic leg is queried on the policy-enforcement node
            # within the same candidate snapshot.
            for leg in expected_policy["directions"]:
                headers = self._headers_for_leg(leg, HeaderConstraints)
                direction_label = f"{leg['source_label']} -> {leg['destination_label']}"
                peer_results = []
                for node in POLICY_NODES:
                    permitted = self.bf.q.searchFilters(
                        nodes=node,
                        filters=leg["acl_name"],
                        headers=headers,
                        action="permit",
                    ).answer(snapshot=candidate_name).frame()
                    denied = self.bf.q.searchFilters(
                        nodes=node,
                        filters=leg["acl_name"],
                        headers=headers,
                        action="deny",
                    ).answer(snapshot=candidate_name).frame()

                    if expected_policy["action"] == "block":
                        permitted_ok = permitted.empty
                        denied_ok = not denied.empty
                        action_checks = {
                            "target_traffic_not_permitted": permitted_ok,
                            "target_traffic_denied": denied_ok,
                        }
                    else:
                        permitted_ok = not permitted.empty
                        denied_ok = denied.empty
                        action_checks = {
                            "target_traffic_permitted": permitted_ok,
                            "target_traffic_not_denied": denied_ok,
                        }
                    node_result = {
                        "node": node,
                        "action": expected_policy["action"],
                        "direction": direction_label,
                        "acl_name": leg["acl_name"],
                        **action_checks,
                    }
                    peer_results.append(node_result)
                    node_direction_results.append(node_result)
                    permitted_frames.append((f"{node}: {direction_label}", permitted))
                    denied_frames.append((f"{node}: {direction_label}", denied))

                aggregate = {
                    "action": expected_policy["action"],
                    "direction": direction_label,
                    "acl_name": leg["acl_name"],
                    "nodes": list(POLICY_NODES),
                    "node_results": peer_results,
                }
                for check_name in peer_results[0]:
                    if check_name.startswith("target_traffic_"):
                        aggregate[check_name] = all(item[check_name] for item in peer_results)
                leg_results.append(aggregate)

                if check_reachability:
                    target_diff = self._reachability_differences(
                        candidate_name, headers, invert=False
                    )
                    outside_diff = self._reachability_differences(
                        candidate_name, headers, invert=True
                    )
                    reachability_frames.append((direction_label, target_diff))
                    reachability_collateral_frames.append((direction_label, outside_diff))
                    aggregate["end_to_end_target_changed"] = not target_diff.empty
                    aggregate["end_to_end_no_collateral_change"] = outside_diff.empty

            collateral_frames = self._collateral_differences(
                candidate_name, expected_policy, HeaderConstraints
            )
            no_collateral_change = all(frame.empty for _, frame in collateral_frames)
            for item in leg_results:
                item["no_collateral_change"] = no_collateral_change
            for item in node_direction_results:
                item["no_collateral_change"] = no_collateral_change

            if expected_policy["action"] == "block":
                if len(expected_policy["directions"]) == 1:
                    checks = {
                        "target_traffic_not_permitted": leg_results[0]["target_traffic_not_permitted"],
                        "target_traffic_denied": leg_results[0]["target_traffic_denied"],
                        "no_collateral_change": leg_results[0]["no_collateral_change"],
                    }
                else:
                    checks = {
                        "all_directions_not_permitted": all(item["target_traffic_not_permitted"] for item in leg_results),
                        "all_directions_denied": all(item["target_traffic_denied"] for item in leg_results),
                        "no_collateral_change": all(item["no_collateral_change"] for item in leg_results),
                    }
            else:
                if len(expected_policy["directions"]) == 1:
                    checks = {
                        "target_traffic_permitted": leg_results[0]["target_traffic_permitted"],
                        "target_traffic_not_denied": leg_results[0]["target_traffic_not_denied"],
                        "no_collateral_change": leg_results[0]["no_collateral_change"],
                    }
                else:
                    checks = {
                        "all_directions_permitted": all(item["target_traffic_permitted"] for item in leg_results),
                        "all_directions_not_denied": all(item["target_traffic_not_denied"] for item in leg_results),
                        "no_collateral_change": all(item["no_collateral_change"] for item in leg_results),
                    }

            if check_reachability:
                checks["end_to_end_target_reachability_changed"] = all(
                    item.get("end_to_end_target_changed", False) for item in leg_results
                )
                checks["end_to_end_no_collateral_reachability_change"] = all(
                    item.get("end_to_end_no_collateral_change", False) for item in leg_results
                )

            directions_text = " and ".join(
                f"{item['source_label']} ({item['source_cidr']}) to "
                f"{item['destination_label']} ({item['destination_cidr']})"
                for item in expected_policy["directions"]
            )
            selector_parts = [expected_policy["protocol"].upper()]
            for field_name, label in (("source_port", "source port"), ("destination_port", "destination port")):
                port = expected_policy[field_name]
                if port is not None:
                    value = str(port["start"]) if port["operator"] == "eq" else f"{port['start']}-{port['end']}"
                    selector_parts.append(f"{label} {value}")
            selector_text = ", ".join(selector_parts)
            if expected_policy["action"] == "allow":
                policy_verb = "Allow both directions: " if expected_policy["is_bidirectional"] else "Allow "
            else:
                policy_verb = "Block both directions: " if expected_policy["is_bidirectional"] else "Block "

            reachability_status = {
                "enabled": bool(check_reachability),
                "status": "completed" if check_reachability else "skipped",
                "reason": None if check_reachability else (
                    "Disabled by default: access switches and endpoint devices are not yet in the "
                    "implemented snapshot. Enable after validating the full network model."
                ),
            }

            return {
                "passed": all(checks.values()),
                "checks": checks,
                "direction_results": leg_results,
                "node_direction_results": node_direction_results,
                "policy": candidate_policy,
                "expected_policy": expected_policy,
                "candidate_config": candidate_config,
                "candidate_configs": candidate_configs,
                "config_diffs": self._build_config_diffs(candidate_configs),
                "permitted_examples": self._combine_frames(permitted_frames),
                "denied_examples": self._combine_frames(denied_frames),
                "collateral_examples": self._combine_frames(collateral_frames),
                "reachability_examples": self._combine_frames(reachability_frames),
                "reachability_collateral_examples": self._combine_frames(reachability_collateral_frames),
                "reachability": reachability_status,
                "candidate_snapshot": candidate_name,
                "policy_summary": policy_verb + directions_text + f" ({selector_text})",
            }
        finally:
            self._delete_candidate_snapshot(candidate_name)
            shutil.rmtree(temp_dir, ignore_errors=True)
