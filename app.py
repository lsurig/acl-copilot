import os
import streamlit as st

from llm import interpret_request, resolve_clarification, DEFAULT_MODEL
from batfish_validator import BatfishValidator
from policy_session import (
    find_duplicate_policy,
    make_policy_record,
    policy_record_label,
    remove_policy_record,
)
from topology import show_topology
from traffic_selector import RequestSelectorValidationError

# Default: hybrid (LLM primary; regex only detects disagreement).
# APP_MODE overrides it; "regex" runs without an Ollama server.
APP_INTERPRETATION_MODE = os.getenv("APP_MODE", "hybrid").strip().lower()
if APP_INTERPRETATION_MODE not in {"llm", "regex", "hybrid"}:
    APP_INTERPRETATION_MODE = "hybrid"
_MODE_CAPTIONS = {
    "hybrid": "Interpretation mode: hybrid (LLM primary; regex used only to detect disagreement).",
    "llm": "Interpretation mode: LLM only.",
    "regex": (
        "Interpretation mode: deterministic regex (no LLM server). "
        "Batfish validation is live. Run locally with Ollama for the LLM and hybrid modes."
    ),
}

st.set_page_config(page_title="ACL Copilot", page_icon="🛡️", layout="wide")
st.title("🛡️ ACL Copilot")
st.caption("Natural-language policy → structured intent → candidate Arista EOS ACL → Batfish validation")

with st.sidebar:
    st.header("Configuration")
    if APP_INTERPRETATION_MODE == "regex":
        model = DEFAULT_MODEL
    else:
        # DEFAULT_MODEL already honours the OLLAMA_MODEL environment variable (llm.py).
        model = st.text_input("Ollama model", value=DEFAULT_MODEL)
    batfish_host = st.text_input("Batfish host", value=os.getenv("BATFISH_HOST", "localhost"))
    st.info(
        "Current implementation: allow or block IPv4 traffic between two endpoints. Each "
        "endpoint can be one host or one configured subnet/VLAN (Finance, Marketing, "
        "Sales, IT, or Servers). Supports IP, TCP, UDP, and ICMP; TCP/UDP may include "
        "one source-port and/or destination-port value or range. One-way and "
        "bidirectional policies are supported across different VLANs. Same-VLAN, "
        "IPv6, Internet, and DMZ policies are not yet supported. "
        "More-specific host/protocol/port rules can override broader opposite-action rules."
    )
    st.caption(_MODE_CAPTIONS[APP_INTERPRETATION_MODE])
    if os.getenv("HOSTED_NOTE"):
        st.warning(os.environ["HOSTED_NOTE"])
    check_reachability = st.checkbox(
        "Run experimental differential reachability check",
        value=False,
        help=(
            "Optional end-to-end comparison. Disabled by default because the current "
            "four-switch topology does not yet model explicit endpoint/device Layer-1 links."
        ),
    )

show_topology()

# Keep the clarification exchange in Streamlit session state. A new request resets it.
if "conversation" not in st.session_state:
    st.session_state.conversation = []
if "original_request" not in st.session_state:
    st.session_state.original_request = ""
if "interpretation" not in st.session_state:
    st.session_state.interpretation = None
if "clarification_question" not in st.session_state:
    st.session_state.clarification_question = ""
if "session_policies" not in st.session_state:
    st.session_state.session_policies = []
if "next_session_policy_id" not in st.session_state:
    st.session_state.next_session_policy_id = 1
if "session_candidate_config" not in st.session_state:
    st.session_state.session_candidate_config = None
if "session_validation_result" not in st.session_state:
    st.session_state.session_validation_result = None

# Submit the request text and button together. Streamlit forms avoid a separate
# widget update immediately before the button event, which can feel like a
# double-click when interpreting a newly edited request.
with st.form("request_form"):
    intent_text = st.text_area(
        "Describe the firewall change",
        value="Block traffic from Marketing to the server subnet",
        height=100,
        key="request_input",
    )
    interpret_submitted = st.form_submit_button("Interpret request", type="primary")

if interpret_submitted:
    if not intent_text.strip():
        st.warning("Enter a firewall request first.")
    else:
        st.session_state.original_request = intent_text.strip()
        st.session_state.conversation = [
            {"role": "user", "content": st.session_state.original_request}
        ]
        st.session_state.interpretation = None
        st.session_state.clarification_question = ""
        try:
            with st.spinner(f"Interpreting request ({APP_INTERPRETATION_MODE} mode)..."):
                result = interpret_request(
                    st.session_state.conversation,
                    model=model,
                    mode=APP_INTERPRETATION_MODE,
                )
            st.session_state.interpretation = result
            if result["status"] == "clarification_required":
                st.session_state.clarification_question = result["question"]
                st.session_state.conversation.append({
                    "role": "assistant",
                    "content": __import__("json").dumps(result),
                })
        except Exception as exc:
            st.error(f"Could not interpret the request: {exc}")
            st.exception(exc)

# Show the outcome of the hybrid cross-check distinctly from the policy status.
def render_hybrid_diagnostics(result):
    check = result.get("hybrid_check", {}) if isinstance(result, dict) else {}
    check_status = check.get("status")
    if check_status == "both_agree":
        st.caption("Hybrid cross-check: LLM and regex agree on the policy semantics.")
    elif check_status == "guarded_clarification":
        st.info("A request-completeness check requires clarification; no endpoint or direction has been inferred.")
    elif check_status == "disagreement":
        st.warning("The LLM and regex both produced policies, but their interpretations differ.")
    elif check_status == "llm_only":
        st.warning("Only the LLM produced a complete interpretation. Explicit confirmation is required before proceeding.")
    elif check_status == "regex_only":
        st.warning("Only the regex baseline produced a complete interpretation. Explicit confirmation is required before proceeding.")
    elif check_status == "neither_interprets":
        st.warning("Neither interpreter produced a complete policy. Please clarify or rephrase the request.")


def render_interpretation_comparison(result):
    if not result.get("interpretations"):
        return
    st.subheader("Compare interpretations")
    mismatched_fields = result.get("mismatched_fields", [])
    if mismatched_fields:
        st.caption("Semantic fields that differ: " + ", ".join(mismatched_fields))
    left, right = st.columns(2)
    for column, key, heading in (
        (left, "llm", "LLM interpretation"),
        (right, "regex", "Regex baseline"),
    ):
        with column:
            st.write(f"**{heading}**")
            interpretation = result["interpretations"].get(key, {})
            st.write(f"Status: **{interpretation.get('status', 'unavailable')}**")
            if interpretation.get("status") == "ready":
                st.json(interpretation.get("intent", {}))
            elif interpretation.get("status") == "clarification_required":
                st.write(interpretation.get("question", ""))
            else:
                st.write(interpretation.get("reason", "No interpretation available."))


# Ask the user when the LLM or hybrid cross-check requires clarification.
current = st.session_state.interpretation
if current:
    render_hybrid_diagnostics(current)
if current and current["status"] == "clarification_required":
    st.info("I need one clarification before I can generate a policy.")
    st.write(current.get("question", "Please provide the missing policy information."))
    render_interpretation_comparison(current)
    hybrid_status = current.get("hybrid_check", {}).get("status")
    if current.get("interpretations") and hybrid_status in {"disagreement", "llm_only", "regex_only"}:
        st.caption("To continue, enter 'LLM' or 'regex' below to select the interpretation you intended.")
    elif hybrid_status == "neither_interprets":
        st.caption("No interpretation is ready to select. Clarify the request or submit a clearer request.")
    with st.form("clarification_form"):
        answer = st.text_input("Your answer")
        submitted = st.form_submit_button("Submit clarification")
    if submitted:
        if not answer.strip():
            st.warning("Please provide an answer.")
        else:
            previous_result = st.session_state.interpretation
            st.session_state.conversation.append({"role": "user", "content": answer.strip()})
            try:
                with st.spinner("Resolving clarification..."):
                    # Clarification answers fill the exact missing field. Do not
                    # ask the LLM to reinterpret the whole conversation, because
                    # a small model may replace Marketing with another VLAN.
                    result = resolve_clarification(
                        original_request=st.session_state.original_request,
                        previous_result=previous_result,
                        answer=answer.strip(),
                    )
                st.session_state.interpretation = result
                if result["status"] == "clarification_required":
                    st.session_state.conversation.append({
                        "role": "assistant",
                        "content": __import__("json").dumps(result),
                    })
                    st.session_state.clarification_question = result["question"]
                else:
                    st.session_state.clarification_question = ""
                st.rerun()
            except Exception as exc:
                st.error(f"Could not process the clarification: {exc}")
                st.exception(exc)

elif current and current["status"] == "unsupported":
    st.warning("This request is outside the currently implemented policy scope.")
    st.write(current.get("reason", "Neither interpreter could resolve the request."))
    render_interpretation_comparison(current)

elif current and current["status"] == "ready":
    parsed = current["intent"]
    st.success("The request is sufficiently clear and matches the supported policy scope.")
    st.write("**Structured intent**")
    st.json(parsed)

    if st.button("Add policy and validate complete session", type="primary"):
        try:
            clarification_answers = [
                str(message.get("content", ""))
                for message in st.session_state.conversation
                if message.get("role") == "user"
                and str(message.get("content", "")).strip() != st.session_state.original_request
            ]
            duplicate = find_duplicate_policy(st.session_state.session_policies, parsed)
            if duplicate is not None:
                st.warning(
                    f"This policy is already present in the session as policy #{duplicate['policy_id']}. "
                    "No duplicate was added."
                )
            else:
                new_record = make_policy_record(
                    st.session_state.next_session_policy_id,
                    parsed,
                    st.session_state.original_request,
                    clarification_answers,
                )
                proposed_records = [*st.session_state.session_policies, new_record]
                with st.spinner(
                    f"Rebuilding and validating all {len(proposed_records)} session policies with Batfish..."
                ):
                    validator = BatfishValidator(host=batfish_host)
                    result = validator.validate_policies(
                        [record["intent"] for record in proposed_records],
                        expected_specs=[record["expected_spec"] for record in proposed_records],
                        check_reachability=check_reachability,
                        original_requests=[record["original_request"] for record in proposed_records],
                        clarification_answers_list=[record["clarification_answers"] for record in proposed_records],
                    )

                st.session_state.session_validation_result = result
                if result["passed"]:
                    # Commit to in-memory session state only after the entire
                    # cumulative candidate has passed Batfish validation.
                    st.session_state.session_policies = proposed_records
                    st.session_state.next_session_policy_id += 1
                    st.session_state.session_candidate_config = result["candidate_config"]
                    st.success(
                        f"Session candidate validated. {len(proposed_records)} policy/policies are now active in this session."
                    )
                else:
                    st.error(
                        "The cumulative candidate failed validation. The new policy was not added to the session."
                    )

                st.subheader("Batfish validation")
                if not result.get("reachability", {}).get("enabled", False):
                    st.caption("Differential end-to-end reachability was skipped (experimental check is disabled).")
                for name, passed in result["checks"].items():
                    st.write(("✅ " if passed else "❌ ") + name.replace("_", " ").capitalize())

                if result["passed"]:
                    st.write("**Configuration changes (baseline → validated candidate)**")
                    config_diffs = result.get("config_diffs", [])
                    if config_diffs:
                        for config_change in config_diffs:
                            st.markdown(f"**{config_change['node']}**")
                            st.caption(
                                f"{config_change['added_lines']} line(s) added · "
                                f"{config_change['removed_lines']} line(s) removed"
                            )
                            st.code(config_change["diff"], language="diff")
                    else:
                        st.caption(
                            "No configuration lines changed; the validated candidate "
                            "already matches the baseline configuration."
                        )
                    st.caption(
                        "The validated candidate is held only in this Streamlit session. "
                        "It is not saved to disk and is not deployed to network equipment. "
                        "Open the cumulative candidate view below to inspect the full configuration."
                    )
                    if result.get("rule_changes"):
                        st.write("**Rule insertion summary**")
                        for change in result["rule_changes"]:
                            node_label = f"{change.get('node')} / " if change.get("node") else ""
                            st.write(
                                f"{node_label}{change['acl_name']} — {change['status']}"
                                + (f" (sequence {change['sequence']})" if change.get("sequence") is not None else "")
                                + f": {change['message']}"
                            )
                else:
                    if not result["permitted_examples"].empty:
                        st.write("Unexpectedly permitted target traffic:")
                        st.dataframe(result["permitted_examples"])
                    if not result["denied_examples"].empty:
                        st.write("Denied target traffic examples:")
                        st.dataframe(result["denied_examples"])
                    if not result["collateral_examples"].empty:
                        st.write("Traffic outside the requested session policies that changed:")
                        st.dataframe(result["collateral_examples"])
        except RequestSelectorValidationError as exc:
            st.error(f"Candidate generation refused: {exc}")
        except Exception as exc:
            st.error(f"Could not validate the session candidate: {exc}")
            st.exception(exc)


# Session-scoped policy collection and candidate configuration.
st.divider()
st.subheader(f"Session configuration ({len(st.session_state.session_policies)} validated policies)")
st.caption(
    "Policies and the regenerated candidate exist only in this Streamlit session. "
    "Nothing is written to disk or deployed to network equipment."
)

if st.session_state.session_policies:
    for record in st.session_state.session_policies:
        st.write(f"✅ {policy_record_label(record)}")

    if st.session_state.session_candidate_config:
        with st.expander("View cumulative candidate EOS configuration", expanded=False):
            st.code(st.session_state.session_candidate_config, language="text")

    remove_col, reset_col = st.columns(2)
    with remove_col:
        policy_options = [record["policy_id"] for record in st.session_state.session_policies]
        label_by_id = {
            record["policy_id"]: policy_record_label(record)
            for record in st.session_state.session_policies
        }
        selected_policy_id = st.selectbox(
            "Remove a session policy",
            options=policy_options,
            format_func=lambda value: label_by_id[value],
            key="remove_session_policy_id",
        )
        if st.button("Remove selected policy", key="remove_session_policy"):
            remaining = remove_policy_record(st.session_state.session_policies, selected_policy_id)
            if not remaining:
                st.session_state.session_policies = []
                st.session_state.session_candidate_config = None
                st.session_state.session_validation_result = None
                st.success("Policy removed. The session candidate is back to the original baseline.")
                st.rerun()
            else:
                try:
                    with st.spinner("Rebuilding and validating the remaining session policies..."):
                        validator = BatfishValidator(host=batfish_host)
                        result = validator.validate_policies(
                            [record["intent"] for record in remaining],
                            expected_specs=[record["expected_spec"] for record in remaining],
                            check_reachability=check_reachability,
                            original_requests=[record["original_request"] for record in remaining],
                            clarification_answers_list=[record["clarification_answers"] for record in remaining],
                        )
                    if result["passed"]:
                        st.session_state.session_policies = remaining
                        st.session_state.session_candidate_config = result["candidate_config"]
                        st.session_state.session_validation_result = result
                        st.success("Policy removed. Remaining session policies were revalidated.")
                        st.rerun()
                    else:
                        st.error("Removal was not committed because the remaining candidate failed validation.")
                        for name, passed in result["checks"].items():
                            st.write(("✅ " if passed else "❌ ") + name.replace("_", " ").capitalize())
                except Exception as exc:
                    st.error(f"Could not rebuild the session candidate: {exc}")
                    st.exception(exc)
    with reset_col:
        if st.button("Clear session policies", key="clear_session_policies"):
            st.session_state.session_policies = []
            st.session_state.session_candidate_config = None
            st.session_state.session_validation_result = None
            st.success("Session policy collection cleared. The candidate is back to the baseline.")
            st.rerun()
else:
    st.info("No policies have been added to this session yet. The baseline configuration remains unchanged.")
