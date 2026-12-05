# Frozen evaluation dataset

`data/test_intents.json` is the frozen 20-case evaluation benchmark. The runner uses its expected specifications for independent Batfish validation and supports selectable LLM, regex, hybrid, and combined evaluation modes.
It contains 12 ready cases, 4 clarification cases, and 4 unsupported cases. Each case has an ID,
natural-language request, category, and expected status. Ready cases also have independently
authored source/destination endpoints, direction, protocol, and source/destination port selectors.

The previous 38-case development set is preserved unchanged as `data/legacy_intents.json`. It remains
useful for regression testing but must not be used as the reported evaluation benchmark.

For ready cases, `evaluation.py` passes the expected traffic fields independently to
`BatfishValidator.validate(..., expected_spec=...)`. The candidate ACL is built from the model
interpretation, but Batfish checks the expected source/destination, direction, protocol, and ports.
Thus a model misinterpretation or an over-broad ACL cannot validate itself.

**Benchmark protocol:** do not tune prompts, parsing rules, or evaluation logic against individual
cases after inspecting their results. Any future benchmark revision should be versioned and
reported separately. The evaluation runner implements selectable LLM/regex/hybrid modes and models, detailed mismatch reporting, latency measurement, and per-category/per-mode success summaries.


## Protocol and port selector safety

The deterministic selector parser accepts explicit source/destination port forms and
common protocol-adjacent shorthand (`TCP 443`, `TCP on 443`, `tcp/443`, `443/tcp`,
and protocol-adjacent inclusive ranges). If the port role is not stated, the expected
behaviour is clarification; the parser never assumes destination port. Named services
(SSH, HTTPS, DNS, RDP, ping, web, and the explicit aliases in `traffic_selector.py`)
are unsupported until service objects are implemented. The final ACL-generation guard
re-parses the original request plus clarification answers and requires the candidate's
protocol/source-port/destination-port selector to match exactly. For bidirectional
policies the same selector is applied to both legs; port roles are not swapped.

## Evaluation runner (Task 8)

`evaluation.py` accepts `--mode llm|regex|hybrid|all`, repeatable `--model`, `--intents`,
`--retries`, and `--output`. It writes a detailed CSV and prints measured overall, category,
mode and model summaries. Regex-only runs use model `N/A`; when `--mode all` is used with
multiple models, the regex baseline runs once, while LLM and hybrid run once per model.
Retries apply only to raised interpreter exceptions, not semantic statuses. For every ready
case, the generated candidate is validated by Batfish against the expected specification in
this file, regardless of whether the interpretation matches. Clarification/unsupported cases
are considered correct only when the expected status is returned, and no ACL/Batfish action is
performed for them.


## Canonical scoring and hybrid diagnostics

Evaluation compares endpoint semantics, not output shape. Nested LLM endpoint objects,
flattened legacy endpoint fields, and VLAN-only regex results are normalized to the
configured host/subnet identity before fields are scored. A VLAN-only result is mapped
through `inventory.py`; it is not treated as a missing endpoint.

Hybrid outcomes are recorded as `both_agree`, `disagreement`, `llm_only`, `regex_only`,
`neither_interprets`, or `guarded_clarification`. When only one interpreter returns a
ready policy, hybrid mode requires explicit user selection rather than silently accepting
the only available interpretation. Requests that explicitly say `between A and B` without
a direction, or identify a source department without a destination, are kept in
`clarification_required` rather than accepting a guessed direction or destination.
