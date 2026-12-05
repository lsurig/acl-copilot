---
title: ACL Copilot
emoji: 🛡️
colorFrom: blue
colorTo: gray
sdk: docker
app_port: 7860
pinned: false
short_description: Natural-language ACL intents, validated with Batfish
---

# ACL Copilot — Natural-Language Firewall Policy Generation with Formal Validation

A small educational proof of concept (PoC) that translates a network operator's natural-language firewall request into a candidate Arista EOS access-control-list (ACL) change, then validates the candidate against a modeled network with **Batfish before presenting it as accepted**.

The central design principle is separation of responsibilities:

1. An LLM interprets the operator's request into a constrained structured policy.
2. Deterministic Python code checks the endpoints, direction, protocol and port selectors against the supported inventory and request wording.
3. The ACL generator builds a candidate configuration from an immutable baseline.
4. Batfish independently checks the candidate's behaviour against an expected traffic specification. A candidate is accepted into the current Streamlit session only when the required checks pass.

This is an academic PoC. It does **not** connect to, configure, or deploy changes to physical network devices.

---

## Project status

- **Application:** Streamlit
- **Runtime LLM:** Ollama; default model `llama3.2:3b`
- **Compared models:** `llama3.2:3b` and `llama3.1:8b-instruct-q8_0`
- **Target configuration syntax:** Arista EOS ACLs
- **Network analysis:** Batfish / pybatfish
- **Implemented network snapshot:** four Arista EOS core/distribution switches, six routed links and OSPF area 0
- **Evaluation:** frozen 20-intent benchmark plus a separate 10-intent held-out set
- **Deployment:** hosted demo on a Hugging Face Docker Space, <https://huggingface.co/spaces/lsurig/acl-copilot>, running Batfish, Ollama (`llama3.2:3b`) and the app in one container (see [6.6](#66-hosted-deployment-hugging-face-space)); the same code also runs locally.
- **Tests:** 328 automated tests, all passing with the live Batfish tests included (see [section 8](#8-tests-and-verification)).

## 1. Architecture

```mermaid
flowchart TD
    A[Operator natural-language request] --> B[Streamlit application]
    B --> C[LLM interpretation via Ollama]
    C --> D[Structured JSON policy]
    D --> E[Python schema and inventory validation]
    E --> F[Request selector / completeness guards]
    F --> G[Arista EOS candidate ACL generation]
    G --> H[Temporary Batfish candidate snapshot]
    H --> I[Independent policy and collateral checks]
    I -->|All required checks pass| J[Show accepted candidate in Streamlit session]
    I -->|Any check fails| K[Reject candidate; show failed checks]
```

### Interpretation modes

The evaluation runner supports three modes:

- **LLM:** Ollama returns the structured interpretation. Python validates the response; there is no silent regex fallback.
- **Regex:** deterministic parsing provides a baseline that does not use an LLM.
- **Hybrid:** the LLM is primary and regex is used as a semantic cross-check. If the results disagree, or only one interpreter can produce a complete policy, the application requires explicit user confirmation rather than silently accepting an uncertain interpretation. Deterministic completeness and selector guards can also require clarification.

The Streamlit application defaults to **hybrid** mode. The evaluation runner can test each mode independently.

### Structured output and prompt design

The Ollama request uses a JSON Schema through its structured-output `format` field. The model must return an explicit status (`ready`, `clarification_required` or `unsupported`). A ready policy contains the action, two endpoints, direction, protocol, and explicit `source_port` and `destination_port` values; unconstrained ports are represented as JSON `null`.

The current prompt defines the supported network inventory and policy semantics. Few-shot examples are sent as alternating, actual `user` and `assistant` messages rather than being embedded as plain-text dialogue inside the system message. The current request settings are `temperature=0`, `seed=42`, `num_ctx=8192`, with a 300-second HTTP timeout. These are experimental controls, not a guarantee of deterministic output across different Ollama/model versions.

## 2. Implemented policy scope

### Actions and endpoints

The PoC supports `block` (ACL `deny`) and `allow` (ACL `permit`) policies. Each source and destination can independently be:

- one usable IPv4 host address inside a configured segment; or
- one of the exact configured department/server subnets.

| Segment | VLAN | Subnet | Gateway on `dist-sw01` | Ingress ACL |
|---|---:|---|---|---|
| Finance | 10 | `10.10.10.0/24` | `10.10.10.1` | `FINANCE_IN` |
| Marketing | 20 | `10.20.20.0/24` | `10.20.20.1` | `MARKETING_IN` |
| Sales | 30 | `10.30.30.0/24` | `10.30.30.1` | `SALES_IN` |
| IT | 40 | `10.40.40.0/24` | `10.40.40.1` | `IT_IN` |
| Servers | 100 | `10.0.100.0/24` | `10.0.100.1` | `SERVER_IN` |

Servers can be either the source or destination. Policies can be one-way or bidirectional. A bidirectional policy generates two complementary ingress ACL rules, one for each direction.

### Network-aware endpoint sanity checks

Before a candidate ACL is generated, deterministic Python validation checks that host endpoints make sense in the configured network inventory. These checks are independent of the LLM and apply to both endpoints, including values returned in the LLM's structured output. They prevent a syntactically valid IP address from being mistaken for a usable end host.

The endpoint guard enforces the following rules:

- **Configured SVI/default-gateway addresses are not accepted as host endpoints.** For example, `10.40.40.1` is the IT VLAN 40 gateway on `dist-sw01`, not an IT workstation. The same check applies when the address is written as `/32`.
- **Network and broadcast addresses are not accepted as individual hosts.**
- **Host addresses and subnets outside the configured department/server inventory are rejected.** Only the exact configured `/24` subnets are accepted as subnet endpoints; arbitrary or partially overlapping CIDRs are not silently treated as supported networks.
- **Usable host addresses within configured segments remain valid.** For example, `10.40.40.25` and `10.30.30.25` are valid host endpoints in IT and Sales, respectively.
- **Same-VLAN host-to-host policies are rejected.** The current enforcement model uses ingress ACLs on the Layer-3 SVIs, so traffic switched directly within one VLAN does not traverse those ACLs.
- **Complete configured subnet endpoints remain valid.** A subnet policy such as Finance `10.10.10.0/24` to Servers `10.0.100.0/24` is not rejected merely because the subnet contains its gateway address; the gateway restriction applies when that address is represented as an individual host.

For example, `Block traffic from 10.40.40.1 to 10.30.30.1` is rejected because both addresses are configured SVI gateways. Replacing them with actual host addresses, such as `10.40.40.25` and `10.30.30.25`, is within the supported endpoint scope. The gateway values are stored alongside each VLAN in `inventory.py`, and a regression test checks that they match the SVI addresses in `dist-sw01.cfg`.

These checks are a **pre-ACL semantic/sanity gate**, not a substitute for Batfish. They catch inventory and endpoint mistakes that a network analysis tool cannot infer from the operator's intended meaning alone. Batfish then independently checks the generated candidate's traffic behaviour and collateral effects against the baseline.

### Protocol and port selectors

Supported protocols are:

- `ip` — all IP protocols (the default when no protocol is specified)
- `tcp`
- `udp`
- `icmp` — all ICMP messages

TCP and UDP policies may include an exact source port, exact destination port, or inclusive range for either/both roles. Port-specific requests must identify TCP or UDP and identify whether a numeric port is a source or destination port. The application asks for clarification instead of assuming a port role.

For a bidirectional policy, the same selector is applied to both directions. A destination-port condition remains a destination-port condition in the reverse ACL; source and destination port roles are not swapped automatically. This is a stateless ACL match, not stateful session tracking.

### Requests that are not supported

The current implementation deliberately rejects or asks for clarification on cases including:

- endpoints outside the configured IPv4 segments;
- same-VLAN host pairs (SVI ingress ACLs do not control direct Layer-2 traffic between hosts in the same VLAN);
- IPv6;
- named service aliases such as SSH, HTTPS, DNS, RDP or web instead of an explicit protocol and numeric port;
- ICMP type/code or named-message matching (only all-ICMP matching is supported);
- multiple protocol selectors in one request;
- ambiguous direction, missing endpoint, or an unspecified source/destination port role.

A final selector-coverage guard compares the original request and any clarification answers with the structured selector before ACL generation. It refuses to generate a broader or different selector than the request describes.

## 3. Network model and implementation boundary

The Batfish snapshot contains four configured Arista EOS devices:

- `core-sw01`
- `core-sw02`
- `dist-sw01`
- `dist-sw02`

The four devices are connected by six routed point-to-point links running OSPF process 1 in area `0.0.0.0`. The topology includes two core-to-distribution links from each core switch, a direct core-to-core link, and a direct distribution-to-distribution link.

**`dist-sw01` is the sole departmental/server SVI gateway and policy-enforcement point.** It owns the five SVIs and their inbound ACLs. `dist-sw02` is an OSPF routed transit/alternate-path device; it has no departmental SVIs or policy ACLs. There is no redundant first-hop gateway in this design.

The following are design targets only and are **not** present as configured devices in the current Batfish snapshot:

- `access-sw01`, `access-sw02`, `access-sw03`;
- Cisco ASA perimeter firewall;
- ISP router;
- DMZ switch and DMZ hosts;
- internal and Internet test hosts.

The topology drawing may show these future components. It must not be interpreted as evidence that they are configured or validated in Batfish. See [TARGET_TOPOLOGY.md](docs/TARGET_TOPOLOGY.md) and [IP_ADDRESS_PLAN.md](docs/IP_ADDRESS_PLAN.md) for the distinction between implemented and planned infrastructure.

![Target topology overview](docs/topology-preview.png)

### Baseline ACL behaviour

The active baseline on `dist-sw01` is intentionally permissive in most ACLs so the validator can measure the effect of candidate restrictions and detect collateral changes:

- `FINANCE_IN` contains a specific Finance-to-Marketing deny followed by `permit ip any any`.
- `IT_IN` contains a specific IT-to-Servers TCP destination-port 22 permit, followed by `permit ip any any`.
- `MARKETING_IN`, `SALES_IN` and `SERVER_IN` contain `permit ip any any`.

There is no catch-all default-deny policy in the active baseline. This is a modelling choice for the PoC, not a recommended production security baseline.

## 4. How candidate validation works

The baseline snapshot is loaded from `network/snapshot`. Candidate configuration is generated from that baseline and uploaded to a temporary Batfish snapshot for analysis. The active baseline files are not edited by candidate generation. Temporary candidate snapshots and working directories are removed after the validation queries finish.

For block policies, the validator checks that:

1. the requested traffic is not permitted;
2. the requested traffic is denied;
3. traffic outside the expected policy selector has not changed compared with the baseline, including checks of unrelated configured ingress ACLs.

For allow policies, the validator checks that the requested traffic is permitted and not denied, while retaining the collateral-change check. Both legs of a bidirectional policy are checked. Cumulative session policies are evaluated together in one candidate snapshot.

In the interactive application, the user confirms the displayed structured interpretation by selecting **Add policy and validate complete session**. The policy is added to the in-memory session collection only if the complete cumulative candidate passes Batfish. A rejected candidate is not committed to the session.

In the evaluation runner, the generated candidate comes from the model/parser output, while the expected traffic specification is independently read from the benchmark JSON. This prevents the model's own interpretation from defining what Batfish is asked to validate.

**No configuration is pushed to network equipment.** Accepted policy records and the cumulative candidate exist only in the current Streamlit session. They are not written to disk, automatically exported, or deployed. Closing or losing the session clears them.

Optional differential end-to-end reachability checking exists but is disabled by default. Access switches and endpoint devices are not in the current snapshot, so the complete endpoint-to-endpoint path is not yet modelled.

## 5. Repository contents

The Python modules stay in the repository root (the evaluation scripts and snapshot paths expect this); the tests live in `tests/`. Run them from the project root with `python -m unittest discover -v`.

| File / directory | Purpose |
|---|---|
| `app.py` | Streamlit user interface and session policy workflow |
| `llm.py` | Ollama call, prompt, schema validation, LLM/regex/hybrid interpretation |
| `endpoint_intent.py`, `endpoint_utils.py` | Deterministic endpoint extraction, inventory resolution and validation |
| `traffic_selector.py` | Protocol/port parsing and selector-coverage checks |
| `acl_generator.py` | Non-destructive candidate Arista EOS ACL generation |
| `batfish_validator.py` | Candidate snapshots, Batfish filter queries and collateral checks |
| `inventory.py` | VLANs, subnets, ACL names, Batfish network and snapshot paths |
| `policy_session.py` | Duplicate detection and in-memory policy record handling |
| `topology.py` | Streamlit topology diagram |
| `network/snapshot/` | Immutable baseline snapshot, device configurations and Layer-1 topology |
| `evaluation.py` | Frozen/held-out evaluation runner and scoring |
| `data/test_intents.json` | Frozen 20-intent benchmark |
| `data/heldout_intents.json` | Separate 10-intent preliminary held-out check |
| `data/legacy_intents.json` | Earlier development/regression cases; not the reported 20-case benchmark |
| `tests/` | Unit and optional live Batfish/parser tests (`tests/test_*.py`) |
| `check_ospf.py` | Live OSPF session and route verification |
| `negative_batfish_test.py` | Deliberately overbroad candidate used to demonstrate collateral-change rejection |
| `results/` | Recalculated and consolidated evaluation data and report; raw run CSVs in `results/raw/` |
| `docs/TARGET_TOPOLOGY.md`, `docs/IP_ADDRESS_PLAN.md` | Network design and implemented/planned boundary |
| `docs/EVALUATION_DATASET.md` | Evaluation dataset design |
| `docs/development-notes/` | Prompt-fix and project change notes from development |
| `Dockerfile`, `start.sh` | Hosted container: Batfish + Ollama + Streamlit (see 6.6) |
| `.dockerignore`, `.gitattributes` | Image contents; LF line endings for `start.sh`; Git LFS for images |

## 6. Local installation and use

### Prerequisites

- Python 3.10 or later
- Docker Desktop or Docker Engine
- Ollama installed and running
- Enough local memory to run the selected Ollama model and Batfish together

The tested development setup used Windows, Python 3.13 and Docker Desktop. The commands below use PowerShell where relevant; equivalent commands can be used on macOS/Linux.

### 6.1 Start Batfish

Pull and start the Batfish all-in-one container. Use the same pinned image as the `Dockerfile`; it is the version the live tests were run against:

```powershell
docker pull batfish/allinone:test-2026.12.04.3957
docker run --name batfish -d `
  -p 9996:9996 -p 9997:9997 `
  batfish/allinone:test-2026.12.04.3957
```

`batfish/allinone` publishes only nightly `test-*` builds plus `latest`. Pinning one build keeps the parser behaviour reproducible.

If the container already exists and is stopped, start it with:

```powershell
docker start batfish
```

The project uses `localhost` as the default Batfish host. The UI provides a Batfish host field; `BATFISH_HOST` can also set its initial value. The Batfish service must be reachable before a policy can be validated.

### 6.2 Start Ollama and download a model

Install/start Ollama, then download the default model:

```powershell
ollama pull llama3.2:3b
```

For the model comparison in the evaluation, the second model was:

```powershell
ollama pull llama3.1:8b-instruct-q8_0
```

Verify the installed models with `ollama list`. By default `llm.py` calls the Ollama chat API at `http://localhost:11434/api/chat`; the `OLLAMA_URL` environment variable overrides it. The Ollama service needs to be reachable from the machine running Streamlit.

### 6.3 Create the Python environment

From the repository root:

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
pip install -r requirements.txt
```

On macOS/Linux, activate with:

```bash
source .venv/bin/activate
```

### 6.4 Run the application

```powershell
streamlit run app.py
```

The browser opens the Streamlit application. The sidebar allows the Ollama model and Batfish host to be selected. The default interpretation mode is hybrid.

Optional environment variables (none are needed for a local run):

| Variable | Default | Purpose |
|---|---|---|
| `OLLAMA_URL` | `http://localhost:11434/api/chat` | Ollama chat endpoint |
| `OLLAMA_MODEL` | `llama3.2:3b` | Default model in the UI; also the default model of `evaluation.py` (an explicit `--model` still wins) |
| `APP_MODE` | `hybrid` | `hybrid`, `llm` or `regex`; `regex` needs no Ollama server and hides the model field |
| `BATFISH_HOST` | `localhost` | Initial value of the Batfish host field |
| `HOSTED_NOTE` | not set | Optional sidebar note (used by the hosted copy for its latency warning) |

### 6.5 Example workflow

1. Enter a request, for example: `Block traffic from Marketing to the server subnet`.
2. Select **Interpret request**.
3. Review the structured intent. If the wording is incomplete or ambiguous, answer the clarification request. If LLM and regex disagree, explicitly select the interpretation you intend.
4. Select **Add policy and validate complete session** to confirm the displayed intent and validate the cumulative session candidate.
5. Review the Batfish checks. When all required checks pass, the app shows **Configuration changes (baseline → validated candidate)**: a unified diff per affected device, with added (`+`) and removed (`-`) line counts, followed by the rule-insertion summary. The complete cumulative candidate remains available in the **View cumulative candidate EOS configuration** expander. A candidate that fails a check is not added to the session.
6. Add further policies, remove a selected policy, or clear the in-memory session collection as needed.

The candidate is not deployed to a device. It is an analysed configuration shown for inspection.

### 6.6 Hosted deployment (Hugging Face Space)

The repository doubles as a Hugging Face Docker Space: <https://huggingface.co/spaces/lsurig/acl-copilot>. The YAML block at the top of this README configures it (`sdk: docker`, `app_port: 7860`).

One container runs the complete stack:

- the Batfish server and its matching pybatfish client, from the pinned base image `batfish/allinone:test-2026.12.04.3957` (pinned by digest in the `Dockerfile`);
- Ollama, with `llama3.2:3b` downloaded into the image at build time;
- the Streamlit app in hybrid mode on port 7860.

`start.sh` starts Batfish and Ollama, waits until ports 9996 and 11434 answer, initiates model warm-up in the background with the same context size as `llm.py`, and then starts Streamlit. The script does not wait for model warm-up to finish before starting the UI. The Graphviz topology is rendered by Streamlit in the browser, so the image needs no system Graphviz package.

Build and run the same image locally (stop a local Batfish container first so the two do not compete for memory):

```powershell
docker stop batfish
docker build -t acl-copilot .
docker run --rm -p 7860:7860 acl-copilot
```

Verified on 2026-12-05: the Space built from this repository, started all three services in under a minute, and validated a policy end to end (Marketing → Servers block: one `deny` line inserted into `MARKETING_IN`, all three Batfish checks passed).

Notes on the hosted copy:

- It runs on Hugging Face's shared **CPU basic** hardware, so the LLM step is much slower than on a local machine; a request can take a minute or more, especially the first one after the Space wakes up. Free-tier Spaces sleep after a period of inactivity.
- Docker Spaces on CPU basic currently require a Hugging Face PRO subscription.
- The hosted app has no authentication; each visitor's policies exist only in their own Streamlit session.
- The evaluation results in this repository come from local runs, not from the hosted copy.

## 7. Evaluation methodology and results

### Dataset design

The frozen benchmark contains 20 manually authored intents:

- 12 expected `ready` policies;
- 4 expected `clarification_required` cases;
- 4 expected `unsupported` cases.

The held-out set contains 10 additional requests (5 ready, 2 clarification and 3 unsupported). It is reported separately from the frozen benchmark and should be treated as a preliminary generalisation check, not as a statistically reliable estimate of production performance.

The runner evaluates LLM, regex and hybrid modes. When multiple models are specified, regex is run once because it is model-independent. Each result row stores the input, expected and returned statuses, structured result, hybrid state, field mismatches, Batfish outcome, overall success, generated ACL change information, latency and retry information.

### Scoring rule

For a `ready` benchmark case, success requires:

- the interpreted action, endpoints, direction, protocol and port selectors to match the expected specification; and
- the independently generated candidate to pass Batfish validation.

For a `clarification_required` or `unsupported` case, success requires the expected status to be returned. Such cases do not generate ACL candidates or invoke Batfish.

The corrected evaluator compares endpoint order as irrelevant for a bidirectional policy, while retaining strict source/destination order for a one-way policy. The direction itself must still match. This avoids marking `A ↔ B` incorrect merely because a model lists the two endpoints in the opposite order.

### Frozen benchmark results

| Prompt cohort | Mode | Llama 3.2:3B | Llama 3.1:8B-instruct | Regex |
|---|---|---:|---:|---:|
| Original prompt | LLM | 17/20 (85%) | 9/20 (45%) | — |
| Original prompt | Hybrid | 16/20 (80%) | 9/20 (45%) | — |
| Original prompt | Regex | — | — | 18/20 (90%) |
| `promptfix_v1` | LLM | 16/20 (80%) | 14/20 (70%) | — |
| `promptfix_v1` | Hybrid | 16/20 (80%) | 14/20 (70%) | — |
| `promptfix_v1` | Regex | — | — | 18/20 (90%) |

### Held-out results (`promptfix_v1`)

| Mode | Llama 3.2:3B | Llama 3.1:8B-instruct | Regex |
|---|---:|---:|---:|
| LLM | 4/10 (40%) | 6/10 (60%) | — |
| Hybrid | 4/10 (40%) | 5/10 (50%) | — |
| Regex | — | — | 7/10 (70%) |

The held-out set illustrates complementary behaviour, not a clear LLM win. For example, 8B interpreted the unfamiliar bidirectional wording in H04 correctly in LLM-only mode and the candidate passed Batfish, while hybrid mode requested human confirmation because regex did not produce a matching ready policy. On the other hand, both LLMs failed several ready held-out cases that regex handled.

### Interpretation of the results and caveats

- The original prompt included the exact R06 frozen-test request and its answer as a few-shot example. The original-prompt R06 result is therefore contaminated by test-set leakage and must not be presented as an independent generalisation result.
- `promptfix_v1` removed that exact wording and moved 12 examples into actual chat turns. However, it still includes a related Servers-to-IT example, so the Servers-as-source pattern is not entirely example-free when interpreting H05.
- The prompt change improved the 8B frozen score from 45% to 70%, while 3B changed from 85% to 80%. This is evidence that prompt structure/examples materially affected these runs; it does not prove a general relationship between model size and quality.
- The held-out sample has only 10 cases. Its percentages are descriptive and should not be generalised statistically.
- Hybrid accuracy measures the guarded workflow, not only raw LLM capability. A valid LLM-only result may still require confirmation when regex disagrees.
- Frozen case U01 expects `unsupported` for an `allow` request, although the implementation now supports `allow`. This is a known benchmark/implementation scope mismatch and counts as a failed benchmark status, not a model's inability to interpret an implemented feature.
- The saved results were rescored with the corrected bidirectional evaluator. No recorded success or interpretation-success values changed in the recalculation; the correction remains important for fair scoring of future bidirectional cases.
- Batfish outcomes in the consolidated report are the recorded results from the original live evaluation runs. Consolidation recalculates scoring from the recorded structured outputs; it does not rerun Batfish or Ollama.

See [`results/CONSOLIDATED_EVALUATION_REPORT.md`](results/CONSOLIDATED_EVALUATION_REPORT.md) and the CSV files in `results/` for the full cohort, category and case-level breakdowns.

### Re-run the frozen benchmark

With Batfish and Ollama running:

```powershell
python .\evaluation.py --mode all `
  --model llama3.2:3b `
  --model llama3.1:8b-instruct-q8_0 `
  --output evaluation_results_promptfix_v1_rerun.csv
```

This runs 20 cases in each LLM and hybrid cohort for both models, plus one shared regex cohort (100 rows total).

### Re-run the held-out set

Run separately; do not overwrite or merge it into the frozen benchmark:

```powershell
python .\evaluation.py --mode all `
  --intents .\data\heldout_intents.json `
  --model llama3.2:3b `
  --model llama3.1:8b-instruct-q8_0 `
  --output evaluation_results_heldout_rerun.csv
```

## 8. Tests and verification

Run the offline unit/regression suite from the repository root:

```powershell
python -m unittest discover -v
```

The current suite has **328 tests**. With the pinned Batfish container running, all 328 pass with none skipped; the recorded run is in `results/test_output.txt`. Without Batfish, the five live Batfish/parser tests skip (`OK (skipped=5)`); the other tests use fixtures/mocks and need neither Ollama nor Batfish.

To save a clean copy of the output on Windows, let `cmd` do the redirect (PowerShell wraps unittest's stderr in error records):

```powershell
cmd /c "python -m unittest discover -v > results\test_output.txt 2>&1"
```

The `[llm/...] success=...` lines at the end of the output come from evaluation-runner tests with mocked models; the `success=False` lines are deliberate failure-case tests.

For live Batfish checks, with the local service running:

```powershell
python -m unittest -v tests.test_batfish_live_parse
python .\check_ospf.py
python .\negative_batfish_test.py
```

`check_ospf.py` checks the 12 directed OSPF session rows representing six bidirectional links and verifies that the five department/server prefixes are learned by `core-sw01`. The recorded output is in `results/ospf-check-phase2b.txt`.

`negative_batfish_test.py` constructs an intentionally overbroad candidate: it blocks all TCP from IT to Sales, while the independent expected specification asks to block only TCP destination port 443. In the recorded run, Batfish found a TCP destination-port 80 flow that changed from permitted to denied. The target checks passed but `no_collateral_change` failed, so the candidate was rejected. This is a demonstration of the collateral-change guard, not an LLM-generated benchmark result.

## 9. Development experience: AI copilots, prompts and manual work

### AI tools used

- **ChatGPT:** used as a development copilot for architecture discussion, implementation planning, code review, debugging, test design, interpreting evaluation runs and documentation.
- **Claude:** used as an additional reviewer for prompt/evaluation diagnosis and alternative design feedback, for refactoring prompts given to the coding agent, and for the Docker/Hugging Face deployment files. Its suggestions were checked against the source, logs and benchmark results rather than accepted automatically.
- **Ollama:** used for local runtime inference. `llama3.2:3b` was the default/primary comparison model; `llama3.1:8b-instruct-q8_0` was evaluated as a second model.

No AI assistant directly deploys a configuration to a network device. The LLM only proposes a structured intent; deterministic code and Batfish form the validation boundary.

### Key prompt principles

The system prompt instructs the model to:

- interpret the request, not write device configuration;
- use only the configured IPv4 endpoints and supported block/allow semantics;
- preserve source, destination and direction rather than guessing missing values;
- distinguish IP/TCP/UDP/all-ICMP from unsupported service aliases and ICMP subtypes;
- represent unconstrained port fields explicitly as `null`;
- return only the constrained JSON structure.

Few-shot examples demonstrate ready, clarification and unsupported outcomes. The prompt was revised after review found that an earlier version contained the exact R06 benchmark wording and placed examples as plain text inside the system message. The revised prompt removed the duplicate R06 wording, moved examples to separate user/assistant turns, mixed positive and negative examples, and ended with a ready example.

### What needed human/manual correction

- The four-device OSPF topology and the boundary between the implemented snapshot and future access/perimeter/host devices were explicitly modelled and checked.
- Department/server inventory, endpoint normalization, same-VLAN rejection, protocol/port parsing and clarification rules were implemented and covered with deterministic tests.
- A network-aware endpoint guard was added after testing showed that an otherwise valid IP address could refer to an SVI/default gateway rather than an end host. Gateway, network and broadcast addresses, unknown segments and same-VLAN host pairs are checked deterministically before ACL generation; the inventory gateway values are tested against the actual `dist-sw01` SVI configuration.
- ACL rule insertion had to preserve existing ACL entries and sequence ordering; duplicate/no-op policies and conflicting policy overlaps needed explicit handling.
- The Batfish validator was designed to use an expected policy specification independent of the model's output, and to test collateral behaviour rather than merely checking that a deny line exists.
- Prompt review found and corrected the R06 few-shot leakage and the plain-text example formatting.
- Evaluator review found that bidirectional endpoint order should not affect scoring, while one-way direction must remain strict. Regression tests were added and all saved datasets were rescored.
- The benchmark's U01 allow-policy expectation was not changed to fit the implementation; it is retained and documented as a scope mismatch.
- Deployment needed several manual fixes: Batfish reported the earlier MLAG/VARP configurations as partially unrecognised, so the snapshot was rebuilt with routed links and OSPF; the first container build failed because the Batfish base image's Python environment had no `pip`; the Ollama URL and model were made configurable so the code and the `Dockerfile` share one default; and the Batfish image was pinned to the build the live tests passed against.

### Lessons learned

1. **A larger model is not automatically a better structured interpreter.** On the original prompt, 8B performed worse than 3B. After prompt restructuring, 8B improved markedly on the frozen set, but the held-out result still does not establish a general advantage.
2. **Few-shot examples can contaminate evaluation.** A benchmark sentence appearing in a prompt makes that case unsuitable as an independent generalisation test.
3. **Prompt structure matters.** Examples represented as actual conversation turns are clearer and easier to order/control than `User:` / `Assistant:` text embedded in one system message.
4. **Regex and LLMs have different strengths.** The deterministic baseline performed strongly on the frozen set and handled some held-out formulations that the LLMs missed; the 8B model also solved at least one held-out formulation regex did not.
5. **Hybrid mode trades automation for caution.** A disagreement may require user confirmation even when one interpreter has a plausible answer.
6. **A generated rule is not proof of a correct policy.** Batfish must check the intended traffic and collateral effects against the baseline. The overbroad negative test demonstrates why checking only for a deny result is insufficient.
7. **Evaluation code is part of the experiment.** The bidirectional scoring correction prevents endpoint-label ordering from being mistaken for a semantic error.
8. **A valid IP address is not necessarily a valid network endpoint.** The model may correctly extract an address while the operator has accidentally specified a router SVI. Inventory-based checks should reject such endpoint mistakes before ACL generation; Batfish validates candidate behaviour, but it does not infer that the operator meant a workstation rather than a gateway.
9. **Hosting a validation toolchain is a deployment project of its own.** Batfish and a local LLM need a long-running container with several gigabytes of memory, which rules out static hosting and serverless platforms; the base image had to be pinned so that a nightly Batfish build cannot silently change parser behaviour.

## 10. Limitations and future work

- The topology is a four-switch routed core/distribution model; access, perimeter, DMZ, ISP and host devices are not yet in the Batfish snapshot.
- There is one departmental/server SVI gateway and ACL enforcement point (`dist-sw01`); first-hop gateway redundancy is not modelled.
- The application supports a bounded IPv4 policy vocabulary, not arbitrary firewall language or all vendor ACL dialects.
- Same-VLAN host traffic, IPv6, named service resolution, ICMP subtype matching, stateful session semantics and multiple-protocol compound requests are outside scope.
- The hosted copy is a demonstration: shared CPU (slow LLM step), no authentication, no rate limiting, and one in-memory policy session per visitor. A production service would need authentication, resource planning and persistent, audited policy storage.
- No policy persistence, audit database, role-based approval workflow, rollback orchestration or device deployment is implemented.
- The evaluation sets are small and manually authored. The held-out set is a preliminary check, not statistical proof of generalisation or operational safety.

## 11. References

- [Batfish documentation](https://batfish.readthedocs.io/)
- [pybatfish documentation](https://pybatfish.readthedocs.io/)
- [Ollama structured outputs](https://ollama.com/blog/structured-outputs)
- [Streamlit documentation](https://docs.streamlit.io/)

---

## Live demo and repository links

- **Public Git repository:** <https://github.com/lsurig/acl-copilot>
- **Deployed application:** <https://huggingface.co/spaces/lsurig/acl-copilot>
- **Demo video:** _to be added_
