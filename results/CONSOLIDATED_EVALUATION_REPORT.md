# ACL Copilot – consolidated evaluation v1

## Executive summary

The archive contains two distinct evaluation sets: a frozen 20-case benchmark and a 10-case held-out set. The frozen set has runs for two prompt versions; the held-out set was run only with `promptfix_v1`. The datasets remain explicitly separated in every consolidated output.

- The revised prompt improved Llama 3.1:8B on the frozen benchmark from **9/20 (45%) to 14/20 (70%)** in both LLM and hybrid modes.
- On the same frozen benchmark, Llama 3.2:3B moved from **17/20 (85%) to 16/20 (80%)** in LLM mode; hybrid remained **16/20 (80%)**.
- Regex scored **18/20 (90%)** on both frozen prompt cohorts.
- On the held-out set, LLM mode scored **6/10 (60%) for 8B**, **4/10 (40%) for 3B**, and **7/10 (70%) for regex**.
- The strongest held-out LLM-only example was H04: 8B correctly interpreted the previously unseen bidirectional wording; hybrid mode requested human confirmation because regex did not produce a matching policy.

## Dataset and experiment coverage

| Dataset | Prompt | Source CSV | Included rows | Cases | Modes/models |
|---|---|---|---:|---:|---|
| frozen | original_prompt | `raw/evaluation_results_final.csv` | 60 | 20 | 3B LLM + 3B hybrid + regex |
| frozen | original_prompt | `raw/evaluation_results_llama31_8b.csv` | 40 | 20 | 8B LLM + 8B hybrid; duplicate regex excluded |
| frozen | promptfix_v1 | `raw/evaluation_results_promptfix_v1.csv` | 100 | 20 | 3B/8B LLM + hybrid + regex |
| heldout | promptfix_v1 | `raw/evaluation_results_heldout.csv` | 50 | 10 | 3B/8B LLM + hybrid + regex |

**Deduplication:** both original-prompt per-model CSVs contain the same regex-only run. Regex does not depend on the LLM model, so the 8B CSV contributes its 40 LLM/hybrid rows only; the shared regex run is counted once. This yields **250 distinct experiment rows**: 200 frozen rows and 50 held-out rows.

## Recalculated cohort results

Every row was recalculated from its saved structured `returned_result` against the matching JSON expected specification using the corrected `evaluation.py` in the archive. For a ready case, success requires both a matching interpretation and a passing Batfish validation. For clarification/unsupported cases, success requires the expected status. No Ollama or Batfish reruns were performed during consolidation.

| Dataset | Prompt | Mode | Model | Overall | Ready policy validated | Correct interpretation/status | Batfish pass/fail |
|---|---|---|---|---:|---:|---:|---:|
| frozen | original_prompt | hybrid | llama3.1:8b-instruct-q8_0 | 9/20 (45.0%) | 2/12 | 9/20 | 2/0 |
| frozen | original_prompt | hybrid | llama3.2:3b | 16/20 (80.0%) | 9/12 | 16/20 | 9/0 |
| frozen | original_prompt | llm | llama3.1:8b-instruct-q8_0 | 9/20 (45.0%) | 2/12 | 9/20 | 2/0 |
| frozen | original_prompt | llm | llama3.2:3b | 17/20 (85.0%) | 10/12 | 17/20 | 10/2 |
| frozen | original_prompt | regex | N/A | 18/20 (90.0%) | 11/12 | 18/20 | 11/0 |
| frozen | promptfix_v1 | hybrid | llama3.1:8b-instruct-q8_0 | 14/20 (70.0%) | 7/12 | 14/20 | 7/0 |
| frozen | promptfix_v1 | hybrid | llama3.2:3b | 16/20 (80.0%) | 10/12 | 16/20 | 10/0 |
| frozen | promptfix_v1 | llm | llama3.1:8b-instruct-q8_0 | 14/20 (70.0%) | 7/12 | 14/20 | 7/0 |
| frozen | promptfix_v1 | llm | llama3.2:3b | 16/20 (80.0%) | 10/12 | 16/20 | 10/0 |
| frozen | promptfix_v1 | regex | N/A | 18/20 (90.0%) | 11/12 | 18/20 | 11/0 |
| heldout | promptfix_v1 | hybrid | llama3.1:8b-instruct-q8_0 | 5/10 (50.0%) | 0/5 | 5/10 | 0/0 |
| heldout | promptfix_v1 | hybrid | llama3.2:3b | 4/10 (40.0%) | 1/5 | 4/10 | 1/0 |
| heldout | promptfix_v1 | llm | llama3.1:8b-instruct-q8_0 | 6/10 (60.0%) | 1/5 | 6/10 | 1/0 |
| heldout | promptfix_v1 | llm | llama3.2:3b | 4/10 (40.0%) | 1/5 | 4/10 | 1/0 |
| heldout | promptfix_v1 | regex | N/A | 7/10 (70.0%) | 2/5 | 7/10 | 2/0 |

## Held-out set: closer interpretation

| Mode | Llama 3.2:3B | Llama 3.1:8B | Regex |
|---|---:|---:|---:|
| llm | 4/10 (40.0%) | 6/10 (60.0%) | — |
| hybrid | 4/10 (40.0%) | 5/10 (50.0%) | — |
| regex | — | — | 7/10 (70.0%) |

### Ready cases versus non-ready cases

| Mode/model | Ready cases validated | Clarification/unsupported correctly classified |
|---|---:|---:|
| llm/llama3.2:3b | 1/5 | 3/5 |
| llm/llama3.1:8b-instruct-q8_0 | 1/5 | 5/5 |
| hybrid/llama3.2:3b | 1/5 | 3/5 |
| hybrid/llama3.1:8b-instruct-q8_0 | 0/5 | 5/5 |
| regex/N/A | 2/5 | 5/5 |

### Individual held-out observations

- **H04 – bidirectional IT/Marketing:** 8B LLM mode returned the correct `both_directions` policy and its candidate passed Batfish. 3B and regex rejected the wording. In hybrid mode, the 8B LLM result was not automatically accepted: the hybrid guard asked for human confirmation because regex did not return a complete interpretation.
- **H03 – UDP host-to-host with destination port 514:** 3B and regex interpreted it correctly and passed Batfish. 8B rejected the verb “Prevent” as unsupported instead of recognizing the block intent.
- **H01 – “Stop Marketing from reaching IT”:** regex interpreted the one-way policy correctly; the LLMs did not.
- **H02 – Finance to Servers:** the evaluated methods unnecessarily asked for direction or otherwise failed to produce the expected one-way policy.
- **H05 – all ICMP from Servers to Sales:** all three interpretation approaches failed. This repeats the confusion between “all ICMP” and ICMP type-specific matching.
- For held-out ready cases, Batfish had **no failed checks**. The ready candidates that reached it all passed; most ready-case failures were stopped before candidate validation.

## Prompt-version comparison on frozen benchmark

| Mode/model | Original prompt | promptfix_v1 |
|---|---:|---:|
| llm/llama3.2:3b | 17/20 (85.0%) | 16/20 (80.0%) |
| hybrid/llama3.2:3b | 16/20 (80.0%) | 16/20 (80.0%) |
| llm/llama3.1:8b-instruct-q8_0 | 9/20 (45.0%) | 14/20 (70.0%) |
| hybrid/llama3.1:8b-instruct-q8_0 | 9/20 (45.0%) | 14/20 (70.0%) |
| regex/N/A | 18/20 (90.0%) | 18/20 (90.0%) |

**Leakage caveat:** the original prompt contained the exact R06 sentence and answer as a few-shot example. The original-prompt frozen results therefore are not an uncontaminated baseline for R06. The revised prompt removed that exact wording and moved examples into separate conversation turns. However, the revised examples still include a related Servers-to-IT pattern, so H05 is a near-neighbour rather than a fully example-free Servers-as-source test.

## Bidirectional scoring correction and audit

- The corrected evaluator treats source/destination as an unordered endpoint pair when a policy is bidirectional; the direction must still match. One-way endpoint order remains strict.
- The saved frozen and held-out CSV rows were recalculated from their structured outputs. **Zero rows changed** in `success` or `interpretation_ok` compared with the supplied raw CSV values.
- The three previously supplied frozen rescored CSVs were independently compared with this recalculation; **zero score or mismatch-field differences** were found.
- The correction remains important for future runs and for avoiding endpoint-order false negatives, even though no recorded row in these runs changed.

## Limitations and reporting cautions

- The held-out set contains 10 intents only. Treat it as a preliminary qualitative/generalisation check, not a statistically reliable estimate of deployment performance.
- The held-out set and frozen benchmark must not be pooled into one accuracy percentage. They have different roles and case composition.
- Prompt cohorts must also remain separate. The original prompt and promptfix_v1 are not identical experimental conditions.
- Hybrid results measure the guarded confirmation workflow, not only raw LLM interpretation. A correct LLM-only result can still become `clarification_required` in hybrid mode when regex disagrees.
- Batfish values are the results from the original live runs. This consolidation recalculates scoring from recorded interpretation outputs; it does not rerun Batfish.
- The benchmark U01 expects `allow` to be unsupported although the implementation supports `allow`; this known implementation/benchmark scope mismatch remains in the frozen set.

## Files in this folder

- `evaluation_results_consolidated_v1.csv` – all 250 unique experiment rows, with dataset/prompt labels and recalculated scoring columns.
- `frozen_results_rescored_v1.csv` – frozen-only rows.
- `heldout_results_rescored_v1.csv` – held-out-only rows.
- `cohort_summary.csv`, `category_summary.csv`, `case_summary.csv`, `case_matrix.csv` – summary views.
- `experiment_manifest.csv` – source CSVs and row-selection/deduplication notes.
- `prior_rescore_audit.csv` – comparison with the earlier frozen rescored outputs.
- Both JSON benchmark files and the corrected evaluator remain in the project root.
