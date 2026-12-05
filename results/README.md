# Consolidated evaluation package

This folder contains a reproducible consolidation of the ACL Copilot frozen and held-out evaluation runs.

## Key files

- `evaluation_results_consolidated_v1.csv`: 250 distinct experiment rows.
- `frozen_results_rescored_v1.csv`: frozen 20-case benchmark rows only.
- `heldout_results_rescored_v1.csv`: held-out 10-case rows only.
- `cohort_summary.csv`: aggregate results by split, prompt version, mode and model.
- `category_summary.csv`: category-level breakdown.
- `case_summary.csv` and `case_matrix.csv`: case-level breakdowns.
- `experiment_manifest.csv`: source selection and duplicate-regex handling.
- `prior_rescore_audit.csv`: comparison against previously supplied rescored CSVs.
- `CONSOLIDATED_EVALUATION_REPORT.md`: interpretation and limitations.

## Recalculation method

The corrected `evaluation.py` from the project root (source run CSVs in `raw/`) was used to compare each saved structured `returned_result` with the matching expected JSON case. For `ready` cases, success requires correct interpretation and recorded Batfish PASS. For expected clarification/unsupported cases, success requires the expected returned status. No model or Batfish calls are made during this recalculation.

## Deduplication

The original-prompt 3B and 8B source CSVs each contain the same regex-only rows. As regex does not use a model, the shared regex rows are included once. The 8B original-prompt CSV therefore contributes only its 40 LLM and hybrid rows.

## Preserve experiment boundaries

Do not combine frozen and held-out scores into one accuracy value. Do not compare `original_prompt` and `promptfix_v1` as though the prompt were unchanged. The held-out set is a small preliminary check.
