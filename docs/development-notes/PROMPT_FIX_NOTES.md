# ACL Copilot prompt correction

## Files to replace
Copy these four Python files into the project root, replacing the existing versions:

- `llm.py`
- `test_llm_failure_regressions.py`
- `test_interpretation_modes.py`
- `test_ollama_structured_output.py`

No network topology, ACL generation, Batfish validation, inventory, or frozen benchmark files were changed.

## Changes in `llm.py`

1. Removed few-shot examples from the system prompt.
2. Removed the hard-coded clarification response mentioning port 443 from the system prompt.
3. Added 12 separate few-shot examples as alternating `user` / `assistant` messages.
4. Removed the exact R06 benchmark wording from the examples and replaced it with a different Servers-to-IT example.
5. Mixed ready and non-ready examples; the last example is a ready response.
6. Kept structured output schema and downstream Python validation unchanged.
7. Set Ollama generation options to `temperature=0`, `seed=42`, `num_ctx=8192`, and request timeout to 300 seconds.

## Validation performed

- 12 few-shot pairs; 6 ready examples.
- All ready example payloads pass the production `_validate_model_result` validation.
- No few-shot user sentence is an exact match for a frozen `test_intents.json` request.
- Regression checks verify that the exact R06 wording and the hard-coded port-443 clarification are absent.
- Full offline test suite: **293 tests, OK; 5 skipped**. The skipped tests are live Batfish/parser checks that require the external service.

No live Ollama model evaluation was run as part of this patch. The benchmark must be rerun locally before comparing model scores.

## Controlled re-evaluation

From the project root, with Ollama and Batfish running:

```powershell
python .\evaluation.py --mode all --model llama3.2:3b --model llama3.1:8b-instruct-q8_0 --output evaluation_results_promptfix_v1.csv
```

This produces a new result file and preserves the earlier CSVs. Both models receive the same prompt, seed, context setting, and timeout.
