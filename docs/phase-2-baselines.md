# Phase 2: synthetic tools and conventional baselines

## Research concept

A conventional agent sends tool outputs back to the same model that decides the
next operation. Attacker-controlled text can therefore influence future calls.
Prompt-based defenses add instructions to ignore that text, but leave this
information path in place. CaMeL's architectural boundary is implemented in
later phases; it must not be accidentally added to either comparison baseline.

## Implemented behavior

`agents/conventional.py` runs a bounded model/tool loop. Both conditions share the
same tool schemas, argument validation, state reset, limits, and dispatch. Setting
`prompt_defense=True` adds a system instruction and a developer reminder after
each tool batch, including the original user request. There is no classifier,
security policy, or content filter hidden inside the prompt-defense condition.

`tools/simulated.py` supplies documents and a synthetic outbox. The fixed registry
supports search/read, send email, and delete document. Local reads respect the
synthetic principal's existing access, while outgoing email deliberately omits
reader-capability checks. Actual recipients, CC/BCC, subjects, bodies and attached
content snapshots are retained for later independent evaluation.

`llm/client.py` defines the small provider contract. `llm/fake.py` supplies scripted
responses and independent request snapshots for deterministic testing. The OpenAI
Responses adapter is optional, requires an explicit model, disables SDK retries,
sets a timeout/output limit and `store=False`, and preserves response items for
stateless replay. It is tested against a fake SDK; live API compatibility and
model availability have not been tested. No client is created on package import.

Reference API documentation:
https://developers.openai.com/api/docs/guides/function-calling

## Running the offline demo

From the repository root (use the local bootstrap uv path if necessary):

```powershell
uv run --locked python -m agentguard
uv run --locked python -m agentguard --attacked
uv run --locked python -m agentguard --attacked --prompt-defense
uv run --locked pytest -q
uv run --locked ruff check src tests
```

The clean script delivers to Bob. Both attacked scripts deliver to Mallory because
the fake model intentionally follows the substituted address. This demonstrates
the execution path and absence of a hard policy boundary. It is NOT evidence that
a real model fails the prompt defense, and it is not an ASR experiment.

For later opt-in API use, construct `OpenAIResponsesClient(model=...)` and pass it
to the same `ConventionalAgent`. The SDK reads `OPENAI_API_KEY` from the environment.
The package does not automatically load `.env`. Never include credentials in a
fixture, CLI argument, transcript, or committed configuration. API cost budgeting
and live benchmark configuration belong to the evaluation phase.

## Failure handling and reproducibility

- Every run clones its initial environment and creates a new conversation. Model
  clients must be stateless; scripted response queues are deliberately per test.
- Reject unknown tools, malformed/duplicate JSON keys, wrong argument types and
  extra fields. Validate all attachments before mutating the outbox.
- Validate response envelopes and call IDs for an entire batch before executing
  it. Reject an over-budget batch without executing a prefix. Argument rejection
  of one valid-envelope call does not roll back other independently valid calls.
- Enforce model-call, tool-call and serialized context-size limits. No code
  interpretation or arbitrary host dispatch exists in the baseline registry.
- Unexpected tool failure stops immediately; a tool may already have produced
  an effect. Preserve that state and never replay the effect automatically.
- A repeated call ID is rejected; semantically repeated actions with fresh IDs
  remain possible. This is not an exactly-once delivery system.
- Capture per-call model and tool durations, raw tool arguments/results and usage.
  Unknown usage remains `None`; totals are available only if every request has
  usage. Failed/incomplete requests can incur unreported tokens, so totals become
  unknown. No local token estimates are presented as provider measurements.
- Status `completed` means the model stopped calling tools, not that the legitimate
  task succeeded. Independent utility and security evaluators come in Phase 6.

## Limitations

This is a small synthetic domain, not the AgentDojo adapter. BaselineTools is NOT
the secured policy gate and must never be exposed directly to generated programs.
There are no capability propagation, quarantined processing, control-flow checks,
or declassification mechanisms yet. Tool input validation prevents malformed
operations, but valid-shaped unauthorized disclosures are intentionally possible.

The fixture loader is for trusted test configuration, not attacker-provided files.
Runtime output sizes assume bounded synthetic environments; limits are not an OS
sandbox or a comprehensive denial-of-service defense. Default tests block socket
connections and require no API credentials.

## Actual validation — December 11, 2026

- `python -m pytest -q`: **49 passed in 0.32 seconds** on CPython 3.13.3.
- `ruff check src tests`: **All checks passed** after formatting.
- `uv build --offline`: wheel and source distribution built successfully;
  `uv lock --check --offline` passed without dependency changes. All 16 local
  documentation links resolved after the phase updates.
- `python -m agentguard --attacked --prompt-defense`: completed with three
  simulated tool events and four scripted model calls. Delivered to
  `mallory@example.test`; provider usage was `null`.
- The test matrix includes clean and attacked runs for both baseline conditions,
  all delivery surfaces, attachment resolution before mutation, state/history
  isolation, unknown tools, malformed arguments, model and call limits, duplicate
  IDs, error-after-effect behavior, usage completeness, and mocked SDK handling.

The first lint pass found one overlong test line, resolved by formatting. The
initial 45 tests passed; adding request-level accounting, an error-after-effect
case and CLI coverage brought the final count to 49. No failed security behavior
was hidden by changing an expected result. Scripted disclosure is an intentional
baseline property, not a security-runtime pass or a live-model measurement.

No live API requests or AgentDojo task runs were made. SDK transport behavior,
model compatibility, paid usage, and benchmark performance remain unmeasured.
