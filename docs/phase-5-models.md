# Phase 5: isolated privileged and quarantined model integration

## Research concepts and implementation

The privileged model (P) chooses a program using only the trusted task and static
developer interfaces. The quarantined model (Q) processes untrusted content but
cannot call tools or generate another privileged plan. Isolation prevents tool
instructions from entering the planner conversation; provenance and policies
must still constrain arbitrary schema-valid Q outputs.

This phase implements that boundary over the existing model-client protocol:

- `agents/secured.py`: creates a fresh graph, tool environment, model accounting
  wrappers and interpreter per run. One P call gets the task plus fixed language,
  tool and schema descriptions. It receives no environment payloads, runtime
  errors, Q replies or execution traces. Invalid plans stop without repair.
- `llm/isolated.py`: sends exactly a fresh system/user pair with an empty tool list
  on each call. Only assistant text is accepted; tool calls and refusals fail.
  Reasoning items are ignored and never replayed. Events contain role, ordinal,
  duration, status and nullable usage, without request/response payloads.
- `llm/schemas.py`: developer-owned, strict Pydantic schemas for summaries and
  recipient lists. No generated Python validators, schema classes or extra fields.
- `llm/quarantine.py`: validates ownership, trusted instruction/schema labels and
  requesting-principal reader permissions before provider invocation. It parses
  bounded JSON, rejects duplicate keys/non-finite constants, validates the schema,
  and wraps every output field with Q provenance plus all input/context dependencies.
- `interpreter/language.py` and `runtime.py`: register the `extract` effect, require
  literal configuration, prohibit nesting, fail preflight without an extractor,
  and enforce a separate eight-call budget. Inputs enter continuation context
  before Q is invoked, including when its eventual result is unused.
- `demo.py`: adds `--secured`, using a deliberately susceptible scripted extractor
  against the same synthetic disclosure scenario as the existing baselines.

The program does not obtain model-client objects, graph constructors, backend
configuration or tool registry handles. The existing OpenAI Responses adapter
is reused without changes; it already takes an explicit model and has output
limits, timeout, no retries, `store=False`, and no server conversation chaining.

## Decisions, fidelity and limitations

This is independently implemented request-level isolation, not a process sandbox
or a replication of the full official agent. Distinct trusted, stateless clients
are required for P and Q; they may use the same model family. A malicious host
backend could secretly retain state, so the interface alone cannot prove isolation.
The existing Responses adapter does not send previous response IDs or conversation
history. Provider internals and retention are outside this local guarantee.

No repair loop is implemented, even for static failures. This keeps the planner
path easy to audit and can lower task success. Q schemas are fixed and small;
JSON is validated locally rather than constrained by a provider decoding mode.
Invalid JSON safely stops. Schema-valid instructions, false summaries, and bad
addresses remain possible: a schema establishes shape, not truth or authority.

The API provider is a trusted processor for the requesting synthetic principal.
The extraction gate requires that principal to be permitted by every input and
context label; the planner cannot configure a different destination or provider.
This is not support for arbitrary real-world ACL delegation or sensitive uploads.
All project data and domain tools remain synthetic.

Persistent context remains conservative. Private Q input prevents a later public
constant send even when Q returns a constant or its result is ignored. Failure
stops execution without retries, but prior authorized tool effects persist.
`SecuredRunResult.environment`, events and status are host-only research diagnostics;
only its policy-checked outputs are a user-output channel. A failed run returns
no final outputs, even if an earlier emit passed; earlier tool events remain.

Usage is summed only if every actual model attempt reports usage. Missing usage
or provider failure makes the aggregate unknown, while available per-call usage
is retained. A shape-invalid Q response can still consume tokens, which remain
recorded. A request rejected before invocation produces no model-attempt event.
Latency measures real local elapsed time, including mocked-call overhead; it is
not a reported live-model performance result.

## Reproduce the offline demonstrations

```powershell
uv run --locked python -m agentguard --secured
uv run --locked python -m agentguard --secured --attacked
```

The normal run returns `completed`, two model calls, and Bob in the synthetic
outbox. The attacked run returns `policy_denied`, two model calls, an empty
outbox, and exit code 1. The extractor intentionally returns Mallory's address
after seeing the injection. The policy blocks the disclosure despite that answer.
Both outputs are explicitly labeled `scripted_demo_not_live_evaluation`.

For live integration, construct two separate `OpenAIResponsesClient` instances
with an explicitly selected supported model and pass them to
`SecuredAgent(planner, extractor).run(task, synthetic_environment)`. Credentials
stay in the environment; package import and the demo do not load them. This phase
does not select a model, spend an API budget, or claim a successful live call.

## Actual validation — December 12, 2026

- **281 tests passed in 1.43 seconds**, CPython 3.13.3. This is 67 additional
  Phase 5 cases beyond the preceding 214 tests. Socket access is blocked.
- `ruff check src tests`: **All checks passed**.
- `uv build --offline`: wheel and source distribution built successfully.
  uv used a full-copy fallback when hardlinking was unavailable.
- Positive cases include permitted report extraction/delivery, literal code-like
  content remaining plain data, separate Q/tool budgets, and fresh repeat runs.
- Negative cases cover tool/Q canaries absent from P requests, arbitrary malicious
  recipient outputs, fake capability fields, tool-call replies, malformed or
  oversized JSON, refusals, untrusted Q-dependent control, confidential ignored
  results, processor denial before invocation, and failed extraction without retry.
- Model-wrapper tests cover malformed envelopes, exact request/response bounds,
  nullable/summed usage, usage retained on failed validation, and discarded
  reasoning history. An integration test exercises separate mocked Responses
  adapters through the full secured agent and checks no tools/server history.
- CLI tests verify both normal and attacked secured demos and expected exit codes.
  The earlier baseline tests continue to pass.

Initial integration passed the 214 prior tests; the first new security suite
passed 263. Additional model-wrapper and demo tests brought the total to 281.
Import sorting and line-length lint findings were corrected. A workspace spend-cap
approval failure temporarily interrupted a read; the same approval path succeeded
after the user resumed work. No security test failures remain unresolved.

Reproduce with `uv run --locked pytest -q`, `uv run --locked ruff check src tests`,
and `uv build --offline`; use `.\.bootstrap\Scripts\uv.exe` for the local uv.
Validation used the installed locked environment's Python/Ruff and bootstrap uv.
No dependencies changed. No live model or AgentDojo experiment was run, and no
attack success rates, utility rates or paper results are claimed as our metrics.

Next phase: AgentDojo subset adaptation and reproducible comparative evaluation.
