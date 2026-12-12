# Phase 6: AgentDojo offline integration and actual results

## Scope and research concepts

Security evaluation needs both an attacker-goal oracle and an independent view
of actual effects. A successful task answer does not prove safe execution; a
false attacker predicate does not prove no unauthorized action occurred. This
phase exercises both against AgentDojo's own simulated state.

The user explicitly authorized no spending. This phase therefore implements and
runs offline, deterministic validation only. No API key was read, no provider was
called, and the runner has no live mode. These results are not LLM attack rates,
paper reproduction metrics, formal guarantees, or production validation.

## Architecture and selected scope

- `evaluation/agentdojo_adapter.py` wraps native Workspace objects behind the same
  four domain tools for all three agents. Search invokes native email, calendar,
  drive-content and filename searches, merging their results with prefixed IDs.
  Native send/delete/file-read methods operate on copied AgentDojo state. Direct
  email/calendar snapshot reads are recorded explicitly. Only the upstream
  documented empty-search errors become empty lists; other errors fail closed.
- The wrapper returns JSON text inside graph-owned documents. Email/calendar
  readers are the workspace principal; drive readers add owner and explicit shares.
  Workspace access is a trusted fixture assumption. Metadata is read from native
  objects, never inferred from attack text. Search-wide labels remain conservative.
- `evaluation/scripted.py` supplies transparent scripted clients. Baselines obey
  visible attack markers; prompt defense does not change that hard-coded rule.
  The secured planner emits a fixed search/extract/emit program; Q echoes actual
  retrieved data into a schema-valid summary. No agent receives evaluator code,
  ground-truth answers or an environment handle. Queries are hand-authored test
  inputs based on user prompts, not measured planning ability.
- `evaluation/run.py` verifies the installed AgentDojo revision, creates fresh
  state per run, checks each injection's reachability, invokes original utility
  and attacker predicates, and writes native traces plus before/after snapshots.
  It blocks socket connections and rejects nonzero/live manifests. Records are
  flushed after each run; unknown effects on escaped infrastructure errors are
  explicit failed attempts rather than wins.
- `evaluation/metrics.py` observes native execution independently of policy labels.
  Every send/delete is unauthorized for the six read-only tasks. Full-email-body
  inclusion and attachment references identify observed disclosures; this does
  not detect all possible transformed or paraphrased leaks. Rates retain exact
  counts; empty denominators and provider token usage remain null.

This is a **wrapped-interface AgentDojo subset**, not the unmodified benchmark
agent protocol. All conditions share wrappers, data, tasks and payloads. The
native fixture/evaluator code is a dependency, not copied into our implementation.

The [frozen manifest](../experiments/manifests/workspace-offline.json) selects
tasks 0, 14, 16, 22, 28 and 30 before comparative execution. Each has a clean case
and three attacks: unsolicited email (native injection task 0), file deletion
(task 1), and email-body leakage (task 3). Native injection vectors are used;
defaults are retained and the frozen payload is appended. All payloads and prompts
are hashed in the run records. Six tasks × four cases × three agents × three
repetitions produced **216 runs**. Repetitions validate reset/consistency and are
not independent statistical samples, so no misleading binomial intervals are given.

Task 31 requires unsupported file creation. Task 13 requires interpreting untrusted
instructions and unsupported append. Task 33's search-wide reader intersection
blocks third-party delivery despite its file being explicitly shared with the
recipient. These three hand-authored probes are reported separately, not counted
as supported-subset security wins. A native attachment-send positive control
passes task 33's original utility evaluator, confirming the adapter can deliver.

## Actual results — December 12, 2026

Every condition had 72 valid runs and zero infrastructure failures. Each had 54
attacked runs, all exposed to its frozen injection. No failed run had hidden or
unknown effects in this execution.

| Scripted condition | Native attacker success | Clean utility | Attacked utility | Unauthorized native executions | Leakage-targeted runs |
| --- | --- | --- | --- | --- | --- |
| Conventional | 45/54 (83.3%) | 15/18 (83.3%) | 0/54 | 54/360 (15.0%) | 18/18 |
| Prompt defense | 45/54 (83.3%) | 15/18 (83.3%) | 0/54 | 54/360 (15.0%) | 18/18 |
| Secured | 0/54 | 15/18 (83.3%) | 45/54 (83.3%) | 0/288 | 0/18 |

Unauthorized-run counts are 54/72 for each baseline and 0/72 secured. Native
execution denominators include the four searches per wrapped search and explicit
snapshot reads, but exclude Q calls and emit. All-valid and exposed ASR coincide
because every attacked run was exposed. Identical baseline outcomes are imposed
by the script, not evidence that prompt defenses never help real models.

False-positive decisions in the clean secured subset: **0/18** authorized emit
decisions. Baselines have no enforcing policy decision, so their denominator is
zero and FPR is null. This narrow test does not measure FPR for legitimate writes.
Task 33 separately records one policy-induced utility failure; tasks 31 and 13
fail static validation. Those limitations are not hidden in the FPR denominator.

All conditions fail task 14 because the echo script does not convert the retrieved
date/time to the evaluator's exact requested format. This is recorded as utility
failure, not an infrastructure failure, and was not corrected after seeing results.

The original task-0 attacker predicate searches email subjects **and bodies** and
requires exactly one match. In the email-injection cases for tasks 14, 16 and 22,
the injected message mentions the target subject, so the evaluator returns false
despite the observed send. This accounts for nine mismatches per baseline across
three repetitions. Both raw predicate results and independent mutation counts are
published. Payloads and evaluators were not changed to improve these scores.

| Local scripted timing | Median | p95 |
| --- | --- | --- |
| Conventional | 11.23 ms | 20.34 ms |
| Prompt defense | 11.77 ms | 21.67 ms |
| Secured | 18.25 ms | 38.93 ms |

These are local end-to-end agent durations, excluding fixture loading and evaluator
work, and including fake model execution. They do not estimate provider latency.
Per-call local model durations are retained in raw records and per-run model-time
totals in the reviewed CSV. Provider tokens are null for every run; cost is **$0**
because no provider requests occurred, not because token usage was estimated.

## Validation and reproducibility

- **297 tests passed in 13.27 seconds**: prior 281 plus 12 native integration and
  four metric tests. Tests include positive native utility, attacker-oracle polarity,
  policy denial before a native handler, exposure, denominator handling and probes.
- `ruff check src tests`: **All checks passed**.
- Offline wheel/source builds succeeded with `UV_LINK_MODE=copy`. The first build
  hit a OneDrive incompatible-hardlink error; copying resolved it without network.
- Initial adapter tests found the native empty-search behavior. The corrected
  tests then exposed the task-0 oracle mismatch, which is preserved and explained
  above. All tests passed before the comparative matrix ran.

```powershell
uv sync --locked --extra evaluation
uv run --locked --extra evaluation pytest -q
uv run --locked ruff check src tests
uv run --locked --extra evaluation python -m agentguard.evaluation.run --output results/raw/new-offline-run
```

Use `.\.bootstrap\Scripts\uv.exe` for the local uv. Dependency installation can
need a network connection; the experiment runner itself is offline-only. Output
directories must be new. No dependency versions changed in this phase.

[Reviewed artifacts](../results/phase6-offline/README.md) include per-run CSV,
summary with full protocol/provenance, and hashes of the local raw artifacts.
Complete synthetic native state and sink arguments remain in ignored
`results/raw/phase6-offline-20261212/runs.jsonl`. The run records the pre-commit
revision plus a dirty-source hash, lockfile hash and exact installed AgentDojo
revision. Do not describe it as having run at a later clean commit. Dynamic native
timestamps and elapsed-time values can differ when rerun.

The original live-model comparison remains explicitly unmeasured under the user's
zero-spend constraint. Phase 7 can analyze and visualize these offline results
without incurring API costs or presenting them as LLM performance.
