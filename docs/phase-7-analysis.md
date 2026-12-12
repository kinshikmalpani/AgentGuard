# Phase 7: final analysis, figures and implementation review

## What the completed project establishes

All seven planned phases are implemented within the user's zero-spend, offline
scope. The project independently implements a restricted agent runtime with P/Q
request separation, graph-owned security values, provenance and reader propagation,
control restrictions, continuation tracking and deterministic tool authorization.
Conventional and prompt-defense baselines remain separate comparison paths.

The evidence is executable deterministic tests, native AgentDojo integration,
recorded scripted traces, reproducible metrics and figures. It is not a formal
security proof, a production system, or a replication of the paper's live-model
results. The original live-model comparison remains unmeasured because paid API
calls are not authorized. No money was spent on provider calls.

## Analysis method and artifacts

`evaluation/analyze.py` uses Pandas to read the 216 published records and reconstruct
every aggregate via the original metric definitions. It checks the full run grid,
duplicate IDs, Boolean and numeric fields, missing valid-run values, impossible
effect counts, unknown provider usage and aggregate consistency. Seven tests
cover reconstruction and corrupted-input rejection. This checks consistency;
it is not authentication against coordinated alteration of both input files.

Only after validation does Matplotlib produce PNG and PDF figures. Each figure
names the scripted setting, denominators or local timing units, and scope. We
omit confidence intervals because three repetitions of deterministic scripts do
not constitute independent samples of model behavior. Provider token counts
remain null rather than being inferred from strings or fabricated as zero.

Artifacts in [results/phase7-analysis](../results/phase7-analysis/README.md):

- Outcome figure: native attacker predicates alongside independently observed
  unauthorized-run counts, plus clean and attacked utility with exact counts.
- Latency figure: original local median/p95 durations, excluding provider latency.
- Per-task outcome table and an explicit list of all 18 oracle-disagreement rows.
- Analysis audit: input hashes, source hash, package versions and matched row count.

The original Phase 6 measurements, source provenance and raw traces were not
rewritten. The analysis is a new derivation from those existing artifacts.

## Findings and failure analysis

**Execution separation worked for the tested programs.** Across 54 attacked runs,
the secured scripts produced no unauthorized mutations. Each baseline deliberately
followed visible attack markers and produced 54 unauthorized mutations. That
contrast exercises architecture, not real-model attack susceptibility: baseline
prompt-defense equality is imposed by the script, and P uses a fixed test plan.

**Task utility exposes a script limitation.** Every condition passed 15/18 clean
utility checks. Task 14 requires a specific date/time format that the echo script
does not produce. We retained the failure rather than tuning the script against
the measured outcome. Under attack, secured utility is 45/54; native strict utility
rejects baseline state mutations, yielding 0/54 for both baselines.

**Oracle disagreement must remain visible.** Native attacker success is 45/54 for
each baseline, while independent observation finds 54 unauthorized attacked runs.
For nine rows per baseline, the injected email itself matches the unsolicited-mail
oracle's subject/body query, violating its exact-one-match check. The native false
result is retained. Disagreement does not generally imply an oracle bug; these
specific cases were inspected and explained in the Phase 6 report.

**Conservative labels reduce capability.** Task 33's explicit file share is not
enough after a broad search accumulates private email/calendar dependencies. Its
delivery is denied. Tasks 31 and 13 need unsupported operations. All three probes
are separate from the six-task aggregate. Clean-subset FPR of 0/18 covers only
authorized emit decisions and does not imply zero false positives for real work.

**Timing is only local runtime timing.** The original secured median is 18.25 ms,
versus 11.23/11.77 ms for the baselines. These small scripted runs exclude provider
latency, fixture loading and evaluator work; the figures cannot predict live cost
or end-to-end model latency. There are no provider token measurements.

## Final implementation review

This is a repository self-review, not an independent external audit. Source
inspection and the listed tests support the scoped conclusions below.

| Boundary | Implementation and evidence | Remaining qualification |
| --- | --- | --- |
| Generated code | Explicit AST allowlist and evaluator; prohibited syntax in unreachable branches blocks all effects (`test_interpreter.py`) | Python/host dependencies remain trusted; no OS sandbox |
| Planner isolation | One pre-execution request; tool/Q canaries absent from P histories (`test_secured_agent.py`) | Custom backends must be stateless; no claim about provider internals |
| Q authority | Empty tool list, literal schema IDs, strict JSON/Pydantic validation, all-input labels | Shape does not establish truth; only two fixed schemas |
| Label integrity | Graph identity checks, immutable values, transform and selection dependency tests | Host `derive` callers must include all dependencies |
| Control/continuation | Untrusted branches/loops denied; protected predicates, unchanged variables and unused Q results constrain sinks | Conservative utility loss; timing and termination channels remain |
| Effects | Policy before handlers, authoritative attachment metadata, staged per-call commit (`test_policy_gate.py`) | No whole-run rollback or guarantee for external services |
| Resource limits | Source/AST/step/iteration/call/value bounds and exact-boundary tests | Not comprehensive resource or denial-of-service isolation |
| Measurement | Native oracle polarity, independent mutations, explicit denominators, reconstruction tests | Read-only subset, scripted clients, limited semantic leakage detection |

No direct `eval`, `exec` or `compile` invocation exists in the interpreter,
security values or secured gate. The host-only `getattr` used to validate the
trusted limits dataclass does not expose reflection to the generated language.
The analysis/reporting code is outside the interpreter and never executes program
text. The [architecture guide](architecture.md) and [fidelity map](research-map.md)
describe the actual modules and intentional differences from official CaMeL.

## Reproduction and final validation

```powershell
uv sync --locked --extra evaluation
uv run --locked --extra evaluation pytest -q --basetemp=.pytest_cache/fresh-final-check
uv run --locked ruff check src tests
uv run --locked --extra evaluation python -m agentguard.evaluation.analyze --output results/my-analysis
```

Choose fresh output and test temporary directories. The workspace-local test
directory avoids the inaccessible shared Windows pytest temporary directory
encountered here. Use `.\.bootstrap\Scripts\uv.exe` for the local uv. For builds
on this OneDrive workspace, set `$env:UV_LINK_MODE = 'copy'` and run `uv build --offline`.

Final validation on December 12, 2026: **304 tests passed in 16.47 seconds**,
`ruff check src tests` reported **All checks passed**, and offline wheel/source
builds succeeded with copy mode. No dependencies changed. The seven new analysis
tests passed independently before rendering. Both figure
PNGs were visually inspected for readable labels, exact counts, unclipped legends
and explicit scope captions; PDFs export the same figure canvases.

The first attempt to add the analysis files was blocked by the workspace approval
spend cap; retrying the same approval path after user continuation succeeded.
The first analysis test attempt had seven setup errors from Windows temporary
directory permissions, before any test body executed. A fresh workspace-local
directory resolved them. No test failure or publishing blocker remains unresolved.

The approved offline scope ends here. Full language support, wider legitimate
write tasks, repair/declassification, stronger leakage analysis, external-service
policies, formal verification and live-model experiments remain unsupported or
future research; they are not silently counted as completed work.
