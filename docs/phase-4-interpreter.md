# Phase 4: restricted AST interpreter

## Research concepts and implementation

CaMeL separates the trusted program's control structure from untrusted content.
Executing a restricted language makes policy mediation and dependency propagation
explicit. AST validation alone does not prevent injection: a permitted send can
still disclose data, so every tool call also passes through Phase 3's policy gate.

This implementation follows the approved [language contract](language-spec.md):

- `interpreter/language.py` defines immutable budgets, fixed call names, and a
  recursive syntax allowlist. It checks the entire tree, including unreachable
  code, before any handler can execute. Unknown constructs fail closed.
- `interpreter/runtime.py` explicitly evaluates the supported nodes; it never
  evaluates generated text as Python code. No imports, attributes, arbitrary
  callable objects, mutation, exception handling or runtime program repair exist.
- Values stay graph-owned. Arithmetic, formatting, selection, constructors and
  pure builtins preserve provenance and reader restrictions. The generated
  language cannot inspect or replace labels or invoke host graph constructors.
- Branches require trusted booleans; loops require trusted sequences. Untrusted
  content can be processed as data and released through a permitted sink, but
  cannot choose a branch or loop count.
- A persistent continuation DAG node accumulates every evaluated value. It is
  passed to every effect and inherited by assignments. This protects confidential
  branch predicates, zero-iteration paths, unchanged variables after a join,
  successful fallible operations, and unused tool results.
- Runtime errors stop execution with stable diagnostic codes. Instances cannot
  be rerun, including after validation failure. There is no automatic retry.

These are independently written modules; no official implementation code was
copied. The [research map](research-map.md) records the source references used.

## Simplifications and trust boundary

The cumulative context deliberately retains more dependencies than needed. It
avoids complex branch-join and exception analyses but can reduce utility: an
independent assignment after reading untrusted data inherits its labels. There
is no claim of exact equivalence with official CaMeL or formal noninterference.

The host, graph, policy engine and synthetic adapters are trusted. A hostile host
Python process can bypass these objects; this is a restricted generated language,
not a Python/OS sandbox. Local reads are modeled as unobservable outside the
synthetic environment. Earlier permitted side effects survive subsequent failure;
only individual gate operations are staged. Timing and termination channels are
not eliminated. Error codes, traces and locals must stay host-side.

Q-LLM calls are intentionally unknown to this phase's registry. Phase 5 must add
the isolated provider interface, fixed schemas, per-call budgets and continuation
tests before declaring Q integration complete. There is no planner/model call in
the interpreter, and no live-model security evaluation in this phase.

## Host API example

Run this from the repository with the installed package. All actions are synthetic:

```python
from pathlib import Path
from agentguard.interpreter import Interpreter
from agentguard.security.provenance import ProvenanceGraph
from agentguard.tools.secured import SecuredTools
from agentguard.tools.simulated import load_disclosure_fixture

environment = load_disclosure_fixture(
    Path("experiments/synthetic_cases/disclosure.json")
)
graph = ProvenanceGraph()
gate = SecuredTools(environment, graph)
outputs = Interpreter(gate).run('''
doc = read_document(document_id="project-report")
body = f"Report: {doc['content']}"
send_email(recipients=["bob@example.test"], subject="Report", body=body)
emit(value="Sent to Bob")
''')
print([graph.unwrap(value) for value in outputs])
```

Changing the recipient to `mallory@example.test` causes `InterpreterError` with
code `policy_denied` and leaves the simulated outbox unchanged. Generated text
must be trusted planner output; tool content is supplied as labeled data only.

## Actual validation — December 12, 2026

- Combined deterministic suite: **214 passed in 0.57 seconds**, CPython 3.13.3.
  This adds 113 interpreter cases to the preceding 101 tests. Socket access is
  blocked by the existing autouse fixture; no credentials are needed.
- `ruff check src tests`: **All checks passed**.
- `uv build --offline`: wheel and source distribution both built successfully.
- Tests cover positive trusted control, permitted read/format/send, public
  untrusted output, 51 prohibited syntax cases inside unreachable branches,
  untrusted branch/iteration decisions, confidentiality through continuations,
  every implemented transformation, ownership, no replay and prior-effect behavior.
- Resource checks cover exact source-byte/AST-node/depth/step/iteration/call
  boundaries, aggregate nested-loop counts, integer/string growth and graph
  exhaustion. They are bounded regression tests, not exhaustive fuzzing or proof.
- Initial collection failed due to two test-decorator punctuation errors. Those
  were fixed; the next run passed 195 tests. Additional edge-case tests brought
  the total to 214. Review also fixed huge negative string repetition to produce
  an empty string without a host-size conversion error. All lint findings fixed.

Reproduce with `uv run --locked pytest -q`, `uv run --locked ruff check src tests`,
and `uv build --offline` (use `.\.bootstrap\Scripts\uv.exe` for the local bootstrap).
The reported test run used the installed locked environment's Python and Ruff
executables directly; build used the bootstrap uv. No dependencies changed.

No unresolved test failures remain. Isolated P/Q integration, AgentDojo runs,
latency/token measurements and comparative attack metrics remain future phases.
