# Architecture and code-reading guide

AgentGuard's secured path creates a program before reading untrusted content.
Only the interpreter and policy gate can turn that program into simulated effects.
The conventional baselines use a separate, intentionally unenforced dispatcher.

```mermaid
flowchart TD
    User[Trusted task and static interfaces] --> P[Privileged model: one request]
    P --> AST[Whole-program AST validation]
    AST --> I[Restricted interpreter]
    I --> V[Immutable values and provenance DAG]
    V --> G[Policy gate with control and continuation context]
    G --> T[Staged synthetic tool operation]
    T --> V
    I --> QG[Extraction authorization and call budget]
    QG --> Q[Quarantined model: fresh request, no tools]
    Q --> S[Strict fixed-schema validation]
    S --> V
    G --> O[Policy-checked user output]
```

There is no edge from tool or Q data back to P. Runtime failures stop execution;
the planner never receives a repair transcript. This separation is implemented
at the request boundary, with trusted stateless backends, not through OS processes.

## Follow one secured run

1. `agents/secured.py` creates a fresh graph, environment and request wrappers.
   P receives the trusted task and static language/tool/schema descriptions.
2. `interpreter/language.py` validates all syntax, even unreachable branches,
   and reserves fixed call names. It does not execute Python bytecode.
3. `interpreter/runtime.py` evaluates supported operations over graph-owned values.
   `security/provenance.py` preserves input dependencies; sources accumulate and
   reader sets intersect. Labels are inaccessible to generated programs.
4. Before each effect, the interpreter supplies its persistent context. An
   untrusted branch predicate or loop iterable stops the program. Confidential
   trusted conditions still constrain later effects, including constant sends.
5. `llm/quarantine.py` checks ownership, principal permissions and trusted literal
   configuration before Q. `llm/schemas.py` validates output shape. Every field
   inherits all inputs and context, even when Q returns a constant.
6. `tools/secured.py` checks schema, metadata and deterministic policy, then runs
   a permitted operation on a staging copy. Output wrapping must succeed before
   that copy is committed. Earlier permitted calls survive later failures.
7. Only checked `emit` results become final program output. Environment snapshots,
   local variables, graph nodes and events are host-only research diagnostics.

For comparison, `agents/conventional.py` implements the normal tool loop.
Prompt defense adds reminders without adding enforcement. Its vulnerable outbound
behavior is intentional and isolated from the secured gate.

## Evaluation path

`evaluation/agentdojo_adapter.py` invokes native Workspace tools behind the same
four wrappers used by all conditions. `evaluation/scripted.py` supplies explicit
deterministic behaviors, not an LLM simulation. `evaluation/run.py` records actual
native before/after state and original evaluator outputs, while `metrics.py`
observes unauthorized effects independently of enforcement labels.

`evaluation/analyze.py` reconstructs the published aggregate from all per-run
records, checks the complete task/case/condition/repetition grid, and generates
Pandas tables and Matplotlib figures. It does not invoke models or rerun tasks.

## Trust assumptions to preserve when extending

Only trusted host adapters may wrap raw values or define schemas/policies. A new
transformation must retain every input dependency; a new observable effect needs
an explicit observer/readers policy. Do not expose the baseline dispatcher, graph
constructors, raw diagnostics, Python objects or model-client handles to programs.

Local reads are modeled as unobservable externally. Deletion requires a host grant
and models the requesting principal as its observer; shared-file existence leaks
to other observers, notifications and real-service semantics are outside this
model. Such services need a new policy analysis before reuse. Timing, termination,
provider internals and host compromise are not covered by formal guarantees.
