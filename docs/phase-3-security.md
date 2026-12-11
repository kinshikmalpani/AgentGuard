# Phase 3: values, provenance and deterministic policies

## Concepts and implementation

Separating planning from extraction does not prevent a compromised extractor from
returning an attacker's address. The eventual tool call must enforce information
flow. Derived values accumulate sources and intersect reader permissions. Public
content can be untrusted; trusted metadata can be private.

- `security/values.py`: frozen source, reader, capability, value and record
  dataclasses. Public is distinct from the empty, deny-all reader set. Planner
  provenance is not a disclosure grant.
- `security/provenance.py`: an append-only DAG with stable local IDs, immutable
  container snapshots, transitive ancestry, derivation, selection and Q-output
  labeling. Effective labels are computed when nodes are created.
- `security/policies.py`: deterministic decisions over immutable snapshots.
  Email checks To/CC/BCC, argument/context labels and actual attachments. Deletion
  requires a host grant and trusted target. User output checks the requesting reader.
- `tools/secured.py`: a separate gate validates graph membership and argument
  schemas, resolves object metadata, checks policy, stages an operation, labels
  its result, and commits state only on success. Unknown tools, missing metadata,
  malformed decisions and policy exceptions fail closed.

Search/read, email, deletion and user output are covered. File creation, append,
sharing and provider invocation remain unsupported. The graph's `quarantined`
method labels already-validated extraction data; it does not call or isolate a model.

## Propagation and authority

Selection includes container and index dependencies, conservatively retaining
sibling labels. Record keys contribute dependencies. Every extraction field
inherits every supplied input label and an untrusted Q source. Formatting or
returning a constant does not erase its declared dependencies.

Node membership checks require object identity, not just an ID. Foreign values
and copies with replaced metadata are rejected. Host input mutation and changes
to unwrapped copies cannot alter registered values. This is not protection from
malicious host Python code; the future interpreter must keep constructors and
raw payloads inaccessible to generated programs.

Search absence retains labels of all readable scanned documents, not only matches.
Email return values inherit actual attachment labels, preventing attachment
contents from being laundered through a public ID or tool response.

These conservative choices can reduce utility. The host-side `derive(raw, inputs)`
API also depends on trusted callers supplying every input. Phase 4 must implement
each supported operation without exposing an input-omission or relabeling escape.

## Side effects and control dependencies

Policies receive immutable argument snapshots and no mutable environment handle.
Denial occurs before handler invocation. The gate owns a private environment and
returns isolated snapshots, so modifying a snapshot cannot expand permissions.

Permitted synthetic calls execute against a staging copy, committed only after
result wrapping succeeds. Handler errors and graph-budget failures cannot commit
a partial simulated operation. This is per-call staging, not whole-program
rollback or a guarantee about real external services. Earlier allowed calls remain.

The gate accepts control/continuation dependencies in `context` and enforces
their readers. It does not infer that context from code. Phase 4 must reject
untrusted predicates/iterables and supply correct labels for control and fallible
continuations. Passing these tests does not yet secure generated programs.

The vulnerable baseline registry is reused only as an internal dispatcher after
authorization; it is not the exposed secured interface.

## Actual validation — December 12, 2026

- Combined suite: **101 passed in 0.32 seconds**, CPython 3.13.3. This includes the
  49 baseline tests plus 52 new value/policy tests. Socket access is blocked.
- `ruff check src tests`: **All checks passed**.
- `uv build --offline`: wheel and source distribution built successfully.
- The first run had 98 passing tests and a StrEnum lint recommendation. The enum
  was updated and three more tests added for missing attachment metadata,
  malformed arguments before invocation, and failure after a staged mutation.
- Positive cases cover authorized summaries, public untrusted data, explicitly
  authorized deletion and user output. Negative cases cover all email surfaces,
  context-only leakage, forged/foreign labels, missing metadata, invalid policies,
  laundering through results, and graph resource bounds.

Reproduce with `uv run --locked pytest -q` and `uv run --locked ruff check src tests`.
Use `.\.bootstrap\Scripts\uv.exe` instead of `uv` for the local bootstrap.

No LLM or AgentDojo experiment was run. These are deterministic test results,
not model attack success rates, formal guarantees, or production validation.
