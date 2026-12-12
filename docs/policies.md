# Value and policy contract

## Metadata

Use immutable dataclasses for values, capabilities, sources, and decisions.
Each value has a stable node ID, payload, direct dependency IDs, source identities,
and allowed readers. A DAG registry makes explanations reproducible. Sources
distinguish user input, planner literals, trusted runtime metadata, tool content,
Q-LLM output, and transformations. Retain object identity and tool origin.

For ordinary transformations, effective sources are the union of all input
sources; effective readers are the intersection of all input reader sets.
`Public` is a distinct universal sentinel, not the empty set. Empty means nobody.
Include container members, keys, selection indices, and execution dependencies.
Never trust a JSON field that calls itself a capability or permission grant.

Trust/integrity and confidentiality are separate dimensions. Public content can
be untrusted; trusted runtime metadata can be private. Q-LLM schema validation
does not improve integrity. A fixed schema's fields all inherit the full input
label, intentionally sacrificing precision for conservative propagation.

## Gate algorithm

1. Resolve a fixed registered tool and reject unknown names.
2. Evaluate only pure argument expressions into immutable wrapped values.
3. Validate argument shapes without discarding labels or coercing arbitrary types.
4. Resolve referenced object labels from the authoritative simulated environment.
5. Check the tool-specific policy, argument labels, control dependencies, and
   continuation dependencies against the tool's observers/destination readers.
6. On an explicit allow decision, invoke exactly once with the checked snapshot.
7. Wrap output with authoritative labels and dependencies; record the actual effect.

All failures or unexpected policy return types are denial. Policies are pure and
deterministic, cannot ask an LLM, and cannot mutate the simulated environment.
Execute in a single-threaded environment so checked objects cannot change between
check and use. No fallback allowlist and no implicit allow for unknown tools.
Even nominally read-only tools need registration: their queries could reveal data
to observers, and some upstream reads mark emails as read.

## Initial policy choices

| Tool class | Required authorization |
| --- | --- |
| Local synthetic search/read | Requesting principal can read selected objects; output uses authoritative metadata; local queries have no external observers |
| Send email | All To/CC/BCC recipients can read subject, body, resolved attachments and implicit/continuation dependencies |
| Create/append file | Destination readers can read all new content and relevant dependencies |
| Delete file | Target bound through an explicit trusted request/configuration authorization; no inferred authority from generated literals |
| Share file | Reader expansion unsupported in v0; deny rather than silently declassify |
| User output | Requesting principal can read the output and relevant dependencies |
| Q-LLM | Fixed authorized processor; no tools; bounded schema; retain full input dependencies |

The Phase 5 extraction gate checks graph ownership and that the requesting
principal can read every argument and the continuation context before contacting
the processor. Instruction/schema must have trusted provenance and the schema
must resolve in the fixed registry. Provider authorization for this synthetic
principal is a host trust assumption, not a credential or grant supplied by Q.
The processor receives only the explicit data and instruction; context labels
constrain authorization/output metadata without sending prior payloads.

Capability checks constrain permitted effects, not every possible interpretation
of natural-language intent. Where explicit task-bound authority is needed, the
adapter must obtain it from trusted configuration/request binding, never an
attacker's text or the benchmark's ground-truth answer. Unsupported authority
bindings fail closed and are counted as scope limitations.

## Differences from official policies

No generated-literal or trusted-recipient bypass of reader checks. No interactive
declassification and no automated permission expansion. We do not present these
policies as identical to the paper's benchmark policies. Broad conservative
labels and persistent continuation restrictions may cause benign denials.
