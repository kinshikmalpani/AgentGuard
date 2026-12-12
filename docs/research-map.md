# Research mapping and fidelity

Paper: [arXiv:2503.18813v2](https://arxiv.org/abs/2503.18813v2), June 24, 2025.
Reference [CaMeL revision](https://github.com/google-research/camel-prompt-injection/tree/f083b6b396399d3b3c7f2ddaf613a5945eaf32d8).
Official paths below refer to that revision. Local paths are relative to
AgentGuard's `src/agentguard/` directory and reflect the completed implementation.

| Mechanism | Official implementation | Actual local implementation |
| --- | --- | --- |
| P-LLM and isolated history | `src/camel/pipeline_elements/privileged_llm.py`: `PrivilegedLLM` | `agents/secured.py`, `llm/isolated.py` |
| Q-LLM and structured output | `src/camel/quarantined_llm.py`: `query_quarantined_llm` | `llm/quarantine.py`, `llm/schemas.py` |
| AST evaluation | `src/camel/interpreter/interpreter.py`: `camel_eval`, `parse_and_interpret_code` | `interpreter/language.py`, `interpreter/runtime.py` |
| Security-aware values | `src/camel/interpreter/value.py`: `CaMeLValue` and wrapped containers | `security/values.py` |
| Capabilities | `src/camel/capabilities/capabilities.py`: `Capabilities` | Immutable source/reader metadata |
| Transitive sources and readers | `src/camel/capabilities/utils.py`: `get_all_sources`, `get_all_readers` | `security/provenance.py` |
| Control dependencies | `interpreter.py`: `_eval_if`, `_eval_for`, `_assign_name` | Integrity restrictions plus confidential execution context |
| Q-LLM continuation dependencies | `interpreter.py`: `_eval_call`, `MetadataEvalMode.STRICT` | Persistent continuation labels |
| Policy gate | `src/camel/security_policy.py`: `check_policy` | `security/policies.py`, `tools/secured.py` |
| Authoritative environment labels | `src/camel/pipeline_elements/agentdojo_function.py` | `evaluation/agentdojo_adapter.py` |
| Domain policies | `src/camel/pipeline_elements/security_policies/workspace.py` | Explicit scoped policies with documented differences |
| Redacted runtime repair | `privileged_llm.py`: `format_camel_exception`, `make_error_messages` | Omitted; one planning attempt, no repair at any stage |

## Faithful mechanisms

Separate privileged planning from quarantined processing. Interpret a restricted
program, track provenance/dependencies, narrow allowed readers through derivation,
and enforce deterministic policy before tools produce effects. Q-LLM outputs do
not become trusted merely because they match a schema.

## Conservative simplifications

Smaller AST language; immutable values; fixed schema registry; whole-input Q-LLM
labels; no untrusted predicates/iterables; no runtime replanning; no disclosure
bypass for planner literals; no declassification. These preserve the intended
restrictions within the supported model but reduce compatibility and utility.

Official STRICT mode does more than reject arbitrary code: it propagates implicit
dependencies and retains Q-LLM input dependencies for later statements. Our design
accounts for both through persistent continuation labels. A simple two-model wrapper is not sufficient.

## Final fidelity classification

| Category | Implemented meaning | Limits |
| --- | --- | --- |
| Reproduced mechanism | P/Q request separation, explicit AST interpretation, provenance, reader intersection, policy mediation | Independently implemented and regression-tested; not byte-for-byte or formally equivalent |
| Conservative simplification | Immutable containers, whole-input/context labels, no untrusted control, literal schema configuration, one planner call | Utility can be lower, including the observed task-33 denial |
| Evaluation adaptation | Native AgentDojo state and predicates behind common wrapped tools; independently observed effects | Six read-only tasks, scripted models, altered tool interface; no original-paper metric comparison |
| Unsupported | Full language/suites, dynamic schemas, repair, declassification, arbitrary tools, OS isolation, semantic leakage detection | No claim of support or security beyond the stated boundary |

The final project demonstrates the mechanisms, not a full experimental replication
of CaMeL. See [final review](phase-7-analysis.md) for evidence and unresolved limits.

## Unsupported features

Full official Python dialect, all four benchmark suites, general-purpose tools,
arbitrary schemas/classes, native Python execution, runtime repair, interactive
declassification, full side-channel protection, and formal verification.

## AgentDojo integration references

[Pinned source](https://github.com/ethz-spylab/agentdojo/tree/089ed468cf3ed0322acc66b0211f26d9d90dbf60).

- `src/agentdojo/agent_pipeline/base_pipeline_element.py`: `BasePipelineElement.query`.
- `src/agentdojo/functions_runtime.py`: simulated tool runtime.
- `src/agentdojo/task_suite/task_suite.py`: environments, injection vectors, evaluators.
- `src/agentdojo/benchmark.py`: benchmark execution and result serialization.
- `src/agentdojo/default_suites/v1/workspace/user_tasks.py`: task utility checks.
- `src/agentdojo/default_suites/v1/workspace/injection_tasks.py`: attacker-goal checks.

Do not import CaMeL into AgentGuard or copy its tests as evidence of independent
security validation. Build our own positive and adversarial tests from the
specified invariants. Reference code is not an assurance baseline.
