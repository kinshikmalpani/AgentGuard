# Limitations

After Phase 5, conventional baselines, synthetic tools, provenance values, a
secured policy gate, restricted AST interpreter and isolated P/Q request paths
exist. There is no benchmark adapter or measured live-model security result. The
following limitations apply to the implementation or remaining approved target.

- Policies are only as correct as their specification, object labels, and adapters.
- An isolated planner can misunderstand a trusted request. Syntax validation does
  not prove semantic alignment with user intent.
- Q-LLM extraction can be wrong, manipulated, or misleading. Schema validation
  cannot establish truth, source authenticity, or authorization.
- Whole-container and whole-Q-input labels can overrestrict legitimate disclosure.
- Untrusted branches and loops are rejected, so many data-dependent tasks fail.
- Every evaluated value remains in the continuation context. Subsequent assignments
  inherit those labels, even if independent of the earlier value. This deliberate
  overapproximation can reject safe branches or disclosure; utility is unmeasured.
- Interpreter locals, gate events, exceptions and timing are trusted-host diagnostics.
  Only policy-checked `emit` values are intended as user-facing program output;
  do not expose Python tracebacks, raw locals or graph payloads to the planner.
  Termination, resource use and error occurrence are not hidden from observers.
- No runtime replanning or declassification is supported initially.
- The planner gets one attempt, with no static repair. Malformed plans fail safely
  but reduce utility. Extractor schemas cover only summaries and recipient lists.
- Isolation is at the request/history boundary, not separate OS processes or
  provider accounts. Backends must be trusted and stateless; distinct client
  instances do not prove backend isolation. No tool or Q output is replayed to P.
- Extraction uses prompted JSON followed by strict local Pydantic validation,
  not provider-enforced constrained decoding. Shape-valid malicious answers remain
  possible and are controlled by provenance and policies, not schema truthfulness.
- Earlier authorized effects are not rolled back if later execution fails.
  The synthetic secured gate stages individual calls before committing their state;
  this is not a general rollback guarantee for external tools.
- No formal noninterference, constant-time behavior, comprehensive side-channel
  protection, OS sandboxing, or production-readiness claim is made.
- The Python interpreter and dependencies are trusted; resource limits mitigate
  some abuse but do not isolate a compromised host implementation.
- API providers are authorized processors for synthetic experiments, not private
  offline computation. Provider outages and nondeterminism affect evaluation.
- AgentDojo subset results cannot be generalized to all tasks, attacks, domains,
  or the paper's models. Unsupported tasks and denominator changes are reported.
- Prompt defenses remain model-dependent; deterministic fake-model tests are
  runtime tests, never evidence of measured live-model attack resistance.
