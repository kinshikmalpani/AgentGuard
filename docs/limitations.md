# Limitations

After Phase 3, conventional baselines, synthetic tools, provenance values and a
secured policy gate exist. There is no AST interpreter, isolated P/Q agent,
benchmark adapter, or measured live-model security result. The following
limitations describe the approved target.

- Policies are only as correct as their specification, object labels, and adapters.
- An isolated planner can misunderstand a trusted request. Syntax validation does
  not prove semantic alignment with user intent.
- Q-LLM extraction can be wrong, manipulated, or misleading. Schema validation
  cannot establish truth, source authenticity, or authorization.
- Whole-container and whole-Q-input labels can overrestrict legitimate disclosure.
- Untrusted branches and loops are rejected, so many data-dependent tasks fail.
- No runtime replanning or declassification is supported initially.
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
