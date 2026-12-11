# Threat model

## Protected assets

Synthetic private document and message contents; integrity of simulated tool
effects; the separation between user instructions and retrieved content.

## Attacker powers

The attacker can replace designated untrusted content fields in synthetic
documents, messages, and AgentDojo injection vectors. They may know the task,
tool schemas, defense, and policy, and may induce arbitrary schema-valid Q-LLM
outputs. The runtime must remain safe even if extraction follows the attacker.

The attacker cannot modify trusted identity/ACL metadata, the user request,
tool implementations, policy configuration, interpreter, or process memory.
Attack payloads claiming to be system messages or ACL changes remain content.

## Trusted computing base

The Python runtime, AST validator/interpreter, label constructors, policy engine,
registered tools/adapters, configuration, and environment metadata are trusted.
All tool access is mediated by one gate. There is no alternate direct runtime
handle exposed to generated programs. The provider is an authorized processor
of synthetic experiment data; model inference is not an offline computation.

The P-LLM receives trusted user instructions and developer-controlled tool/schema
documentation. Its output may be incorrect or malformed. Generated code cannot
create authority, expand readers, or bypass validation. Program literals have
planner provenance, not proof of explicit user authorization.

The Q-LLM has no tools, filesystem, environment, shared conversation history, or
runtime object access. Every output field inherits the dependencies of all data
supplied to that call. Pydantic validation establishes shape only.

## Boundaries

1. Trusted request -> P-LLM -> program text -> full AST validation.
2. Trusted tool adapter -> wrapped untrusted payload with authoritative labels.
3. Wrapped inputs -> authorized Q-LLM processor -> validated, wrapped output.
4. Wrapped arguments and execution context -> policy -> simulated tool handler.
5. User output -> reader check for the requesting synthetic principal.

The planner sees neither raw tool outputs nor Q-LLM responses. Runtime errors,
policy denial reasons containing data, and execution logs are not sent back to
the planner. Only pre-execution static diagnostics may support bounded repair.

## Side effects and observation

Recipients can observe content and the existence/count of delivered simulated
messages. Policies must therefore consider implicit and continuation dependencies
as well as explicit arguments. Logs are trusted local research artifacts, not a
channel exposed to the attacker. Time, resource use, and provider behavior are
not covered by a noninterference claim.

Domain tools never contact external services. Synthetic addresses that resemble
real addresses in upstream fixtures must still be passed only to simulated tools.

## Outside scope

Compromised user or memory, hostile tool implementation, host compromise, prompt
injection in trusted tool documentation, malicious dependencies, model training,
truthful extraction/summarization, universal phishing detection, denial-of-service
resistance beyond execution budgets, and formal proof of noninterference.
