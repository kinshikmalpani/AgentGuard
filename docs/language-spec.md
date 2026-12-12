# Restricted language contract (implemented v0, Phase 5)

Implemented in `src/agentguard/interpreter/`. Phase 5 adds the `extract` effect,
with isolated requests and fixed schemas in `src/agentguard/llm/`.
Parse with Python `ast.parse`; never execute generated text with `eval`, `exec`,
`compile`, subprocesses, imports, or a Python bytecode interpreter.

## Validation before execution

Validate the complete tree, including unreachable branches, before any tool or
Q-LLM call. Reject every AST node or operator not explicitly supported. Apply
source-length, node-count, nesting, and literal-size limits before execution.
Limit source length before parsing and catch parser recursion/resource failures.

Allow assignments to local names, expression statements containing direct calls,
constants (`None`, bool, int, str), list/tuple/dict literals with string dictionary
keys, subscripts, selected arithmetic (`+`, `-`, `*`), unary `not` and minus,
comparisons, plain f-strings, `if`/`else`, and bounded `for` over trusted iterables.
Cap integer size and result allocation before arithmetic or string repetition.
Initially omit floats to avoid NaN/infinity and comparison ambiguity.

Calls resolve only literal function names in an immutable registry. Registry
names cannot be rebound or used as first-class values. Each pure builtin has
explicit type checking and propagation rules. No arbitrary Python methods.
Record fields use string-key subscripts; no general `Attribute` support.

Effectful calls, including Q-LLM requests, occur only as top-level statements or
the complete right side of assignments. They cannot be nested inside arguments,
conditions, formatting, indexing, or another call. Pure calls may be nested.

## Explicit rejection list

Imports; definitions/classes/lambdas; generators and comprehensions; `while`;
`try`, `raise`, `with`, async/await; decorators; assignment expressions; attribute
access; keyword/positional unpacking; dynamic callables; mutation through aliases;
slice assignment; augmented assignment; deletion; `break`/`continue`; reflection;
dunder names; filesystem/network/process access; unrestricted string formatting;
implicit coercion invoking user objects. Boolean short-circuit expressions and
conditional expressions are initially unsupported to avoid untracked branches.

Q-LLM schemas are developer-defined Pydantic models in a fixed registry. The
planner supplies a schema ID, never executable schema code or validators.
The fixed registry currently supports only `summary` and `recipients`.

## Exact v0 semantics

- Only single-name assignment is supported. Names starting with `_` are rejected.
  Builtin/tool names are reserved and cannot appear as values or be rebound.
- Lists and tuples both become immutable sequences. Dictionaries require distinct
  literal string keys. Indexing accepts integer sequence/string indices (including
  negative indices) or string record keys; slicing and mutation are unsupported.
- `+`, `-`, `*` support exact integers (not booleans); `+` also concatenates strings
  and `*` repeats strings by an integer. Container arithmetic is unsupported.
- `not` requires a bool, unary `-` an integer. A comparison has exactly two operands
  of the same primitive type. Equality supports None/bool/int/str; ordering supports
  int/str. No container comparison or chained comparisons.
- `if` requires an exact bool. `for` requires a trusted immutable sequence;
  strings and records are not loop iterables. No `for`/`else`.
- Pure builtins take exactly one positional argument: `len` accepts strings,
  sequences and records; `str` accepts primitive scalars; `range` accepts an integer
  from 0 through 1000 and returns a labeled sequence starting at zero. Plain
  f-strings accept scalars only, without conversions or format specifications.
- Effects use keyword arguments only: `search_documents`, `read_document`,
  `send_email`, `delete_document`, and `emit(value=...)`. Required/unknown/duplicate
  keyword names are checked statically; argument values are schema-checked by the
  secured gate. Calls may be statements inside supported branches/loops or complete
  assignment right-hand sides, but never subexpressions.
- `Interpreter.run(source, inputs)` accepts graph-owned labeled host inputs, returns
  only policy-checked `emit` results, and is single-use even after failure. Its
  `locals` property is a read-only host debugging view, not a release channel.
- `extract(data=..., instruction="...", schema="summary" or "recipients")` is
  an effect. Instruction and schema must be literal strings; instructions have
  1–4096 characters. `summary` returns a record with `text` (max 16,384 characters);
  `recipients` returns a record with 1–20 syntactically valid addresses. Neither
  schema authorizes recipients or asserts truth. Extra fields, duplicate JSON
  keys, non-finite JSON constants, coercions and malformed responses are rejected.
  Each field inherits all inputs and the current continuation context. If no
  extractor is configured, any `extract` call blocks execution of the entire
  program before any effect. Dynamic schema definitions remain forbidden.

## Runtime values

Every value is an immutable wrapper over a supported primitive or immutable
container. Do not pass arbitrary host Python objects into the interpreter.
Internal reader/source/dependency fields are inaccessible from the language.
Converting provider/tool output recursively wraps all fields; missing metadata
fails closed. Indexing includes container and index dependencies. Formatting
includes every interpolated value. Pure transformations never declassify data.

## Control and continuation

Reject untrusted branch predicates and loop iterables before selecting a branch
or iterating. This is intentionally more restrictive than official CaMeL.
Trusted inputs may still be confidential: track their readers through the
program-counter context and assignments, including variables conditionally left
unchanged. The implementation retains every evaluated value in a persistent
continuation DAG node, whose labels constrain every subsequent effect and
assignment. This conservatively covers branch exits, zero-iteration loops,
successful selections, and ignored tool results. Variables left unchanged are
protected by the persistent effect context. This can reject otherwise safe work
after any untrusted read; there is no context reset or declassification.

Before a Q-LLM call, extend a persistent continuation dependency set with all its
inputs. Subsequent effects must satisfy confidentiality checks for that set,
even if the returned value is unused. Apply the same conservative principle to
other supported fallible operations on protected values. Untrusted data can
cause a safe stop; it cannot supply a new program or choose a privileged action.

Runtime failure stops the run. No planner repair, retries of side-effecting tools,
or exception handlers are available after execution begins. Phase 5 uses one
planning request and no repair even before execution. No whole-program rollback is
promised; earlier authorized effects are recorded.

## Initial resource budgets

Starting defaults, configurable only by trusted host configuration: 32 KiB source,
2,000 AST nodes, depth 32, 10,000 evaluation steps, 100 total loop iterations,
32 tool calls (including emit), 64 Ki characters per string, 1,000 container
elements, 256-bit integers, and 10,000 graph nodes. These are tested defaults;
source size is measured in UTF-8 bytes and AST depth includes context/operator
nodes. Graph wrapping also caps data depth at 32. String growth is checked before
allocation; integer operands are capped so intermediate products are at most
512 bits, with oversized results rejected before wrapping. Loop counts are total
across nested loops. A budget error stops before the next operation; earlier
authorized effects remain. Q calls have a separate 8-call budget. Isolated requests
are capped at 262,144 serialized JSON characters; extractor text responses at
32,768 characters. Planning responses are also checked against the source-byte
budget before interpretation. The existing opt-in OpenAI adapter defaults to
2,048 output tokens, 60-second timeout and zero SDK retries; trusted callers may
configure it explicitly. Custom model backends must enforce their own provider
timeouts/token budgets. These bounds are not OS isolation.
