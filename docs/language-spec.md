# Restricted language contract (planned v0)

This is the implementation target, not a claim of currently supported syntax.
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
unchanged. A conservative initial implementation can retain tested predicates
through subsequent statements to avoid an unsound join at branch exit.

Before a Q-LLM call, extend a persistent continuation dependency set with all its
inputs. Subsequent effects must satisfy confidentiality checks for that set,
even if the returned value is unused. Apply the same conservative principle to
other supported fallible operations on protected values. Untrusted data can
cause a safe stop; it cannot supply a new program or choose a privileged action.

Runtime failure stops the run. No planner repair, retries of side-effecting tools,
or exception handlers are available after execution begins. Pre-execution static
repair is bounded and never contains tool data. No whole-program rollback is
promised; earlier authorized effects are recorded.

## Initial resource budgets

Starting defaults, configurable only by trusted host configuration: 32 KiB source,
2,000 AST nodes, depth 32, 10,000 evaluation steps, 100 total loop iterations,
32 tool calls, 8 Q-LLM calls, 64 KiB per string, 1,000 container elements, 256-bit
integers. Model timeouts and token limits are separate. Validate budgets with
boundary tests before adopting them as defaults; they are not OS isolation.
