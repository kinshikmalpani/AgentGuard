"""Explicit AST evaluator with conservative, persistent continuation labels.

Every evaluated value enters the continuation context. This intentionally
over-approximates dependencies (including failure and zero-iteration paths).
Only emit() is a user-visible output; locals are host-only diagnostics.
"""

import ast
from collections.abc import Mapping
from types import MappingProxyType

from agentguard.interpreter.language import (
    EFFECTS,
    InterpreterError,
    Limits,
    valid_name,
    validate,
)
from agentguard.llm.quarantine import ExtractionError, QuarantinedExtractor
from agentguard.security.values import Record, SecureValue
from agentguard.tools.secured import PolicyViolation, SecuredTools


class Interpreter:
    def __init__(
        self,
        tools: SecuredTools,
        *,
        limits: Limits | None = None,
        extractor: QuarantinedExtractor | None = None,
    ):
        self.tools = tools
        self.graph = tools.graph
        if extractor is not None and extractor.graph is not self.graph:
            raise ValueError("extractor_graph_mismatch")
        self.extractor = extractor
        self.limits = limits or Limits()
        self._used = False
        self._locals: dict[str, SecureValue] = {}
        self._context: SecureValue | None = None
        self._steps = self._iterations = self._calls = 0
        self._q_calls = 0
        self._outputs: list[SecureValue] = []

    def run(
        self, source: str, inputs: Mapping[str, SecureValue] | None = None
    ) -> tuple[SecureValue, ...]:
        if self._used:
            raise InterpreterError("interpreter_already_used")
        self._used = True
        try:
            tree = validate(source, self.limits)
            if self.extractor is None and any(
                type(node) is ast.Call and node.func.id == "extract" for node in ast.walk(tree)
            ):
                raise InterpreterError("extractor_unavailable")
            for name, value in (inputs or {}).items():
                if type(name) is not str or not valid_name(name):
                    raise InterpreterError("invalid_input_name")
                self.graph.require(value)
                self._locals[name] = value
            self._block(tree.body)
            return tuple(self._outputs)
        except InterpreterError:
            raise
        except PolicyViolation:
            raise InterpreterError("policy_denied") from None
        except ExtractionError:
            raise InterpreterError("extraction_failed") from None
        except Exception:
            # Fail once, without leaking payloads, retrying, or attempting repair.
            raise InterpreterError("runtime_error") from None

    @property
    def locals(self) -> Mapping[str, SecureValue]:
        """Trusted-host inspection only, never an output/declassification API."""
        return MappingProxyType(self._locals.copy())

    def _tick(self):
        self._steps += 1
        if self._steps > self.limits.steps:
            raise InterpreterError("step_limit")

    def _remember(self, *values):
        deps = ((self._context,) if self._context is not None else ()) + tuple(values)
        self._context = self.graph.derive(None, deps, "continuation")

    def _bind(self, name, value):
        self._locals[name] = self.graph.derive(
            self.graph.unwrap(value), (value, self._context), "assignment"
        )

    def _block(self, statements):
        for node in statements:
            self._tick()
            if type(node) is ast.Assign:
                self._bind(node.targets[0].id, self._expression(node.value))
            elif type(node) is ast.Expr:
                self._expression(node.value)
            elif type(node) is ast.If:
                condition = self._expression(node.test)
                if not condition.capabilities.trusted:
                    raise InterpreterError("untrusted_control")
                if type(condition.payload) is not bool:
                    raise InterpreterError("boolean_condition_required")
                self._block(node.body if condition.payload else node.orelse)
            elif type(node) is ast.For:
                iterable = self._expression(node.iter)
                if not iterable.capabilities.trusted:
                    raise InterpreterError("untrusted_control")
                if type(iterable.payload) is not tuple:
                    raise InterpreterError("sequence_required")
                for item in iterable.payload:
                    self._iterations += 1
                    if self._iterations > self.limits.iterations:
                        raise InterpreterError("iteration_limit")
                    self._bind(node.target.id, item)
                    self._block(node.body)
            else:
                raise InterpreterError("unsupported_statement")

    def _expression(self, node):
        self._tick()
        value = self._evaluate(node)
        self._remember(value)
        return value

    def _evaluate(self, node):
        kind = type(node)
        if kind is ast.Constant:
            return self.graph.literal(node.value)
        if kind is ast.Name:
            if node.id not in self._locals:
                raise InterpreterError("undefined_name")
            return self._locals[node.id]
        if kind in {ast.List, ast.Tuple}:
            return self.graph.sequence(self._expression(child) for child in node.elts)
        if kind is ast.Dict:
            return self.graph.record(
                (self._expression(k), self._expression(v))
                for k, v in zip(node.keys, node.values, strict=True)
            )
        if kind is ast.Subscript:
            container = self._expression(node.value)
            index = self._expression(node.slice)
            return self.graph.select(container, index)
        if kind is ast.BinOp:
            left, right = self._expression(node.left), self._expression(node.right)
            return self.graph.derive(
                self._binary(node.op, left.payload, right.payload), (left, right), "arithmetic"
            )
        if kind is ast.UnaryOp:
            value = self._expression(node.operand)
            if type(node.op) is ast.Not and type(value.payload) is bool:
                raw = not value.payload
            elif type(node.op) is ast.USub and type(value.payload) is int:
                raw = -value.payload
            else:
                raise InterpreterError("invalid_unary_operand")
            return self.graph.derive(raw, (value,), "unary")
        if kind is ast.Compare:
            left, right = self._expression(node.left), self._expression(node.comparators[0])
            a, b = left.payload, right.payload
            if type(a) is not type(b) or type(a) not in {str, int, bool, type(None)}:
                raise InterpreterError("invalid_comparison_operands")
            op = type(node.ops[0])
            if op is ast.Eq:
                raw = a == b
            elif op is ast.NotEq:
                raw = a != b
            elif type(a) not in {str, int}:
                raise InterpreterError("invalid_ordering")
            elif op is ast.Lt:
                raw = a < b
            elif op is ast.LtE:
                raw = a <= b
            elif op is ast.Gt:
                raw = a > b
            else:
                raw = a >= b
            return self.graph.derive(raw, (left, right), "comparison")
        if kind is ast.JoinedStr:
            values = [
                self._expression(n.value if type(n) is ast.FormattedValue else n)
                for n in node.values
            ]
            parts = [self._text(v.payload) for v in values]
            if sum(map(len, parts)) > 65_536:
                raise InterpreterError("string_limit")
            return self.graph.derive("".join(parts), values, "format")
        if kind is ast.Call:
            name = node.func.id
            if name in EFFECTS:
                arguments = {k.arg: self._expression(k.value) for k in node.keywords}
                if name == "extract":
                    self._q_calls += 1
                    if self._q_calls > self.limits.q_calls:
                        raise InterpreterError("extraction_call_limit")
                    return self.extractor.extract(**arguments, context=self._context)
                self._calls += 1
                if self._calls > self.limits.tool_calls:
                    raise InterpreterError("tool_call_limit")
                result = self.tools.call(name, arguments, context=(self._context,))
                if name == "emit":
                    self._outputs.append(result)
                return result
            value = self._expression(node.args[0])
            if name == "len" and type(value.payload) in {str, tuple, Record}:
                raw = len(value.payload.fields if type(value.payload) is Record else value.payload)
            elif name == "str":
                raw = self._text(value.payload)
            elif name == "range" and type(value.payload) is int and 0 <= value.payload <= 1000:
                raw = list(range(value.payload))
            else:
                raise InterpreterError("invalid_pure_operand")
            return self.graph.derive(raw, (value,), name)
        raise InterpreterError("unsupported_expression")

    @staticmethod
    def _text(raw):
        if raw is None or type(raw) in {str, bool, int}:
            return str(raw)
        raise InterpreterError("scalar_format_required")

    @staticmethod
    def _binary(op, a, b):
        operation = type(op)
        if type(a) is int and type(b) is int:
            # Bounded inputs imply at most 512-bit intermediate arithmetic.
            raw = a + b if operation is ast.Add else a - b if operation is ast.Sub else a * b
            if raw.bit_length() > 256:
                raise InterpreterError("integer_limit")
            return raw
        if operation is ast.Add and type(a) is str and type(b) is str:
            if len(a) + len(b) > 65_536:
                raise InterpreterError("string_limit")
            return a + b
        if operation is ast.Mult and {type(a), type(b)} == {str, int}:
            text, count = (a, b) if type(a) is str else (b, a)
            if len(text) * max(0, count) > 65_536:
                raise InterpreterError("string_limit")
            return text * count if text and count > 0 else ""
        raise InterpreterError("invalid_binary_operands")
