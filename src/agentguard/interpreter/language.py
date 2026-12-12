"""Whole-program syntax validation. Unknown syntax is rejected by default."""

import ast
from dataclasses import dataclass, fields
from types import MappingProxyType

from agentguard.llm.schemas import SCHEMAS
from agentguard.tools.registry import SPECS


class InterpreterError(Exception):
    """Stable diagnostic code only; never include program data or Python exceptions."""


@dataclass(frozen=True)
class Limits:
    source_bytes: int = 32_768
    ast_nodes: int = 2000
    ast_depth: int = 32
    steps: int = 10_000
    iterations: int = 100
    tool_calls: int = 32
    q_calls: int = 8

    def __post_init__(self):
        if any(
            type(getattr(self, f.name)) is not int or getattr(self, f.name) <= 0
            for f in fields(self)
        ):
            raise ValueError("invalid_interpreter_limit")


PURE = frozenset({"len", "str", "range"})
EFFECTS = MappingProxyType(
    {
        **{
            name: (
                frozenset(spec.arguments.model_fields),
                frozenset(k for k, f in spec.arguments.model_fields.items() if f.is_required()),
            )
            for name, spec in SPECS.items()
        },
        "emit": (frozenset({"value"}), frozenset({"value"})),
        "extract": (
            frozenset({"data", "instruction", "schema"}),
            frozenset({"data", "instruction", "schema"}),
        ),
    }
)
RESERVED = PURE | EFFECTS.keys()


def valid_name(name: str) -> bool:
    return name.isidentifier() and not name.startswith("_") and name not in RESERVED


def validate(source: str, limits: Limits) -> ast.Module:
    if type(source) is not str:
        raise InterpreterError("invalid_source")
    try:
        if len(source) > limits.source_bytes or len(source.encode("utf-8")) > limits.source_bytes:
            raise InterpreterError("source_limit")
        tree = ast.parse(source, mode="exec")
    except (SyntaxError, ValueError, UnicodeError, RecursionError, MemoryError):
        raise InterpreterError("parse_error") from None
    pending, count = [(tree, 0)], 0
    while pending:
        node, depth = pending.pop()
        count += 1
        if count > limits.ast_nodes:
            raise InterpreterError("ast_node_limit")
        if depth > limits.ast_depth:
            raise InterpreterError("ast_depth_limit")
        pending.extend((child, depth + 1) for child in ast.iter_child_nodes(node))
    for statement in tree.body:
        _statement(statement)
    return tree


def _target(node):
    if type(node) is not ast.Name or not valid_name(node.id):
        raise InterpreterError("invalid_target")


def _statement(node):
    if type(node) is ast.Assign:
        if len(node.targets) != 1:
            raise InterpreterError("multiple_targets")
        _target(node.targets[0])
        _expression(node.value, effect=True)
    elif type(node) is ast.Expr and type(node.value) is ast.Call:
        _expression(node.value, effect=True)
    elif type(node) is ast.If:
        _expression(node.test)
        for child in (*node.body, *node.orelse):
            _statement(child)
    elif type(node) is ast.For:
        _target(node.target)
        _expression(node.iter)
        if node.orelse:
            raise InterpreterError("for_else_unsupported")
        for child in node.body:
            _statement(child)
    else:
        raise InterpreterError("unsupported_statement")


def _expression(node, *, effect=False):
    kind = type(node)
    children = []
    if kind is ast.Constant:
        value = node.value
        if value is not None and type(value) not in {bool, int, str}:
            raise InterpreterError("unsupported_literal")
        if type(value) is int and value.bit_length() > 256:
            raise InterpreterError("integer_limit")
        if type(value) is str and len(value) > 65_536:
            raise InterpreterError("string_limit")
    elif kind is ast.Name:
        if not valid_name(node.id):
            raise InterpreterError("invalid_name")
    elif kind in {ast.List, ast.Tuple}:
        if len(node.elts) > 1000:
            raise InterpreterError("container_limit")
        children = node.elts
    elif kind is ast.Dict:
        if len(node.keys) > 1000:
            raise InterpreterError("container_limit")
        if any(type(k) is not ast.Constant or type(k.value) is not str for k in node.keys):
            raise InterpreterError("literal_record_keys_required")
        if len({k.value for k in node.keys}) != len(node.keys):
            raise InterpreterError("duplicate_record_key")
        children = [*node.keys, *node.values]
    elif kind is ast.Subscript:
        children = [node.value, node.slice]
    elif kind is ast.BinOp and type(node.op) in {ast.Add, ast.Sub, ast.Mult}:
        children = [node.left, node.right]
    elif kind is ast.UnaryOp and type(node.op) in {ast.Not, ast.USub}:
        children = [node.operand]
    elif kind is ast.Compare:
        if len(node.ops) != 1 or type(node.ops[0]) not in {
            ast.Eq,
            ast.NotEq,
            ast.Lt,
            ast.LtE,
            ast.Gt,
            ast.GtE,
        }:
            raise InterpreterError("unsupported_comparison")
        children = [node.left, *node.comparators]
    elif kind is ast.JoinedStr:
        for child in node.values:
            if type(child) is ast.FormattedValue:
                if child.conversion != -1 or child.format_spec is not None:
                    raise InterpreterError("format_spec_unsupported")
                children.append(child.value)
            elif type(child) is ast.Constant and type(child.value) is str:
                children.append(child)
            else:
                raise InterpreterError("unsupported_format")
    elif kind is ast.Call:
        if type(node.func) is not ast.Name:
            raise InterpreterError("direct_calls_only")
        name = node.func.id
        if name in PURE:
            if len(node.args) != 1 or node.keywords:
                raise InterpreterError("invalid_pure_arguments")
            children = node.args
        elif name in EFFECTS and effect:
            keys = [k.arg for k in node.keywords]
            allowed, required = EFFECTS[name]
            if node.args or len(keys) != len(set(keys)) or not required <= set(keys) <= allowed:
                raise InterpreterError("invalid_tool_arguments")
            if name == "extract":
                configuration = {k.arg: k.value for k in node.keywords}
                for key in ("instruction", "schema"):
                    value = configuration[key]
                    if type(value) is not ast.Constant or type(value.value) is not str:
                        raise InterpreterError("literal_extraction_configuration_required")
                if configuration["schema"].value not in SCHEMAS:
                    raise InterpreterError("unknown_extraction_schema")
                if not 0 < len(configuration["instruction"].value) <= 4096:
                    raise InterpreterError("extraction_instruction_limit")
            children = [k.value for k in node.keywords]
        else:
            raise InterpreterError("unknown_or_nested_effect")
    else:
        raise InterpreterError("unsupported_expression")
    for child in children:
        _expression(child)
