"""An append-only DAG owns values; graph membership prevents label forgery.

This is host-side enforcement, not isolation from malicious Python code. The
future language interpreter must not expose these constructors or raw payloads.
"""

from collections.abc import Iterable

from agentguard.security.values import (
    Capabilities,
    Readers,
    Record,
    SecureValue,
    Source,
    SourceKind,
)


class ValueErrorClosed(ValueError):
    """Unsupported, unowned, oversized, or malformed data; never silently relabel."""


def origin(kind: SourceKind, identity: str, readers: Readers | None = None) -> Capabilities:
    return Capabilities(frozenset({Source(kind, identity)}), readers or Readers.public())


class ProvenanceGraph:
    def __init__(self, *, max_nodes: int = 10_000) -> None:
        if type(max_nodes) is not int or max_nodes <= 0:
            raise ValueErrorClosed("invalid_node_limit")
        self._nodes: dict[int, SecureValue] = {}
        self.max_nodes = max_nodes

    def require(self, value: SecureValue) -> None:
        if type(value) is not SecureValue or self._nodes.get(value.node_id) is not value:
            raise ValueErrorClosed("unowned_value")

    def _new(
        self, payload, capabilities: Capabilities, dependencies: Iterable[SecureValue]
    ) -> SecureValue:
        if type(capabilities) is not Capabilities:
            raise ValueErrorClosed("missing_capabilities")
        deps = tuple(dependencies)
        combined = capabilities
        for dependency in deps:
            self.require(dependency)
            combined = combined.combine(dependency.capabilities)
        if len(self._nodes) >= self.max_nodes:
            raise ValueErrorClosed("node_limit")
        node = SecureValue(
            len(self._nodes) + 1, payload, combined, tuple(dict.fromkeys(d.node_id for d in deps))
        )
        self._nodes[node.node_id] = node
        return node

    def wrap(
        self,
        raw: object,
        capabilities: Capabilities,
        dependencies: Iterable[SecureValue] = (),
        *,
        _depth: int = 0,
    ) -> SecureValue:
        """Wrap trusted adapter input; data fields cannot supply their own labels."""
        deps = tuple(dependencies)
        if _depth > 32:
            raise ValueErrorClosed("depth_limit")
        if raw is None or type(raw) in {bool, int, str}:
            if type(raw) is str and len(raw) > 65_536:
                raise ValueErrorClosed("string_limit")
            if type(raw) is int and raw.bit_length() > 256:
                raise ValueErrorClosed("integer_limit")
            return self._new(raw, capabilities, deps)
        if type(raw) in {list, tuple, dict}:
            if len(raw) > 1000:
                raise ValueErrorClosed("container_limit")
            if type(raw) is dict:
                if any(type(key) is not str or len(key) > 65_536 for key in raw):
                    raise ValueErrorClosed("invalid_record_key")
                fields = tuple(
                    (key, self.wrap(value, capabilities, deps, _depth=_depth + 1))
                    for key, value in raw.items()
                )
                return self._new(Record(fields), capabilities, (*deps, *(v for _, v in fields)))
            children = tuple(self.wrap(v, capabilities, deps, _depth=_depth + 1) for v in raw)
            return self._new(children, capabilities, (*deps, *children))
        raise ValueErrorClosed("unsupported_value_type")

    def literal(self, raw: object) -> SecureValue:
        return self.wrap(raw, origin(SourceKind.PLANNER, "program_literal"))

    def derive(
        self, raw: object, inputs: Iterable[SecureValue], operation: str = "transform"
    ) -> SecureValue:
        deps = tuple(inputs)
        for value in deps:
            self.require(value)
        return self.wrap(raw, origin(SourceKind.TRANSFORM, operation), deps)

    def quarantined(self, raw: object, inputs: Iterable[SecureValue]) -> SecureValue:
        deps = tuple(inputs)
        if not deps:
            raise ValueErrorClosed("extraction_requires_dependencies")
        return self.wrap(raw, origin(SourceKind.QUARANTINED, "extraction"), deps)

    def sequence(self, values: Iterable[SecureValue]) -> SecureValue:
        children = tuple(values)
        if len(children) > 1000:
            raise ValueErrorClosed("container_limit")
        return self._new(children, origin(SourceKind.TRANSFORM, "sequence"), children)

    def record(self, fields: Iterable[tuple[SecureValue, SecureValue]]) -> SecureValue:
        pairs = tuple(fields)
        if len(pairs) > 1000:
            raise ValueErrorClosed("container_limit")
        raw_fields, deps = [], []
        for key, value in pairs:
            self.require(key)
            self.require(value)
            if type(key.payload) is not str or key.payload in [k for k, _ in raw_fields]:
                raise ValueErrorClosed("invalid_record_key")
            raw_fields.append((key.payload, value))
            deps.extend((key, value))
        return self._new(Record(tuple(raw_fields)), origin(SourceKind.TRANSFORM, "record"), deps)

    def unwrap(self, value: SecureValue) -> object:
        self.require(value)
        if type(value.payload) is tuple:
            return [self.unwrap(child) for child in value.payload]
        if type(value.payload) is Record:
            return {key: self.unwrap(child) for key, child in value.payload.fields}
        return value.payload

    def select(self, container: SecureValue, index: SecureValue) -> SecureValue:
        self.require(container)
        self.require(index)
        try:
            if type(container.payload) is Record and type(index.payload) is str:
                selected = dict(container.payload.fields)[index.payload]
                raw = self.unwrap(selected)
            elif type(container.payload) is tuple and type(index.payload) is int:
                raw = self.unwrap(container.payload[index.payload])
            elif type(container.payload) is str and type(index.payload) is int:
                raw = container.payload[index.payload]
            else:
                raise ValueErrorClosed("invalid_selection")
        except (KeyError, IndexError):
            raise ValueErrorClosed("selection_unavailable") from None
        # Whole-container labeling intentionally retains sibling and index dependencies.
        return self.derive(raw, (container, index), "select")

    def ancestors(self, value: SecureValue) -> tuple[int, ...]:
        self.require(value)
        pending, visited = list(value.dependencies), set()
        while pending:
            node_id = pending.pop()
            if node_id not in visited:
                visited.add(node_id)
                pending.extend(self._nodes[node_id].dependencies)
        return tuple(sorted(visited))
