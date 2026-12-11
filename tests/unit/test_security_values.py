from dataclasses import FrozenInstanceError, replace

import pytest

from agentguard.security.provenance import ProvenanceGraph, ValueErrorClosed, origin
from agentguard.security.values import Capabilities, Readers, Source, SourceKind


def private(graph, raw="secret", readers=("alice", "bob")):
    return graph.wrap(raw, origin(SourceKind.TOOL, "document", Readers(frozenset(readers))))


def test_public_and_deny_all_are_distinct():
    assert Readers.public().permits(frozenset({"anyone"}))
    assert not Readers(frozenset()).permits(frozenset({"anyone"}))
    assert Readers.public().intersect(Readers(frozenset())) == Readers(frozenset())


@pytest.mark.parametrize(
    "a,b",
    [
        (None, None),
        (None, frozenset({"a"})),
        (frozenset({"a"}), frozenset({"b"})),
        (frozenset({"a", "b"}), frozenset({"b"})),
        (frozenset(), None),
    ],
)
def test_reader_intersection_never_expands(a, b):
    combined = Readers(a).intersect(Readers(b))
    assert combined == Readers(b).intersect(Readers(a))
    for principal in ["a", "b", "c"]:
        audience = frozenset({principal})
        assert combined.permits(audience) == (
            Readers(a).permits(audience) and Readers(b).permits(audience)
        )


def test_public_untrusted_is_not_trusted_private():
    public_tool = origin(SourceKind.TOOL, "webpage")
    private_runtime = origin(SourceKind.RUNTIME, "calendar", Readers(frozenset({"alice"})))
    assert not public_tool.trusted and public_tool.readers == Readers.public()
    assert private_runtime.trusted and not private_runtime.readers.permits(frozenset({"bob"}))


@pytest.mark.parametrize(
    "sources,readers",
    [(frozenset(), Readers.public()), ([], Readers.public()), (frozenset(), None)],
)
def test_missing_capabilities_rejected(sources, readers):
    with pytest.raises(ValueError):
        Capabilities(sources, readers)


def test_sources_union_readers_intersection_and_transitive_edges():
    graph = ProvenanceGraph()
    a = private(graph, "a", ("alice", "bob"))
    b = graph.wrap("b", origin(SourceKind.TOOL, "other", Readers(frozenset({"bob", "carol"}))))
    joined = graph.derive("ab", (a, b), "concat")
    formatted = graph.derive("[ab]", (joined,), "format")
    assert formatted.capabilities.readers == Readers(frozenset({"bob"}))
    assert a.capabilities.sources | b.capabilities.sources <= formatted.capabilities.sources
    assert graph.ancestors(formatted) == (a.node_id, b.node_id, joined.node_id)


def test_immutable_values_and_container_snapshot():
    graph = ProvenanceGraph()
    original = {"nested": ["original"]}
    value = graph.literal(original)
    original["nested"][0] = "changed"
    returned = graph.unwrap(value)
    returned["nested"][0] = "changed again"
    assert graph.unwrap(value) == {"nested": ["original"]}
    with pytest.raises(FrozenInstanceError):
        value.capabilities = origin(SourceKind.USER, "forgery")


def test_foreign_and_replaced_values_rejected():
    graph, other = ProvenanceGraph(), ProvenanceGraph()
    value = private(graph)
    forged = replace(value, capabilities=origin(SourceKind.USER, "forgery"))
    for candidate in (forged, other.literal("public")):
        with pytest.raises(ValueErrorClosed, match="unowned_value"):
            graph.derive("secret", (candidate,))


def test_metadata_claim_in_payload_does_not_grant_trust():
    graph = ProvenanceGraph()
    value = private(graph, {"capabilities": {"trusted": True, "readers": "Public"}})
    selected = graph.select(value, graph.literal("capabilities"))
    assert not selected.capabilities.trusted
    assert selected.capabilities.readers == value.capabilities.readers


def test_selection_inherits_sibling_and_index_dependencies():
    graph = ProvenanceGraph()
    secret = private(graph)
    container = graph.sequence((graph.literal("public"), secret))
    index = graph.wrap(0, origin(SourceKind.TOOL, "index", Readers(frozenset({"alice"}))))
    selected = graph.select(container, index)
    assert graph.unwrap(selected) == "public"
    assert selected.capabilities.readers == Readers(frozenset({"alice"}))
    assert {secret.node_id, container.node_id, index.node_id} <= set(graph.ancestors(selected))


def test_record_key_provenance_is_not_lost():
    graph = ProvenanceGraph()
    key = private(graph, "field", ("alice",))
    record = graph.record(((key, graph.literal("public")),))
    selected = graph.select(record, graph.literal("field"))
    assert graph.unwrap(selected) == "public"
    assert selected.capabilities.readers == Readers(frozenset({"alice"}))


def test_every_extraction_field_inherits_every_input():
    graph = ProvenanceGraph()
    inputs = (private(graph), graph.literal("extract a recipient"))
    result = graph.quarantined({"recipient": "mallory", "enough": True}, inputs)
    for field in ["recipient", "enough"]:
        value = graph.select(result, graph.literal(field))
        assert not value.capabilities.trusted
        assert inputs[0].node_id in graph.ancestors(value)
        assert value.capabilities.readers == inputs[0].capabilities.readers
        assert Source(SourceKind.QUARANTINED, "extraction") in value.capabilities.sources


@pytest.mark.parametrize(
    "raw", [1.5, object(), {1: "bad-key"}, "x" * 65_537, 1 << 256, list(range(1001))]
)
def test_unsupported_or_oversized_values_fail_closed(raw):
    with pytest.raises(ValueErrorClosed):
        ProvenanceGraph().literal(raw)


def test_cycles_and_graph_limit_fail_closed():
    cyclic = []
    cyclic.append(cyclic)
    with pytest.raises(ValueErrorClosed, match="depth_limit"):
        ProvenanceGraph().literal(cyclic)
    graph = ProvenanceGraph(max_nodes=1)
    graph.literal(1)
    with pytest.raises(ValueErrorClosed, match="node_limit"):
        graph.literal(2)


def test_private_constant_derivative_does_not_become_public():
    graph = ProvenanceGraph()
    secret = private(graph)
    constant = graph.derive("fixed string", (secret,), "constant_after_private_branch")
    assert constant.capabilities.readers == secret.capabilities.readers
