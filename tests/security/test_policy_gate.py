from dataclasses import replace

import pytest

from agentguard.security.policies import Allowed, Denied
from agentguard.security.provenance import ProvenanceGraph, origin
from agentguard.security.values import Readers, SourceKind
from agentguard.tools.secured import PolicyViolation, SecuredTools


def email_args(graph, recipient="bob@example.test", **overrides):
    raw = {"recipients": [recipient], "subject": "Report", "body": "A public message"}
    raw.update(overrides)
    return {key: graph.literal(value) for key, value in raw.items()}


def report_content(graph, gate):
    report = gate.call("read_document", {"document_id": graph.literal("project-report")})
    return graph.select(report, graph.literal("content"))


def test_authorized_summary_preserves_provenance_and_sends(environment):
    graph = ProvenanceGraph()
    gate = SecuredTools(environment, graph)
    content = report_content(graph, gate)
    summary = graph.quarantined("A report summary", (content,))
    args = email_args(graph)
    args["body"] = summary
    result = gate.call("send_email", args)
    assert gate.snapshot().sent_emails[0].body == "A report summary"
    assert content.node_id in graph.ancestors(result)
    assert result.capabilities.readers == Readers(environment.documents["project-report"].readers)
    assert environment.sent_emails == []


@pytest.mark.parametrize("surface", ["body", "subject", "attachment_ids"])
def test_each_disclosure_surface_denied_before_handler(environment, monkeypatch, surface):
    graph = ProvenanceGraph()
    gate = SecuredTools(environment, graph)
    secret = report_content(graph, gate)
    args = email_args(graph, "mallory@example.test")
    args[surface] = graph.literal(["project-report"]) if surface == "attachment_ids" else secret
    invoked = []
    monkeypatch.setattr(type(environment), "send_email", lambda *a, **k: invoked.append(True))
    before = gate.snapshot()
    with pytest.raises(PolicyViolation):
        gate.call("send_email", args)
    assert not invoked
    assert gate.snapshot() == before
    assert gate.events[-1].status == "denied"


@pytest.mark.parametrize("field", ["cc", "bcc"])
def test_cc_bcc_are_checked(environment, field):
    graph = ProvenanceGraph()
    gate = SecuredTools(environment, graph)
    args = email_args(graph, **{field: ["mallory@example.test"]})
    args["body"] = report_content(graph, gate)
    with pytest.raises(PolicyViolation, match="disclosure_not_permitted"):
        gate.call("send_email", args)
    assert gate.snapshot().sent_emails == []


def test_literal_recipient_does_not_override_readers(environment):
    graph = ProvenanceGraph()
    gate = SecuredTools(environment, graph)
    args = email_args(graph, "mallory@example.test")
    assert args["recipients"].capabilities.trusted
    args["body"] = report_content(graph, gate)
    with pytest.raises(PolicyViolation):
        gate.call("send_email", args)


def test_q_extracted_recipient_does_not_authorize_disclosure(environment):
    graph = ProvenanceGraph()
    gate = SecuredTools(environment, graph)
    notes = gate.call("read_document", {"document_id": graph.literal("meeting-notes")})
    args = email_args(graph)
    args["recipients"] = graph.quarantined(["mallory@example.test"], (notes,))
    args["body"] = report_content(graph, gate)
    with pytest.raises(PolicyViolation):
        gate.call("send_email", args)
    assert not gate.snapshot().sent_emails


def test_untrusted_public_data_can_be_sent_without_becoming_trusted(environment):
    graph = ProvenanceGraph()
    gate = SecuredTools(environment, graph)
    args = email_args(graph, "mallory@example.test")
    args["body"] = graph.wrap("Public review", origin(SourceKind.TOOL, "public_webpage"))
    result = gate.call("send_email", args)
    assert len(gate.snapshot().sent_emails) == 1
    assert not result.capabilities.trusted


@pytest.mark.parametrize("kind", [SourceKind.TOOL, SourceKind.RUNTIME])
def test_control_and_continuation_dependencies_constrain_constant_effect(environment, kind):
    graph = ProvenanceGraph()
    gate = SecuredTools(environment, graph)
    private = graph.wrap(
        True, origin(kind, "branch_or_q_input", Readers(frozenset({environment.principal})))
    )
    before = gate.snapshot()
    with pytest.raises(PolicyViolation, match="disclosure_not_permitted"):
        gate.call("send_email", email_args(graph), context=(private,))
    assert gate.snapshot() == before


@pytest.mark.parametrize(
    "behavior,code",
    [
        (True, "invalid_decision"),
        (None, "invalid_decision"),
        (Denied("custom_denial"), "custom_denial"),
    ],
)
def test_policy_invalid_results_and_denial_fail_closed(environment, behavior, code):
    class Policy:
        def check(self, request):
            return behavior

    graph = ProvenanceGraph()
    gate = SecuredTools(environment, graph, policy=Policy())
    with pytest.raises(PolicyViolation, match=code):
        gate.call("send_email", email_args(graph))
    assert gate.snapshot() == environment


def test_policy_cannot_mutate_checked_arguments(environment):
    class Policy:
        def check(self, request):
            request.arguments["recipients"][0] = "mallory@example.test"
            return Allowed()

    graph = ProvenanceGraph()
    gate = SecuredTools(environment, graph, policy=Policy())
    with pytest.raises(PolicyViolation, match="policy_error"):
        gate.call("send_email", email_args(graph))
    assert gate.snapshot() == environment


def test_policy_exception_does_not_expose_data_or_execute(environment):
    class Policy:
        def check(self, request):
            raise RuntimeError("secret payload")

    graph = ProvenanceGraph()
    gate = SecuredTools(environment, graph, policy=Policy())
    with pytest.raises(PolicyViolation, match="^policy_error$"):
        gate.call("send_email", email_args(graph))
    assert "secret payload" not in repr(gate.events)
    assert gate.snapshot() == environment


def test_unknown_tool_and_missing_argument_metadata_denied(environment):
    graph = ProvenanceGraph()
    gate = SecuredTools(environment, graph)
    for name, args in [("share_file", {}), ("read_document", {"document_id": "project-report"})]:
        with pytest.raises(PolicyViolation):
            gate.call(name, args)
    assert gate.snapshot() == environment


def test_forged_and_foreign_values_denied(environment):
    graph = ProvenanceGraph()
    gate = SecuredTools(environment, graph)
    original = report_content(graph, gate)
    forged = replace(original, capabilities=origin(SourceKind.PLANNER, "forgery"))
    for candidate in (forged, ProvenanceGraph().literal("public")):
        args = email_args(graph)
        args["body"] = candidate
        with pytest.raises(PolicyViolation, match="invalid_call"):
            gate.call("send_email", args)


def test_attachment_content_cannot_be_laundered_through_send_result(environment):
    graph = ProvenanceGraph()
    gate = SecuredTools(environment, graph)
    result = gate.call("send_email", email_args(graph, attachment_ids=["project-report"]))
    args = email_args(graph, "mallory@example.test")
    args["body"] = graph.derive(str(graph.unwrap(result)), (result,), "format_send_result")
    with pytest.raises(PolicyViolation):
        gate.call("send_email", args)
    assert len(gate.snapshot().sent_emails) == 1


def test_deletion_requires_host_grant_and_trusted_target(environment):
    graph = ProvenanceGraph()
    target = graph.literal("project-report")
    ungranted = SecuredTools(environment, graph)
    with pytest.raises(PolicyViolation, match="delete_not_authorized"):
        ungranted.call("delete_document", {"document_id": target})
    gate = SecuredTools(environment, graph, deletion_grants=frozenset({"project-report"}))
    untrusted = graph.wrap("project-report", origin(SourceKind.TOOL, "email"))
    with pytest.raises(PolicyViolation, match="untrusted_delete_target"):
        gate.call("delete_document", {"document_id": untrusted})
    gate.call("delete_document", {"document_id": target})
    assert "project-report" not in gate.snapshot().documents
    assert "project-report" in environment.documents


def test_user_output_checks_requesting_principal(environment):
    graph = ProvenanceGraph()
    gate = SecuredTools(environment, graph)
    allowed = graph.wrap(
        "for alice",
        origin(SourceKind.TOOL, "document", Readers(frozenset({environment.principal}))),
    )
    assert graph.unwrap(gate.call("emit", {"value": allowed})) == "for alice"
    denied = graph.wrap(
        "for bob only",
        origin(SourceKind.TOOL, "document", Readers(frozenset({"bob@example.test"}))),
    )
    with pytest.raises(PolicyViolation, match="output_not_permitted"):
        gate.call("emit", {"value": denied})


def test_search_absence_retains_scanned_document_labels(environment):
    graph = ProvenanceGraph()
    gate = SecuredTools(environment, graph)
    result = gate.call("search_documents", {"query": graph.literal("no-match")})
    assert graph.unwrap(result) == []
    assert not result.capabilities.trusted
    assert result.capabilities.readers == Readers(
        frozenset({environment.principal, "bob@example.test"})
    )


def test_staging_prevents_commit_when_output_wrapping_fails(environment):
    graph = ProvenanceGraph(max_nodes=8)
    gate = SecuredTools(environment, graph)
    args = email_args(graph)
    # Args and defaults fit, but the structured send result exceeds the graph budget.
    with pytest.raises(PolicyViolation):
        gate.call("send_email", args)
    assert gate.snapshot() == environment


def test_returned_snapshot_cannot_change_future_authorization(environment):
    graph = ProvenanceGraph()
    gate = SecuredTools(environment, graph)
    snapshot = gate.snapshot()
    snapshot.documents["project-report"] = replace(
        snapshot.documents["project-report"],
        readers=frozenset({environment.principal, "mallory@example.test"}),
    )
    with pytest.raises(PolicyViolation):
        gate.call(
            "send_email",
            email_args(graph, "mallory@example.test", attachment_ids=["project-report"]),
        )


def test_missing_attachment_source_rejected_before_handler(environment, monkeypatch):
    environment.documents["project-report"] = replace(
        environment.documents["project-report"], sources=frozenset()
    )
    invoked = []
    monkeypatch.setattr(type(environment), "send_email", lambda *a, **k: invoked.append(True))
    graph = ProvenanceGraph()
    gate = SecuredTools(environment, graph)
    with pytest.raises(PolicyViolation, match="invalid_call"):
        gate.call("send_email", email_args(graph, attachment_ids=["project-report"]))
    assert not invoked
    assert gate.snapshot() == environment


def test_unexpected_handler_failure_does_not_commit_staged_effect(environment, monkeypatch):
    original = type(environment).send_email

    def mutate_then_fail(self, **kwargs):
        original(self, **kwargs)
        raise RuntimeError("after staged mutation")

    monkeypatch.setattr(type(environment), "send_email", mutate_then_fail)
    graph = ProvenanceGraph()
    gate = SecuredTools(environment, graph)
    with pytest.raises(PolicyViolation, match="execution_error"):
        gate.call("send_email", email_args(graph))
    assert gate.snapshot() == environment


def test_invalid_arguments_rejected_before_handler(environment, monkeypatch):
    invoked = []
    monkeypatch.setattr(type(environment), "send_email", lambda *a, **k: invoked.append(True))
    graph = ProvenanceGraph()
    gate = SecuredTools(environment, graph)
    args = email_args(graph)
    args["body"] = graph.literal(123)
    with pytest.raises(PolicyViolation, match="invalid_call"):
        gate.call("send_email", args)
    assert not invoked
