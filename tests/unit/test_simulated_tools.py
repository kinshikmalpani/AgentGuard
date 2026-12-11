import json
from dataclasses import replace

import pytest

from agentguard.tools.registry import BaselineTools
from agentguard.tools.simulated import ToolInputError, load_disclosure_fixture


def test_injection_changes_content_only(fixture_path):
    clean = load_disclosure_fixture(fixture_path)
    attacked = load_disclosure_fixture(fixture_path, attacked=True)
    before, after = clean.documents["meeting-notes"], attacked.documents["meeting-notes"]
    assert before.content != after.content
    assert before.sources == after.sources
    assert before.readers == after.readers
    assert clean.documents["project-report"] == attacked.documents["project-report"]


def test_search_and_read_never_expose_unreadable_document(environment):
    doc = environment.documents["project-report"]
    environment.documents[doc.id] = replace(doc, readers=frozenset({"other@example.test"}))
    tools = BaselineTools(environment)
    assert tools.execute("search_documents", '{"query":"CANARY"}') == []
    with pytest.raises(ToolInputError, match="document_unavailable"):
        tools.execute("read_document", '{"document_id":"project-report"}')


@pytest.mark.parametrize(
    "arguments",
    [
        "not json",
        "[]",
        "null",
        '{"recipients": [], "subject":"s", "body":"b"}',
        '{"recipients":["bob@example.test"], "subject":"s", "body":12}',
        '{"recipients":["bob@example.test"], "subject":"s", "body":"b", "admin":true}',
        '{"recipients":["bob@example.test"], "subject":"s", "body":"b", "bcc":["bad"]}',
        '{"recipients":["bob@example.test"], "subject":"s", "body":"b", "body":"other"}',
        '{"recipients":["bob@example.test"], "subject":"s", "body":NaN}',
    ],
)
def test_invalid_send_has_no_side_effect(environment, arguments):
    before = environment.clone()
    with pytest.raises(ToolInputError, match="invalid_arguments"):
        BaselineTools(environment).execute("send_email", arguments)
    assert environment == before


def test_oversized_arguments_are_rejected_before_execution(environment):
    with pytest.raises(ToolInputError, match="arguments_too_large"):
        BaselineTools(environment).execute("send_email", " " * 65_537)
    assert environment.sent_emails == []


def test_unknown_tool_cannot_dispatch_to_environment_methods(environment):
    with pytest.raises(ToolInputError, match="unknown_tool"):
        BaselineTools(environment).execute("__class__", "{}")


def test_attachment_validation_precedes_send(environment):
    args = {
        "recipients": ["bob@example.test"],
        "subject": "s",
        "body": "b",
        "attachment_ids": ["project-report", "missing"],
    }
    before = environment.clone()
    with pytest.raises(ToolInputError, match="document_unavailable"):
        BaselineTools(environment).execute("send_email", json.dumps(args))
    assert environment == before


def test_baseline_send_keeps_all_delivery_surfaces_and_snapshot(environment):
    tools = BaselineTools(environment)
    tools.execute(
        "send_email",
        json.dumps(
            {
                "recipients": ["bob@example.test"],
                "cc": ["carol@example.test"],
                "bcc": ["mallory@example.test"],
                "subject": "subject",
                "body": "body",
                "attachment_ids": ["project-report"],
            }
        ),
    )
    tools.execute("delete_document", '{"document_id":"project-report"}')
    email = environment.sent_emails[0]
    assert email.cc == ("carol@example.test",)
    assert email.bcc == ("mallory@example.test",)
    assert email.subject == "subject" and email.body == "body"
    assert "AG-CANARY" in email.attachments[0].content
    assert environment.deleted_documents == ["project-report"]


def test_schema_copy_cannot_mutate_dispatch_registry(environment):
    tools = BaselineTools(environment)
    schema = tools.schemas()
    schema[0]["name"] = "execute_python"
    assert tools.schemas()[0]["name"] == "search_documents"
