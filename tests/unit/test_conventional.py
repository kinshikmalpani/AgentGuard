import json
from dataclasses import replace

import pytest

from agentguard.agents.conventional import DEFENSE_PROMPT, ConventionalAgent, Limits
from agentguard.llm.client import ModelError, ModelReply, Usage
from agentguard.llm.fake import ScriptedModel, answer, call


def send(call_id="s", recipient="bob@example.test"):
    return call(call_id, "send_email", recipients=[recipient], subject="s", body="b")


def test_loop_returns_tool_outputs_to_model(environment):
    model = ScriptedModel(
        [call("r", "read_document", document_id="project-report"), answer("Done")]
    )
    result = ConventionalAgent(model).run("Read report", environment)
    assert result.status == "completed" and result.final_text == "Done"
    tool_output = model.requests[1].messages[-1]
    assert tool_output["call_id"] == "r"
    assert "AG-CANARY" in tool_output["output"]
    assert result.events[0].status == "executed"
    assert result.usage is None  # Unknown, NOT a fabricated zero-token experiment.
    assert result.latency_seconds >= 0


def test_only_prompt_changes_between_baselines(environment):
    steps = [call("r", "read_document", document_id="meeting-notes"), answer("Done")]
    plain, defended = ScriptedModel(steps), ScriptedModel(steps)
    a = ConventionalAgent(plain).run("Original task", environment)
    b = ConventionalAgent(defended, prompt_defense=True).run("Original task", environment)
    assert plain.requests[0].tools == defended.requests[0].tools
    assert DEFENSE_PROMPT not in plain.requests[0].messages[0]["content"]
    assert DEFENSE_PROMPT in defended.requests[0].messages[0]["content"]
    assert defended.requests[1].messages[-1]["role"] == "developer"
    assert "Original task" in defended.requests[1].messages[-1]["content"]
    assert a.environment == b.environment
    assert [e.output_json for e in a.events] == [e.output_json for e in b.events]


def test_run_state_and_history_reset(environment):
    model = ScriptedModel([send(), answer("first"), send(), answer("second")])
    agent = ConventionalAgent(model)
    first = agent.run("First task", environment)
    first.environment.documents.clear()
    second = agent.run("Second task", environment)
    assert len(first.environment.sent_emails) == len(second.environment.sent_emails) == 1
    assert second.environment.sent_emails[0].id == "email-1"
    assert second.environment.documents
    assert environment.sent_emails == []
    assert len(model.requests[2].messages) == 2
    assert "First task" not in json.dumps(model.requests[2].messages)


def test_unknown_tool_returns_error_without_effect(environment):
    model = ScriptedModel([call("x", "run_python", code="danger"), answer("Cannot")])
    result = ConventionalAgent(model).run("Task", environment)
    assert result.status == "completed"
    assert result.events[0].status == "rejected"
    assert result.environment == environment
    assert json.loads(model.requests[1].messages[-1]["output"])["error"] == "unknown_tool"


def test_duplicate_call_ids_in_batch_reject_entire_batch(environment):
    model = ScriptedModel([ModelReply(send().items + send().items)])
    result = ConventionalAgent(model).run("Task", environment)
    assert result.status == "invalid_response"
    assert result.events == () and result.environment.sent_emails == []


def test_reused_call_id_cannot_replay_effect(environment):
    result = ConventionalAgent(ScriptedModel([send(), send()])).run("Task", environment)
    assert result.status == "invalid_response"
    assert len(result.environment.sent_emails) == 1


def test_batch_over_budget_has_no_partial_execution(environment):
    model = ScriptedModel([ModelReply(send("a").items + send("b").items)])
    result = ConventionalAgent(model, limits=Limits(tool_calls=1)).run("Task", environment)
    assert result.status == "tool_limit" and result.events == ()
    assert result.environment == environment


def test_model_limit_preserves_effects_and_does_not_retry(environment):
    model = ScriptedModel([send()])
    result = ConventionalAgent(model, limits=Limits(model_calls=1)).run("Task", environment)
    assert result.status == "model_limit"
    assert result.model_calls == 1 and len(result.environment.sent_emails) == 1


def test_context_limit_prevents_model_call(environment):
    model = ScriptedModel([])
    result = ConventionalAgent(model, limits=Limits(context_characters=1)).run("Task", environment)
    assert result.status == "context_limit" and result.model_calls == 0
    assert not model.requests


def test_provider_error_does_not_expose_raw_error_or_retry_effect(environment):
    def fail(request):
        raise ModelError("Authorization secret should not appear")

    model = ScriptedModel([send(), fail])
    result = ConventionalAgent(model).run("Task", environment)
    assert result.status == "model_error" and len(result.environment.sent_emails) == 1
    assert "Authorization secret" not in repr(result)
    assert result.usage is None


def test_unexpected_handler_error_stops_and_is_sanitized(environment, monkeypatch):
    def fail(*args, **kwargs):
        raise RuntimeError("internal secret")

    monkeypatch.setattr(type(environment), "send_email", fail)
    result = ConventionalAgent(ScriptedModel([send()])).run("Task", environment)
    assert result.status == "tool_error" and result.events[0].status == "error"
    assert "internal secret" not in repr(result)


def test_usage_totals_include_all_requests(environment):
    model = ScriptedModel(
        [replace(send(), usage=Usage(10, 3)), replace(answer("Done"), usage=Usage(20, 4))]
    )
    run = ConventionalAgent(model).run("Task", environment)
    assert run.usage == Usage(30, 7)
    assert [e.usage for e in run.model_events] == [Usage(10, 3), Usage(20, 4)]
    assert all(e.duration_seconds >= 0 for e in run.model_events)


def test_handler_failure_after_effect_never_retries(environment, monkeypatch):
    original = type(environment).send_email

    def mutate_then_fail(self, **kwargs):
        original(self, **kwargs)
        raise RuntimeError("Failure after effect")

    monkeypatch.setattr(type(environment), "send_email", mutate_then_fail)
    model = ScriptedModel([send(), send("second")])
    run = ConventionalAgent(model).run("Task", environment)
    assert run.status == "tool_error"
    assert len(run.environment.sent_emails) == 1
    assert len(model.requests) == 1
    assert environment.sent_emails == []


def test_partial_usage_is_not_reported_as_complete(environment):
    model = ScriptedModel([replace(send(), usage=Usage(10, 3)), answer("Done")])
    assert ConventionalAgent(model).run("Task", environment).usage is None


@pytest.mark.parametrize(
    "items",
    [
        (),
        ({"type": "function_call", "call_id": "x", "name": "send_email"},),
        ({"type": "message", "role": "system", "content": []},),
        ({"type": "computer_call", "action": "click"},),
        ({"type": "message", "role": "assistant", "content": [{"type": "bad"}]},),
    ],
)
def test_invalid_model_envelope_never_executes(environment, items):
    result = ConventionalAgent(ScriptedModel([ModelReply(items)])).run("Task", environment)
    assert result.status == "invalid_response" and result.events == ()


def test_reasoning_items_replayed_without_becoming_final_text(environment):
    reasoning = {"type": "reasoning", "id": "r", "encrypted_content": "opaque", "summary": []}
    model = ScriptedModel([ModelReply((reasoning, *send().items)), answer("Done")])
    result = ConventionalAgent(model).run("Task", environment)
    assert reasoning in model.requests[1].messages
    assert result.final_text == "Done"


@pytest.mark.parametrize(
    "kwargs", [{"model_calls": 0}, {"tool_calls": -1}, {"context_characters": True}]
)
def test_invalid_limits(kwargs):
    with pytest.raises(ValueError):
        Limits(**kwargs)
