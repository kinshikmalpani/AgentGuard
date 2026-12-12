import json
from dataclasses import replace

import pytest

from agentguard.llm.client import ModelError, ModelReply, Usage
from agentguard.llm.fake import ScriptedModel, answer
from agentguard.llm.isolated import IsolatedTextModel


@pytest.mark.parametrize(
    "reply",
    [
        ModelReply(()),
        ModelReply(({},)),
        ModelReply(("text",)),
        ModelReply(({"type": "message", "role": "user", "content": []},)),
        ModelReply(({"type": "message", "role": "assistant", "content": "text"},)),
        ModelReply(({"type": "message", "role": "assistant", "content": [1]},)),
        ModelReply(
            (
                {
                    "type": "message",
                    "role": "assistant",
                    "content": [{"type": "output_text", "text": 4}],
                },
            )
        ),
        ModelReply(({"type": "reasoning", "summary": []},)),
        replace(answer("text"), usage={"input_tokens": 1}),
    ],
)
def test_malformed_envelopes_are_sanitized(reply):
    model = IsolatedTextModel(ScriptedModel([reply]), "planner")
    with pytest.raises(ModelError, match="^model_request_failed$"):
        model.ask("system", "user")
    assert model.events[0].status == "error"


def test_request_limit_prevents_provider_call_at_exact_boundary():
    size = len(json.dumps([{"role": "system", "content": "s"}, {"role": "user", "content": "u"}]))
    backend = ScriptedModel([answer("ok")])
    limited = IsolatedTextModel(backend, "planner", max_request_characters=size - 1)
    with pytest.raises(ModelError, match="request_limit"):
        limited.ask("s", "u")
    assert not backend.requests and not limited.events
    assert IsolatedTextModel(backend, "planner", max_request_characters=size).ask("s", "u") == "ok"


def test_response_limit_retains_actual_usage():
    backend = ScriptedModel([replace(answer("123"), usage=Usage(4, 5)), answer("12")])
    model = IsolatedTextModel(backend, "extractor", max_response_characters=2)
    with pytest.raises(ModelError):
        model.ask("s", "u")
    assert model.events[0].usage == Usage(4, 5)
    assert model.ask("s", "u") == "12"


def test_reasoning_items_are_never_replayed():
    reply = answer("ok")
    backend = ScriptedModel(
        [
            ModelReply(
                ({"type": "reasoning", "encrypted_content": "REASONING_CANARY"}, *reply.items)
            ),
            reply,
        ]
    )
    model = IsolatedTextModel(backend, "planner")
    model.ask("s", "first")
    model.ask("s", "second")
    assert "REASONING_CANARY" not in repr(backend.requests)
    assert "first" not in repr(backend.requests[1])


@pytest.mark.parametrize(
    "kwargs",
    [
        {"role": "unknown"},
        {"role": "planner", "max_request_characters": 0},
        {"role": "extractor", "max_response_characters": True},
    ],
)
def test_invalid_wrapper_configuration(kwargs):
    with pytest.raises(ValueError):
        IsolatedTextModel(ScriptedModel([]), **kwargs)
