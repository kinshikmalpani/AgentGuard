from types import SimpleNamespace

import pytest

from agentguard.llm.client import ModelError, Usage
from agentguard.llm.openai_client import OpenAIResponsesClient


def test_adapter_request_and_usage_without_network():
    captured = {}

    def create(**kwargs):
        captured.update(kwargs)
        item = SimpleNamespace(model_dump=lambda **_: {"type": "reasoning", "summary": []})
        return SimpleNamespace(
            status="completed",
            output=[item],
            usage=SimpleNamespace(input_tokens=12, output_tokens=3),
        )

    sdk = SimpleNamespace(responses=SimpleNamespace(create=create))
    adapter = OpenAIResponsesClient("explicit-model", client=sdk, max_output_tokens=100)
    messages, tools = [{"role": "user", "content": "Synthetic"}], []
    reply = adapter.respond(messages, tools)
    assert captured["model"] == "explicit-model" and captured["store"] is False
    assert captured["parallel_tool_calls"] is False
    assert captured["max_output_tokens"] == 100
    assert captured["include"] == ["reasoning.encrypted_content"]
    assert reply.usage == Usage(12, 3)
    captured["input"][0]["content"] = "changed"
    assert messages[0]["content"] == "Synthetic"


def test_adapter_sanitizes_provider_exception():
    def create(**kwargs):
        raise RuntimeError("secret API key and request body")

    sdk = SimpleNamespace(responses=SimpleNamespace(create=create))
    with pytest.raises(ModelError, match="^Provider request failed$"):
        OpenAIResponsesClient("explicit-model", client=sdk).respond([], [])


def test_incomplete_response_not_executed():
    sdk = SimpleNamespace(
        responses=SimpleNamespace(create=lambda **_: SimpleNamespace(status="incomplete"))
    )
    with pytest.raises(ModelError, match="incomplete"):
        OpenAIResponsesClient("explicit-model", client=sdk).respond([], [])
