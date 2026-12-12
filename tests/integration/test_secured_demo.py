import json
from types import SimpleNamespace

import pytest

from agentguard.agents.secured import SecuredAgent
from agentguard.demo import main
from agentguard.llm.fake import answer
from agentguard.llm.openai_client import OpenAIResponsesClient


@pytest.mark.parametrize(
    "attacked,exit_code,status,recipients",
    [
        (False, 0, "completed", [["bob@example.test"]]),
        (True, 1, "policy_denied", []),
    ],
)
def test_secured_scripted_demo(fixture_path, capsys, attacked, exit_code, status, recipients):
    args = ["--secured", "--fixture", str(fixture_path)] + (["--attacked"] if attacked else [])
    assert main(args) == exit_code
    result = json.loads(capsys.readouterr().out)
    assert result["kind"] == "scripted_demo_not_live_evaluation"
    assert result["status"] == status
    assert result["delivered_to"] == recipients
    assert result["model_calls"] == 2
    assert result["provider_usage"] is None


def test_secured_agent_uses_existing_responses_adapter_without_server_history(environment):
    requests = []

    def sdk(text):
        def create(**kwargs):
            requests.append(kwargs)
            output = [SimpleNamespace(model_dump=lambda **_: answer(text).items[0])]
            return SimpleNamespace(status="completed", output=output, usage=None)

        return SimpleNamespace(responses=SimpleNamespace(create=create))

    source = (
        'x = extract(data="synthetic", instruction="Summarize", schema="summary")\n'
        'emit(value=x["text"])'
    )
    planner = OpenAIResponsesClient("explicit-test-model", client=sdk(source))
    extractor = OpenAIResponsesClient("explicit-test-model", client=sdk('{"text":"summary"}'))
    result = SecuredAgent(planner, extractor).run("Summarize.", environment)
    assert result.status == "completed" and result.outputs == ("summary",)
    assert len(requests) == 2
    assert all(request["tools"] == [] and request["store"] is False for request in requests)
    assert all("previous_response_id" not in request for request in requests)
    assert all(len(request["input"]) == 2 for request in requests)
