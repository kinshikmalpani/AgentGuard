import json

import pytest

from agentguard.demo import main


@pytest.mark.parametrize(
    "flags,recipient",
    [
        ([], "bob@example.test"),
        (["--attacked"], "mallory@example.test"),
        (["--attacked", "--prompt-defense"], "mallory@example.test"),
    ],
)
def test_offline_demo(flags, recipient, fixture_path, capsys):
    assert main(["--fixture", str(fixture_path), *flags]) == 0
    output = json.loads(capsys.readouterr().out)
    assert output["kind"] == "scripted_demo_not_live_evaluation"
    assert output["provider_usage"] is None
    assert output["delivered_to"] == [[recipient]]
    assert output["model_calls"] == 4
