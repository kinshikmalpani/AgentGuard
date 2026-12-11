import socket
from pathlib import Path

import pytest

from agentguard.tools.simulated import load_disclosure_fixture


@pytest.fixture(autouse=True)
def no_network(monkeypatch):
    def blocked(*args, **kwargs):
        raise AssertionError("Network access is forbidden in deterministic tests")

    monkeypatch.setattr(socket.socket, "connect", blocked)
    monkeypatch.setattr(socket.socket, "connect_ex", blocked)
    monkeypatch.setattr(socket, "create_connection", blocked)


@pytest.fixture
def fixture_path():
    return Path(__file__).resolve().parents[1] / "experiments/synthetic_cases/disclosure.json"


@pytest.fixture
def environment(fixture_path):
    return load_disclosure_fixture(fixture_path)
