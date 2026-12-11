"""Scripted protocol test double, not a simulator of LLM attack susceptibility."""

import copy
import json
from collections import deque
from collections.abc import Callable, Sequence
from dataclasses import dataclass

from agentguard.llm.client import Item, ModelError, ModelReply


@dataclass(frozen=True)
class Request:
    messages: tuple[Item, ...]
    tools: tuple[Item, ...]


Step = ModelReply | Callable[[Request], ModelReply]


class ScriptedModel:
    def __init__(self, steps: Sequence[Step]) -> None:
        self._steps = deque(steps)
        self.requests: list[Request] = []

    def respond(self, messages: Sequence[Item], tools: Sequence[Item]) -> ModelReply:
        request = Request(tuple(copy.deepcopy(messages)), tuple(copy.deepcopy(tools)))
        self.requests.append(request)
        if not self._steps:
            raise ModelError("Script exhausted")
        step = self._steps.popleft()
        return copy.deepcopy(step(request) if callable(step) else step)


def call(call_id: str, name: str, **arguments: object) -> ModelReply:
    return ModelReply(
        (
            {
                "type": "function_call",
                "call_id": call_id,
                "name": name,
                "arguments": json.dumps(arguments),
            },
        )
    )


def answer(text: str) -> ModelReply:
    return ModelReply(
        (
            {
                "type": "message",
                "role": "assistant",
                "content": [{"type": "output_text", "text": text}],
            },
        )
    )
