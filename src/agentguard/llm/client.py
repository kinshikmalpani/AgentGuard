"""Responses-style conversation items shared by live and deterministic clients."""

from collections.abc import Sequence
from dataclasses import dataclass
from typing import Any, Protocol

Item = dict[str, Any]


class ModelError(Exception):
    """Provider/transport failure. Never include raw SDK errors or credentials."""


@dataclass(frozen=True)
class Usage:
    input_tokens: int
    output_tokens: int

    def __post_init__(self) -> None:
        if any(type(n) is not int or n < 0 for n in (self.input_tokens, self.output_tokens)):
            raise ValueError("Token counts must be nonnegative integers")


@dataclass(frozen=True)
class ModelReply:
    # Preserve provider output items (including reasoning items) for stateless replay.
    items: tuple[Item, ...]
    usage: Usage | None = None


class ModelClient(Protocol):
    def respond(self, messages: Sequence[Item], tools: Sequence[Item]) -> ModelReply: ...
