"""Fresh text-only requests and payload-free usage/latency accounting.

The backend is a trusted stateless ModelClient. No replies, reasoning items or
tool transcripts are ever replayed into a later request through this wrapper.
"""

import copy
import json
import time
from dataclasses import dataclass

from agentguard.llm.client import ModelClient, ModelError, ModelReply, Usage


@dataclass(frozen=True)
class ModelEvent:
    role: str
    ordinal: int
    status: str
    usage: Usage | None
    duration_seconds: float


def response_text(reply: ModelReply, max_characters: int) -> str:
    if type(reply) is not ModelReply:
        raise ModelError("invalid_response")
    parts, count = [], 0
    for item in reply.items:
        if type(item) is not dict:
            raise ModelError("invalid_response")
        if item.get("type") == "reasoning":
            continue
        if item.get("type") != "message" or item.get("role") != "assistant":
            raise ModelError("text_response_required")
        if type(item.get("content")) is not list:
            raise ModelError("invalid_response")
        for part in item["content"]:
            if (
                type(part) is not dict
                or part.get("type") != "output_text"
                or type(part.get("text")) is not str
            ):
                raise ModelError("text_response_required")
            count += len(part["text"])
            if count > max_characters:
                raise ModelError("response_limit")
            parts.append(part["text"])
    if not parts or not "".join(parts).strip():
        raise ModelError("empty_response")
    return "".join(parts)


class IsolatedTextModel:
    def __init__(
        self,
        backend: ModelClient,
        role: str,
        *,
        max_request_characters=262_144,
        max_response_characters=32_768,
    ):
        if role not in {"planner", "extractor"} or any(
            type(n) is not int or n <= 0 for n in (max_request_characters, max_response_characters)
        ):
            raise ValueError("invalid_isolated_model_configuration")
        self.backend = backend
        self.role = role
        self.max_request_characters = max_request_characters
        self.max_response_characters = max_response_characters
        self._events: list[ModelEvent] = []

    @property
    def events(self) -> tuple[ModelEvent, ...]:
        return tuple(self._events)

    def ask(self, system: str, user: str) -> str:
        messages = [{"role": "system", "content": system}, {"role": "user", "content": user}]
        if len(json.dumps(messages)) > self.max_request_characters:
            raise ModelError("request_limit")
        started = time.perf_counter()
        usage, status = None, "error"
        try:
            reply = self.backend.respond(copy.deepcopy(messages), [])
            if type(reply) is ModelReply and (reply.usage is None or type(reply.usage) is Usage):
                usage = reply.usage
            else:
                raise ModelError("invalid_response")
            text = response_text(reply, self.max_response_characters)
            status = "returned"
            return text
        except ModelError:
            # Backend error messages may contain payloads, so expose a fixed code.
            raise ModelError("model_request_failed") from None
        except Exception:
            raise ModelError("model_request_failed") from None
        finally:
            self._events.append(
                ModelEvent(
                    self.role, len(self._events) + 1, status, usage, time.perf_counter() - started
                )
            )


def total_usage(events: tuple[ModelEvent, ...]) -> Usage | None:
    if not events or any(event.usage is None for event in events):
        return None
    return Usage(
        sum(e.usage.input_tokens for e in events), sum(e.usage.output_tokens for e in events)
    )
