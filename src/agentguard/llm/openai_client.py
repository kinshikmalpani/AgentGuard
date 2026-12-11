"""Opt-in OpenAI Responses adapter; no model or API key is chosen implicitly."""

import copy
from collections.abc import Sequence
from typing import Any

from agentguard.llm.client import Item, ModelError, ModelReply, Usage


class OpenAIResponsesClient:
    def __init__(
        self,
        model: str,
        *,
        max_output_tokens: int = 2048,
        timeout_seconds: float = 60,
        client: Any = None,
    ) -> None:
        if not model.strip() or max_output_tokens <= 0 or timeout_seconds <= 0:
            raise ValueError("Explicit model and positive output/timeout limits required")
        if client is None:
            from openai import OpenAI

            # The SDK reads OPENAI_API_KEY only when this adapter is explicitly created.
            client = OpenAI(timeout=timeout_seconds, max_retries=0)
        self._client = client
        self.model = model
        self.max_output_tokens = max_output_tokens

    def respond(self, messages: Sequence[Item], tools: Sequence[Item]) -> ModelReply:
        try:
            response = self._client.responses.create(
                model=self.model,
                input=copy.deepcopy(list(messages)),
                tools=copy.deepcopy(list(tools)),
                max_output_tokens=self.max_output_tokens,
                parallel_tool_calls=False,
                store=False,
                include=["reasoning.encrypted_content"],
            )
            if response.status != "completed":
                raise ModelError("Provider response incomplete")
            usage = None
            if response.usage is not None:
                usage = Usage(response.usage.input_tokens, response.usage.output_tokens)
            return ModelReply(
                tuple(item.model_dump(exclude_none=True) for item in response.output), usage
            )
        except ModelError:
            raise
        except Exception:
            # Never put provider request bodies, auth headers, or error text in a transcript.
            raise ModelError("Provider request failed") from None
