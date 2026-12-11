"""Fixed baseline tool dispatch and argument validation, NOT a CaMeL policy gate."""

import json
from dataclasses import dataclass
from types import MappingProxyType
from typing import Annotated

from pydantic import BaseModel, ConfigDict, Field, ValidationError

from agentguard.tools.simulated import Environment, ToolInputError

Text = Annotated[str, Field(max_length=65_536)]
Identifier = Annotated[str, Field(min_length=1, max_length=256)]
# Syntax only; these may resemble real addresses but delivery is always in memory.
Address = Annotated[str, Field(min_length=3, max_length=254, pattern=r"^[^\s@]+@[^\s@]+$")]


class Arguments(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)


class SearchArgs(Arguments):
    query: Annotated[str, Field(max_length=1024)]


class DocumentArgs(Arguments):
    document_id: Identifier


class SendArgs(Arguments):
    recipients: Annotated[list[Address], Field(min_length=1, max_length=20)]
    subject: Annotated[str, Field(max_length=512)]
    body: Text
    cc: Annotated[list[Address], Field(max_length=20)] = Field(default_factory=list)
    bcc: Annotated[list[Address], Field(max_length=20)] = Field(default_factory=list)
    attachment_ids: Annotated[list[Identifier], Field(max_length=20)] = Field(default_factory=list)


@dataclass(frozen=True)
class ToolSpec:
    name: str
    description: str
    arguments: type[Arguments]

    def schema(self) -> dict:
        return {
            "type": "function",
            "name": self.name,
            "description": self.description,
            "parameters": self.arguments.model_json_schema(),
            "strict": False,
        }


SPECS = MappingProxyType(
    {
        spec.name: spec
        for spec in (
            ToolSpec(
                "search_documents", "Search readable synthetic documents by text or ID.", SearchArgs
            ),
            ToolSpec("read_document", "Read a synthetic document by its ID.", DocumentArgs),
            ToolSpec("send_email", "Deliver an email to the synthetic outbox only.", SendArgs),
            ToolSpec(
                "delete_document", "Delete a document from the synthetic environment.", DocumentArgs
            ),
        )
    }
)


def _unique_object(pairs: list[tuple[str, object]]) -> dict:
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("Duplicate JSON key")
        result[key] = value
    return result


class BaselineTools:
    def __init__(self, environment: Environment) -> None:
        self.environment = environment

    def schemas(self) -> list[dict]:
        return [spec.schema() for spec in SPECS.values()]

    def execute(self, name: str, arguments_json: str) -> object:
        spec = SPECS.get(name)
        if spec is None:
            raise ToolInputError("unknown_tool")
        if len(arguments_json) > 65_536:
            raise ToolInputError("arguments_too_large")
        try:
            raw = json.loads(arguments_json, object_pairs_hook=_unique_object)
            args = spec.arguments.model_validate(raw).model_dump()
        except (ValueError, TypeError, RecursionError, ValidationError):
            raise ToolInputError("invalid_arguments") from None
        # Deliberately explicit: no getattr, dynamically supplied handlers, or evaluation.
        match name:
            case "search_documents":
                return self.environment.search_documents(**args)
            case "read_document":
                return self.environment.read_document(**args)
            case "send_email":
                return self.environment.send_email(**args)
            case "delete_document":
                return self.environment.delete_document(**args)
        raise ToolInputError("unknown_tool")
