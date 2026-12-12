"""Developer-owned extraction schemas, never generated validators or classes."""

from types import MappingProxyType
from typing import Annotated

from pydantic import BaseModel, ConfigDict, Field


class Extraction(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)


class Summary(Extraction):
    text: Annotated[str, Field(max_length=16_384)]


class Recipients(Extraction):
    recipients: Annotated[
        list[Annotated[str, Field(min_length=3, max_length=254, pattern=r"^[^\s@]+@[^\s@]+$")]],
        Field(min_length=1, max_length=20),
    ]


SCHEMAS = MappingProxyType({"summary": Summary, "recipients": Recipients})
