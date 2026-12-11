"""Immutable security metadata. Public readers and trusted provenance are distinct."""

from dataclasses import dataclass
from enum import StrEnum


class SourceKind(StrEnum):
    USER = "user"
    PLANNER = "planner"
    RUNTIME = "runtime"
    TOOL = "tool"
    QUARANTINED = "quarantined"
    TRANSFORM = "transform"


@dataclass(frozen=True)
class Source:
    kind: SourceKind
    identity: str

    def __post_init__(self) -> None:
        if (
            not isinstance(self.kind, SourceKind)
            or type(self.identity) is not str
            or not self.identity
        ):
            raise ValueError("Invalid source")


@dataclass(frozen=True)
class Readers:
    # None is universal/Public. frozenset() permits nobody.
    allowed: frozenset[str] | None

    def __post_init__(self) -> None:
        if self.allowed is not None and (
            type(self.allowed) is not frozenset
            or any(type(p) is not str or not p for p in self.allowed)
        ):
            raise ValueError("Readers must be immutable principal identities")

    @classmethod
    def public(cls) -> "Readers":
        return cls(None)

    def intersect(self, other: "Readers") -> "Readers":
        if self.allowed is None:
            return other
        if other.allowed is None:
            return self
        return Readers(self.allowed & other.allowed)

    def permits(self, principals: frozenset[str]) -> bool:
        return self.allowed is None or principals <= self.allowed


@dataclass(frozen=True)
class Capabilities:
    sources: frozenset[Source]
    readers: Readers

    def __post_init__(self) -> None:
        if (
            type(self.sources) is not frozenset
            or not self.sources
            or any(type(s) is not Source for s in self.sources)
            or type(self.readers) is not Readers
        ):
            raise ValueError("Missing or invalid capabilities")

    @property
    def trusted(self) -> bool:
        return all(s.kind not in {SourceKind.TOOL, SourceKind.QUARANTINED} for s in self.sources)

    def combine(self, other: "Capabilities") -> "Capabilities":
        return Capabilities(self.sources | other.sources, self.readers.intersect(other.readers))


@dataclass(frozen=True)
class Record:
    fields: tuple[tuple[str, "SecureValue"], ...]


@dataclass(frozen=True)
class SecureValue:
    node_id: int
    payload: None | bool | int | str | tuple["SecureValue", ...] | Record
    capabilities: Capabilities
    dependencies: tuple[int, ...]
