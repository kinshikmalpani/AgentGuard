"""Policy-mediated synthetic tools, separate from intentionally vulnerable baselines."""

import json
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from types import MappingProxyType

from agentguard.security.policies import Allowed, Denied, ObjectInfo, PolicyEngine, PolicyRequest
from agentguard.security.provenance import ProvenanceGraph, ValueErrorClosed, origin
from agentguard.security.values import Capabilities, Readers, SecureValue, Source, SourceKind
from agentguard.tools.registry import SPECS, BaselineTools
from agentguard.tools.simulated import Document, Environment, ToolInputError


class PolicyViolation(Exception):
    """Stable denial code; no payload or secret-bearing exception string."""


@dataclass(frozen=True)
class GateEvent:
    tool: str
    status: str
    code: str


def _freeze(raw):
    if isinstance(raw, dict):
        return MappingProxyType({key: _freeze(value) for key, value in raw.items()})
    if isinstance(raw, list):
        return tuple(_freeze(value) for value in raw)
    return raw


def _document_capabilities(doc: Document, tool: str) -> Capabilities:
    # Empty readers is valid deny-all, but a source must always be known.
    if not doc.sources:
        raise ValueErrorClosed("missing_object_source")
    return Capabilities(
        frozenset(Source(SourceKind.TOOL, f"{tool}:{doc.id}:{s}") for s in doc.sources),
        Readers(doc.readers),
    )


class SecuredTools:
    """Host-only gate. Generated programs will see individual registered functions."""

    def __init__(
        self,
        environment: Environment,
        graph: ProvenanceGraph,
        *,
        policy: PolicyEngine | None = None,
        deletion_grants: frozenset[str] = frozenset(),
    ) -> None:
        if type(deletion_grants) is not frozenset or any(
            type(x) is not str for x in deletion_grants
        ):
            raise ValueError("Invalid deletion grants")
        self._environment = environment.clone()
        self.graph = graph
        self._policy = policy if policy is not None else PolicyEngine()
        self._deletion_grants = deletion_grants
        self._events: list[GateEvent] = []

    @property
    def events(self) -> tuple[GateEvent, ...]:
        return tuple(self._events)

    def snapshot(self) -> Environment:
        return self._environment.clone()

    def _deny(self, tool: str, code: str):
        self._events.append(GateEvent(tool, "denied", code))
        raise PolicyViolation(code)

    def call(
        self,
        name: str,
        arguments: Mapping[str, SecureValue],
        *,
        context: Iterable[SecureValue] = (),
    ) -> SecureValue:
        """Both control and persistent continuation dependencies go in context."""
        try:
            return self._call(name, arguments, tuple(context))
        except PolicyViolation:
            raise
        except (ValueError, TypeError, KeyError, ToolInputError, RecursionError):
            return self._deny(name, "invalid_call")
        except Exception:
            return self._deny(name, "execution_error")

    def _call(
        self, name: str, arguments: Mapping[str, SecureValue], context: tuple[SecureValue, ...]
    ) -> SecureValue:
        if name not in SPECS and name != "emit":
            return self._deny(name, "unknown_tool")
        values = dict(arguments)
        for value in (*values.values(), *context):
            self.graph.require(value)
        raw = {key: self.graph.unwrap(value) for key, value in values.items()}
        if name == "emit":
            if set(raw) != {"value"}:
                return self._deny(name, "invalid_arguments")
        else:
            raw = SPECS[name].arguments.model_validate(raw).model_dump()
            # Label tool-schema defaults as trusted runtime values, never drop supplied labels.
            for key, value in raw.items():
                if key not in values:
                    values[key] = self.graph.wrap(value, origin(SourceKind.RUNTIME, "tool_default"))
        deps = (*values.values(), *context)
        effective = origin(SourceKind.RUNTIME, "tool_call")
        for value in deps:
            effective = effective.combine(value.capabilities)

        attachments: tuple[ObjectInfo, ...] = ()
        attachment_labels: tuple[Capabilities, ...] = ()
        if name == "send_email":
            documents = tuple(
                self._environment.readable_document(doc_id) for doc_id in raw["attachment_ids"]
            )
            # Missing authoritative metadata must fail before invoking any handler.
            attachment_labels = tuple(_document_capabilities(doc, name) for doc in documents)
            attachments = tuple(ObjectInfo(doc.id, Readers(doc.readers)) for doc in documents)
        request = PolicyRequest(
            name,
            _freeze(raw),
            MappingProxyType({k: v.capabilities for k, v in values.items()}),
            effective,
            self._environment.principal,
            attachments,
            self._deletion_grants,
        )
        try:
            decision = self._policy.check(request)
        except Exception:
            return self._deny(name, "policy_error")
        if type(decision) is not Allowed:
            # Policy codes are developer-controlled; no exception strings or payloads.
            return self._deny(
                name, decision.code if type(decision) is Denied else "invalid_decision"
            )

        # Run against a private staging copy, so even output-wrapping failures cannot
        # commit a half-completed simulated effect. This is NOT real-service rollback.
        staged = self._environment.clone()
        if name == "emit":
            output = self.graph.derive(raw["value"], deps, "emit")
        elif name == "read_document":
            doc = staged.readable_document(raw["document_id"])
            output = self.graph.wrap(
                staged.read_document(doc.id), _document_capabilities(doc, name), deps
            )
        elif name == "search_documents":
            # Whether a result is absent also depends on scanned readable documents.
            scanned = tuple(
                self.graph.wrap(None, _document_capabilities(doc, name))
                for doc in staged.documents.values()
                if staged.principal in doc.readers
            )
            matches = staged.search_documents(raw["query"])
            output = self.graph.wrap(
                matches, origin(SourceKind.RUNTIME, "search_result"), (*deps, *scanned)
            )
        else:
            result = BaselineTools(staged).execute(name, json.dumps(raw))
            label = origin(SourceKind.RUNTIME, "tool_result")
            # A send result contains attachment content too; retaining only the
            # attachment ID's label would launder the document through the outbox.
            for attachment_label in attachment_labels:
                label = label.combine(attachment_label)
            output = self.graph.wrap(result, label, deps)
        self._environment = staged
        self._events.append(GateEvent(name, "allowed", "allowed"))
        return output
