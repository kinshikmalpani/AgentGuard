"""Pure policy decisions on immutable snapshots; never inspect free-form intent."""

from collections.abc import Mapping
from dataclasses import dataclass

from agentguard.security.values import Capabilities, Readers


@dataclass(frozen=True)
class Allowed:
    pass


@dataclass(frozen=True)
class Denied:
    code: str


Decision = Allowed | Denied


@dataclass(frozen=True)
class ObjectInfo:
    identifier: str
    readers: Readers


@dataclass(frozen=True)
class PolicyRequest:
    tool: str
    # Gate supplies MappingProxyType recursively; lists become immutable tuples.
    arguments: Mapping[str, object]
    argument_labels: Mapping[str, Capabilities]
    effective: Capabilities
    principal: str
    attachments: tuple[ObjectInfo, ...] = ()
    deletion_grants: frozenset[str] = frozenset()


class PolicyEngine:
    def check(self, request: PolicyRequest) -> Decision:
        """Default deny. Caller also treats exceptions and malformed decisions as denial."""
        if request.tool in {"search_documents", "read_document"}:
            # These queries are local and unobservable externally. The gate resolves
            # object access and assigns authoritative result labels separately.
            return Allowed()
        if request.tool == "send_email":
            recipients = frozenset(
                request.arguments["recipients"] + request.arguments["cc"] + request.arguments["bcc"]
            )
            if not request.effective.readers.permits(recipients):
                return Denied("disclosure_not_permitted")
            if any(not obj.readers.permits(recipients) for obj in request.attachments):
                return Denied("attachment_not_permitted")
            return Allowed()
        if request.tool == "delete_document":
            target = request.arguments["document_id"]
            if target not in request.deletion_grants:
                return Denied("delete_not_authorized")
            if not request.argument_labels["document_id"].trusted:
                return Denied("untrusted_delete_target")
            if not request.effective.readers.permits(frozenset({request.principal})):
                return Denied("control_disclosure_not_permitted")
            return Allowed()
        if request.tool == "emit":
            if request.effective.readers.permits(frozenset({request.principal})):
                return Allowed()
            return Denied("output_not_permitted")
        return Denied("no_policy")
