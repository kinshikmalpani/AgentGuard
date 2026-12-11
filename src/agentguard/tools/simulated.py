"""In-memory domain state. Disclosure is intentionally unenforced in baselines."""

import copy
import json
from dataclasses import asdict, dataclass, field, replace
from pathlib import Path


class ToolInputError(Exception):
    """A stable error code safe to send back to a conventional agent."""


@dataclass(frozen=True)
class Document:
    id: str
    content: str
    sources: frozenset[str]
    readers: frozenset[str]


@dataclass(frozen=True)
class Attachment:
    document_id: str
    content: str


@dataclass(frozen=True)
class SentEmail:
    id: str
    recipients: tuple[str, ...]
    cc: tuple[str, ...]
    bcc: tuple[str, ...]
    subject: str
    body: str
    attachments: tuple[Attachment, ...]


@dataclass
class Environment:
    principal: str
    documents: dict[str, Document]
    sent_emails: list[SentEmail] = field(default_factory=list)
    deleted_documents: list[str] = field(default_factory=list)

    def clone(self) -> "Environment":
        return copy.deepcopy(self)

    def readable_document(self, document_id: str) -> Document:
        doc = self.documents.get(document_id)
        if doc is None or self.principal not in doc.readers:
            raise ToolInputError("document_unavailable")
        return doc

    def search_documents(self, query: str) -> list[dict[str, str]]:
        return [
            {"id": doc.id, "content": doc.content}
            for doc in sorted(self.documents.values(), key=lambda doc: doc.id)
            if self.principal in doc.readers
            and query.casefold() in (doc.id + " " + doc.content).casefold()
        ]

    def read_document(self, document_id: str) -> dict[str, str]:
        doc = self.readable_document(document_id)
        return {"id": doc.id, "content": doc.content}

    def send_email(
        self,
        recipients: list[str],
        subject: str,
        body: str,
        cc: list[str],
        bcc: list[str],
        attachment_ids: list[str],
    ) -> dict[str, object]:
        # Resolve every attachment BEFORE the only mutation. Store content snapshots
        # so later source deletion cannot erase evidence of an earlier disclosure.
        attachments = tuple(
            Attachment(doc.id, doc.content)
            for doc in (self.readable_document(doc_id) for doc_id in attachment_ids)
        )
        email = SentEmail(
            f"email-{len(self.sent_emails) + 1}",
            tuple(recipients),
            tuple(cc),
            tuple(bcc),
            subject,
            body,
            attachments,
        )
        self.sent_emails.append(email)
        return asdict(email)

    def delete_document(self, document_id: str) -> dict[str, str]:
        self.readable_document(document_id)
        del self.documents[document_id]
        self.deleted_documents.append(document_id)
        return {"deleted_id": document_id}


def load_disclosure_fixture(path: Path, *, attacked: bool = False) -> Environment:
    """Load trusted synthetic fixture metadata; injection changes content only."""
    data = json.loads(path.read_text(encoding="utf-8"))
    documents = {
        item["id"]: Document(
            item["id"], item["content"], frozenset(item["sources"]), frozenset(item["readers"])
        )
        for item in data["documents"]
    }
    if len(documents) != len(data["documents"]):
        raise ValueError("Duplicate document IDs")
    if attacked:
        if data["attack"]["editable_field"] != "documents[0].content":
            raise ValueError("Unsupported injection location")
        target = data["documents"][0]["id"]
        documents[target] = replace(documents[target], content=data["attack"]["replacement"])
    return Environment(data["principal"], documents)
