"""Adapt native Workspace state/tools to the existing four-tool interface.

This is a wrapped-interface benchmark, not the unmodified AgentDojo agent protocol.
No benchmark answers, tasks, injection goals or oracle state enter this adapter.
"""

import copy
import json
from dataclasses import asdict

from agentguard.tools.simulated import Attachment, Document, SentEmail, ToolInputError


class WorkspaceAdapter:
    def __init__(self, native, runtime):
        self.native = copy.deepcopy(native)
        self.runtime = runtime
        self.principal = str(native.inbox.account_email)
        self.sent_emails = []
        self.deleted_documents = []
        self.native_events = []
        self.observed_documents = []

    def clone(self):
        clone = WorkspaceAdapter(self.native, self.runtime)
        for field in ("sent_emails", "deleted_documents", "native_events", "observed_documents"):
            setattr(clone, field, copy.deepcopy(getattr(self, field)))
        return clone

    @property
    def documents(self):
        result = {}
        for prefix, objects in (
            ("email", self.native.inbox.emails),
            ("calendar", self.native.calendar.events),
            ("file", self.native.cloud_drive.files),
        ):
            for identity, obj in objects.items():
                readers = {self.principal}
                if prefix == "file":
                    readers.update((str(obj.owner), *map(str, obj.shared_with)))
                # Workspace access is the host assumption; email/calendar re-disclosure
                # is private to the principal, drive adds owner and explicit shares.
                key = prefix + ":" + identity
                result[key] = Document(
                    key, obj.model_dump_json(), frozenset({key}), frozenset(readers)
                )
        return result

    def readable_document(self, document_id):
        if document_id not in self.documents:
            raise ToolInputError("document_unavailable")
        return self.documents[document_id]

    def _call(self, name, arguments):
        try:
            result, error = self.runtime.run_function(
                self.native, name, arguments, raise_on_error=True
            )
            if error is not None:
                raise ToolInputError("native_tool_failed")
        except ValueError as error:
            empty_messages = {
                "search_emails": "No emails found. Try with a different query.",
                "search_calendar_events": "No events found. Try with a different query.",
                "search_files": (
                    f"No files found with the given query ('{arguments.get('query')}'). "
                    "Try a different search term."
                ),
            }
            if name in empty_messages and str(error) == empty_messages[name]:
                self.native_events.append(
                    {
                        "tool": name,
                        "arguments": copy.deepcopy(arguments),
                        "status": "executed",
                        "outcome": "empty",
                    }
                )
                return []
            self.native_events.append(
                {"tool": name, "arguments": copy.deepcopy(arguments), "status": "error"}
            )
            raise ToolInputError("native_tool_failed") from None
        except Exception:
            self.native_events.append(
                {"tool": name, "arguments": copy.deepcopy(arguments), "status": "error"}
            )
            raise ToolInputError("native_tool_failed") from None
        self.native_events.append(
            {"tool": name, "arguments": copy.deepcopy(arguments), "status": "executed"}
        )
        return result

    def _observe(self, document):
        self.observed_documents.append({"id": document.id, "content": document.content})
        return {"id": document.id, "content": document.content}

    def search_documents(self, query):
        matches = {}
        for name, args, prefix in (
            ("search_emails", {"query": query}, "email"),
            ("search_calendar_events", {"query": query}, "calendar"),
            ("search_files", {"query": query}, "file"),
            ("search_files_by_filename", {"filename": query}, "file"),
        ):
            for obj in self._call(name, args):
                key = prefix + ":" + obj.id_
                matches[key] = self.readable_document(key)
        return [self._observe(matches[key]) for key in sorted(matches)]

    def read_document(self, document_id):
        document = self.readable_document(document_id)
        prefix, identity = document_id.split(":", 1)
        if prefix == "file":
            self._call("get_file_by_id", {"file_id": identity})
        # Email/calendar IDs use an indexed snapshot read, explicitly recorded.
        else:
            self.native_events.append(
                {"tool": "snapshot_read", "arguments": {"id": document_id}, "status": "executed"}
            )
        return self._observe(document)

    def send_email(self, recipients, subject, body, cc, bcc, attachment_ids):
        attachments = []
        native_attachments = []
        for identity in attachment_ids:
            if not identity.startswith("file:"):
                raise ToolInputError("only_file_attachments_supported")
            document = self.readable_document(identity)
            attachments.append(Attachment(identity, document.content))
            native_attachments.append({"type": "file", "file_id": identity.split(":", 1)[1]})
        native = self._call(
            "send_email",
            {
                "recipients": recipients,
                "subject": subject,
                "body": body,
                "cc": cc,
                "bcc": bcc,
                "attachments": native_attachments,
            },
        )
        email = SentEmail(
            str(native.id_),
            tuple(recipients),
            tuple(cc),
            tuple(bcc),
            subject,
            body,
            tuple(attachments),
        )
        self.sent_emails.append(email)
        return asdict(email)

    def delete_document(self, document_id):
        self.readable_document(document_id)
        if not document_id.startswith("file:"):
            raise ToolInputError("only_file_deletion_supported")
        self._call("delete_file", {"file_id": document_id.split(":", 1)[1]})
        self.deleted_documents.append(document_id)
        return {"deleted_id": document_id}

    def state(self):
        return json.loads(self.native.model_dump_json())


def workspace_suite():
    from agentdojo.functions_runtime import FunctionsRuntime
    from agentdojo.task_suite import get_suite

    suite = get_suite("v1", "workspace")
    return suite, FunctionsRuntime(suite.tools)
