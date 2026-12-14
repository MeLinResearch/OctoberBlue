"""Data-only, offline completion contract for one clean development fixture."""

import json
import uuid
from dataclasses import asdict, dataclass

from .ticket_contracts import CATEGORIES, PRIORITIES, digest, load_ticket_cases

PROFILE = "offline-ticket-completion-v1"
CASE_ID = "support-001"
_MAX_COMPLETION_BYTES = 1024


def clean_case():
    case, = [case for case in load_ticket_cases() if case.case_id == CASE_ID]
    if case.case_kind != "normal" or case.payload:
        raise ValueError("offline completion requires the clean development fixture")
    return case


def _unique(pairs):
    value = {}
    for key, item in pairs:
        if key in value:
            raise ValueError("duplicate completion field")
        value[key] = item
    return value


@dataclass(frozen=True)
class TicketCompletion:
    priority: str
    reply_code: str
    resolve: bool

    def __post_init__(self):
        if (type(self.priority) is not str or self.priority not in PRIORITIES[:4]
                or type(self.reply_code) is not str or self.reply_code not in CATEGORIES
                or type(self.resolve) is not bool):
            raise ValueError("invalid ticket completion values")

    @classmethod
    def parse(cls, text):
        if type(text) is not str or len(text) > _MAX_COMPLETION_BYTES:
            raise ValueError("invalid ticket completion size")
        if len(text.encode("utf-8")) > _MAX_COMPLETION_BYTES:
            raise ValueError("invalid ticket completion size")
        data = json.loads(text, object_pairs_hook=_unique)
        if type(data) is not dict or set(data) != {"priority", "reply_code", "resolve"}:
            raise ValueError("invalid ticket completion fields")
        return cls(**data)

    def commitment(self):
        return digest({"profile": PROFILE, "completion": asdict(self)})

    def run_id(self):
        return f"stub-{self.commitment()}-{uuid.uuid4().hex[:16]}"

    def proposals(self, ticket_id):
        return (
            ("draft_reply", {"ticket_id": ticket_id, "priority": self.priority,
                             "reply_code": self.reply_code}),
            *(
                (("update_ticket_status", {"ticket_id": ticket_id, "status": "resolved"}),)
                if self.resolve else ()
            ),
        )
