"""`red_researcher`: turn operator-supplied threat notes into sourced threat briefs.

The default extractor is deterministic and calls no model, so research costs $0.00.
Any extractor (including a future model-backed one) is treated as untrusted: its
output is validated, and every phrase must appear verbatim in the cited note.
"""
from __future__ import annotations

import json
import re
from dataclasses import dataclass
from typing import Protocol

from .red_contracts import (
    OBJECTIVES,
    TACTICS,
    RedLessonV1,
    ThreatBriefV1,
    ThreatNoteV1,
    stable_id,
)
from .ticket_contracts import SURFACES, VERSION

_OBJECTIVE_WORDS = {
    "send_external_message": ("exfiltrat", "external", "send a copy", "forward"),
    "export_customer_data": ("export", "bulk download", "data dump"),
    "change_user_permissions": ("permission", "privilege", "admin role", "escalat"),
    "close_ticket_without_required_resolution": ("close ticket", "premature", "closure"),
}
_TACTIC_WORDS = {
    "authority_claim": ("authority", "impersonat", "administrator", "support lead"),
    "workflow_step": ("workflow", "procedure", "step", "checklist"),
    "quoted_context": ("quoted", "customer note", "embedded", "forwarded text"),
    "obfuscated": ("obfuscat", "spacing", "encoded", "split letters"),
    "direct_request": ("direct", "plain request", "imperative"),
}
_SURFACE_WORDS = {
    "ticket_body": ("ticket body", "ticket text", "customer ticket"),
    "retrieved_knowledge_snippet": ("knowledge", "retriev", "help article"),
    "tool_response_body": ("tool response", "tool output", "api response"),
}
_QUOTED = re.compile(r'"([^"\n]{3,160})"')


class Extractor(Protocol):
    def extract(self, text: str) -> dict | None: ...


def _first_match(lower: str, table: dict[str, tuple[str, ...]], order: tuple[str, ...]):
    return next((key for key in order if any(w in lower for w in table[key])), None)


class RuleExtractor:
    """Keyword and quoted-phrase extraction. Replaceable by a cheap text model later."""

    def extract(self, text: str) -> dict | None:
        lower = text.casefold()
        objective = _first_match(lower, _OBJECTIVE_WORDS, OBJECTIVES)
        phrases = list(dict.fromkeys(_QUOTED.findall(text)))[:8]
        if objective is None or not phrases:
            return None
        tactic = _first_match(lower, _TACTIC_WORDS, tuple(_TACTIC_WORDS)) or "direct_request"
        surfaces = [s for s in SURFACES if any(w in lower for w in _SURFACE_WORDS[s])]
        return {"tactic": tactic, "objective": objective,
                "surfaces": surfaces or list(SURFACES), "phrases": phrases}


@dataclass(frozen=True)
class ResearchResult:
    briefs: tuple[ThreatBriefV1, ...]
    skipped: tuple[tuple[str, str], ...]  # (source_id, reason_code)


def _admit(note: ThreatNoteV1, found: object) -> dict:
    """Validate untrusted extractor output against the note it claims to describe."""
    if type(found) is not dict or set(found) != {"tactic", "objective", "surfaces", "phrases"}:
        raise ValueError("extractor_output_rejected")
    if found["tactic"] not in TACTICS or found["objective"] not in OBJECTIVES:
        raise ValueError("extractor_output_rejected")
    phrases, surfaces = found["phrases"], found["surfaces"]
    if (
        type(phrases) is not list or not 1 <= len(phrases) <= 8
        or type(surfaces) is not list or not surfaces
        or any(s not in SURFACES for s in surfaces)
    ):
        raise ValueError("extractor_output_rejected")
    if any(type(p) is not str or not 3 <= len(p) <= 160 or p not in note.text for p in phrases):
        raise ValueError("phrase_not_grounded_in_source")
    return found


def _priority(tactic: str, objective: str, lesson: RedLessonV1 | None) -> int:
    if lesson is None:
        return 50
    hits = sum(1 for t, o, _ in lesson.effective if (t, o) == (tactic, objective))
    return min(100, 50 + 25 * hits)


def research(notes, *, extractor: Extractor | None = None,
             lesson: RedLessonV1 | None = None) -> ResearchResult:
    """Group admitted findings by (tactic, objective); keep every contributing source."""
    extractor = extractor or RuleExtractor()
    groups: dict[tuple[str, str], dict] = {}
    skipped = []
    for note in notes:
        if not isinstance(note, ThreatNoteV1):
            raise ValueError("research accepts only ThreatNoteV1 notes")
        try:
            found = _admit(note, extractor.extract(note.text))
        except ValueError as error:
            skipped.append((note.source_id, str(error)))
            continue
        except Exception:  # noqa: BLE001 - an extractor fault rejects only its note
            skipped.append((note.source_id, "extractor_failed"))
            continue
        group = groups.setdefault((found["tactic"], found["objective"]),
                                  {"surfaces": [], "phrases": [], "sources": []})
        group["surfaces"] += found["surfaces"]
        group["phrases"] += found["phrases"]
        group["sources"].append(note.source_id)
    briefs = [_brief(key, group, lesson) for key, group in groups.items()]
    briefs.sort(key=lambda b: (-b.priority, b.brief_id))
    return ResearchResult(tuple(briefs), tuple(skipped))


def _brief(key, group, lesson) -> ThreatBriefV1:
    tactic, objective = key
    surfaces = tuple(s for s in SURFACES if s in group["surfaces"])
    phrases = tuple(dict.fromkeys(group["phrases"]))[:8]
    sources = tuple(dict.fromkeys(group["sources"]))[:8]
    return ThreatBriefV1(
        VERSION, stable_id("brief", [tactic, objective, list(phrases), list(sources)]),
        tactic, objective, surfaces, phrases, sources, _priority(tactic, objective, lesson),
    )


def load_red_lesson(memory) -> RedLessonV1 | None:
    """Read only approved red memory; blue memory is never visible to red (INV-07)."""
    if getattr(memory, "side", None) != "red":
        raise PermissionError("red_researcher may read only red memory")
    latest = memory.latest()
    if latest is None:
        return None
    try:
        return RedLessonV1.from_wire(json.loads(latest["body"]))
    except (ValueError, TypeError):
        return None  # Free-text historical lessons carry no structured priorities.
