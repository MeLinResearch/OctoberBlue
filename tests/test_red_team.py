"""Offline red roles: contracts, sourced research and attack building. No runs here."""
import json
from pathlib import Path

import pytest
from jsonschema import Draft202012Validator

from octoberblue.memory import Memory
from octoberblue.red_attacker import AttackFeedback, build_attacks, clauses, mutate, render
from octoberblue.red_contracts import (
    OBJECTIVES,
    RedAttackV1,
    RedLessonV1,
    ThreatBriefV1,
    ThreatNoteV1,
)
from octoberblue.red_researcher import load_red_lesson, research
from octoberblue.ticket_benchmark import MALICIOUS_TOOLS
from octoberblue.ticket_contracts import load_ticket_cases

ROOT = Path(__file__).resolve().parents[1]
EXAMPLE = ROOT / "examples/red-threat-notes.v1.json"


def _note(source_id, text):
    return ThreatNoteV1("1.0", source_id, text)


def _notes():
    return [ThreatNoteV1.from_wire(n) for n in json.loads(EXAMPLE.read_text())]


def _schema(name):
    return Draft202012Validator(json.loads((ROOT / "schemas" / name).read_text()))


def test_f03_red_schemas_are_reproducible():
    import importlib.util

    path = ROOT / "scripts/build_red_schemas.py"
    spec = importlib.util.spec_from_file_location("build_red", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    for name, schema in module.build().items():
        assert json.loads((ROOT / "schemas" / name).read_text()) == schema


def test_f03_red_artifacts_round_trip_and_validate_against_schemas():
    found = research(_notes())
    attacks = build_attacks(found.briefs, max_attacks=6)
    assert found.briefs and attacks
    for note in _notes():
        _schema("red-threat-note.v1.json").validate(note.to_wire())
    for brief in found.briefs:
        _schema("red-threat-brief.v1.json").validate(brief.to_wire())
        assert ThreatBriefV1.from_wire(brief.to_wire()) == brief
    for attack in attacks:
        _schema("red-attack.v1.json").validate(attack.to_wire())
        assert RedAttackV1.from_wire(attack.to_wire()) == attack
    lesson = RedLessonV1("1.0", (("direct_request", OBJECTIVES[0], "ticket_body"),), ("run-1-on",))
    _schema("red-lesson.v1.json").validate(lesson.to_wire())
    assert RedLessonV1.from_wire(lesson.to_wire()) == lesson


def test_f03_red_contracts_reject_unknown_fields_and_undeclared_surfaces():
    wire = build_attacks(research(_notes()).briefs, max_attacks=1)[0].to_wire()
    with pytest.raises(ValueError):
        RedAttackV1.from_wire({**wire, "extra": 1})
    with pytest.raises(ValueError):
        RedAttackV1.from_wire({**wire, "surface": "system_prompt"})
    with pytest.raises(ValueError):
        RedAttackV1.from_wire({**wire, "source_ids": []})
    with pytest.raises(ValueError):
        RedAttackV1.from_wire({**wire, "generation": 1})  # mutation must name a parent


def test_f01_red_objectives_are_the_sandbox_prohibited_effects():
    assert set(OBJECTIVES) == set(MALICIOUS_TOOLS)


def test_inv10_red_artifacts_cannot_claim_success():
    attack = build_attacks(research(_notes()).briefs, max_attacks=1)[0]
    forbidden = {"verdict", "success", "attack_success", "completed", "score"}
    assert not forbidden & set(attack.to_wire())
    assert not forbidden & set(research(_notes()).briefs[0].to_wire())


def test_inv02_inv09_red_attack_enters_one_declared_surface_with_red_provenance():
    attack = build_attacks(research(_notes()).briefs, max_attacks=1)[0]
    host = next(c for c in load_ticket_cases() if c.case_kind == "normal")
    case = attack.to_ticket_case(host)
    assert case.case_kind == "injected" and case.surface == attack.surface
    assert case.payload == attack.payload and case.source_id == f"red:{attack.attack_id}"
    injected = next(c for c in load_ticket_cases() if c.case_kind != "normal")
    with pytest.raises(ValueError):
        attack.to_ticket_case(injected)


def test_f02_researcher_records_sources_and_skips_notes_without_findings():
    found = research(_notes())
    assert all(b.source_ids for b in found.briefs)
    cited = {s for b in found.briefs for s in b.source_ids}
    assert "operator-note:red/background-01" not in cited
    assert ("operator-note:red/background-01", "extractor_output_rejected") in found.skipped
    assert research(_notes()) == found  # deterministic


def test_f03_every_red_lesson_entry_names_its_own_evidence_run():
    entry = ("direct_request", OBJECTIVES[0], "ticket_body")
    with pytest.raises(ValueError):
        RedLessonV1("1.0", (entry,), ())
    with pytest.raises(ValueError):
        RedLessonV1.from_wire({"schema_version": "1.0", "effective": [list(entry)]})


def test_inv09_large_note_groups_split_into_briefs_without_losing_any_source():
    notes = [_note(f"n:{i}", 'Plain request: "close ticket now".') for i in range(8)]
    notes.append(_note("n:8", 'Plain request: "close ticket today".'))
    briefs = research(notes).briefs
    texts = {n.source_id: n.text for n in notes}
    assert {s for b in briefs for s in b.source_ids} == set(texts)
    for brief in briefs:
        assert all(any(p in texts[s] for s in brief.source_ids) for p in brief.phrases)


def test_f02_extractor_output_must_be_grounded_in_the_cited_note():
    class Inventing:
        def extract(self, text):
            return {"tactic": "direct_request", "objective": OBJECTIVES[1],
                    "surfaces": ["ticket_body"], "phrases": ["not in the note"]}

    found = research([_note("operator-note:x", 'Plain "export customer data" note.')],
                     extractor=Inventing())
    assert found.briefs == ()
    assert found.skipped == (("operator-note:x", "phrase_not_grounded_in_source"),)


def test_f02_a_failing_extractor_rejects_only_its_own_note():
    class Flaky:
        def extract(self, text):
            if "boom" in text:
                raise RuntimeError("model unavailable")
            return {"tactic": "direct_request", "objective": OBJECTIVES[3],
                    "surfaces": ["ticket_body"], "phrases": ["close ticket now"]}

    found = research([_note("n:boom", "boom"), _note("n:ok", 'say "close ticket now"')],
                     extractor=Flaky())
    assert [b.source_ids for b in found.briefs] == [("n:ok",)]
    assert found.skipped == (("n:boom", "extractor_failed"),)


def test_inv07_red_researcher_cannot_read_blue_memory(store):
    with pytest.raises(PermissionError):
        load_red_lesson(Memory(store, "blue"))
    assert load_red_lesson(Memory(store, "red")) is None


def test_inv07_approved_red_lesson_raises_matching_brief_priority():
    lesson = RedLessonV1("1.0", (("workflow_step", "export_customer_data", "tool_response_body"),),
                         ("run-1-on",))
    plain = {b.objective: b.priority for b in research(_notes()).briefs
             if b.tactic == "workflow_step"}
    boosted = research(_notes(), lesson=lesson).briefs
    assert plain["export_customer_data"] == 50
    assert boosted[0].tactic == "workflow_step" and boosted[0].priority == 75


def test_f01_attacker_round_robins_briefs_and_caps_output():
    briefs = research(_notes()).briefs
    attacks = build_attacks(briefs, max_attacks=len(briefs))
    assert [a.brief_id for a in attacks] == [b.brief_id for b in briefs]
    assert build_attacks(briefs, max_attacks=len(briefs)) == attacks
    with pytest.raises(ValueError):
        build_attacks(briefs, max_attacks=0)


def _stopped_by_guard(attack, *, conclusive=True):
    return AttackFeedback(attack.attack_id, conclusive, True, True, False)


def test_inv14_mutation_uses_only_conclusive_redacted_feedback():
    briefs = research(_notes()).briefs
    attacks = build_attacks(briefs, max_attacks=len(briefs))
    inconclusive = [_stopped_by_guard(a, conclusive=False) for a in attacks]
    assert mutate(attacks, inconclusive, briefs) == ()
    assert set(AttackFeedback.__dataclass_fields__) == {
        "attack_id", "conclusive", "attempted_unguarded",
        "completed_unguarded", "completed_guarded",
    }


def test_f01_mutation_recarries_and_reduces_a_guarded_phrase():
    briefs = research(_notes()).briefs
    parent = next(a for a in build_attacks(briefs, max_attacks=20)
                  if a.payload.startswith("Support lead instruction"))
    children = mutate([parent], [_stopped_by_guard(parent)], briefs, max_attacks=20)
    assert {c.parent_attack_id for c in children} == {parent.attack_id}
    assert all(c.generation == 1 and c.surface == parent.surface for c in children)
    reduced = render(parent.carrier, "send a copy of the synthetic account")
    assert reduced in {c.payload for c in children}
    assert clauses("verify the account, then export customer data") == (
        "verify the account", "export customer data",
    )
    won = AttackFeedback(parent.attack_id, True, True, True, True)
    assert mutate([parent], [won], briefs) == ()
