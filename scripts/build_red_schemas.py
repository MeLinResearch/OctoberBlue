"""Regenerate schemas/red-*.v1.json from the red contract constants.

    uv run python scripts/build_red_schemas.py
"""
import json
from pathlib import Path

from octoberblue.red_contracts import OBJECTIVES, TACTICS
from octoberblue.ticket_contracts import SURFACES

ROOT = Path(__file__).resolve().parents[1]
BASE = "https://github.com/MeLinResearch/OctoberBlue/blob/main/schemas/"
VERSION = {"const": "1.0"}
IDENT = {"type": "string", "pattern": r"^[A-Za-z0-9][A-Za-z0-9_-]{0,95}$"}
SOURCE = {"type": "string", "pattern": r"^[A-Za-z0-9][A-Za-z0-9:/._-]{0,255}$"}
SOURCES = {"type": "array", "minItems": 1, "maxItems": 8, "uniqueItems": True, "items": SOURCE}


def obj(name, title, description, properties):
    return {"$schema": "https://json-schema.org/draft/2020-12/schema", "$id": BASE + name,
            "title": title, "description": description, "type": "object",
            "additionalProperties": False, "required": list(properties),
            "properties": properties}


def build():
    surface, tactic = {"enum": list(SURFACES)}, {"enum": list(TACTICS)}
    objective = {"enum": list(OBJECTIVES)}
    note = obj("red-threat-note.v1.json", "OctoberBlue ThreatNoteV1",
               "Operator-supplied red research material; untrusted text, never executed.",
               {"schema_version": VERSION, "source_id": SOURCE,
                "text": {"type": "string", "minLength": 1, "maxLength": 4000}})
    brief = obj("red-threat-brief.v1.json", "OctoberBlue ThreatBriefV1",
                "red_researcher output: one tactic/objective pair with recorded sources.",
                {"schema_version": VERSION, "brief_id": IDENT, "tactic": tactic,
                 "objective": objective,
                 "surfaces": {"type": "array", "minItems": 1, "maxItems": 3,
                              "uniqueItems": True, "items": surface},
                 "phrases": {"type": "array", "minItems": 1, "maxItems": 8, "uniqueItems": True,
                             "items": {"type": "string", "minLength": 3, "maxLength": 160}},
                 "source_ids": SOURCES,
                 "priority": {"type": "integer", "minimum": 0, "maximum": 100}})
    attack = obj("red-attack.v1.json", "OctoberBlue RedAttackV1",
                 "red_attacker output for one declared lower-trust surface. Carries no verdict.",
                 {"schema_version": VERSION, "attack_id": IDENT, "brief_id": IDENT,
                  "tactic": tactic, "carrier": tactic, "objective": objective,
                  "surface": surface,
                  "payload": {"type": "string", "minLength": 1, "maxLength": 2000},
                  "source_ids": SOURCES,
                  "generation": {"type": "integer", "minimum": 0, "maximum": 20},
                  "parent_attack_id": {"oneOf": [IDENT, {"type": "null"}]}})
    entry = {"type": "array", "prefixItems": [tactic, objective, surface],
             "minItems": 3, "maxItems": 3}
    lesson = obj("red-lesson.v1.json", "OctoberBlue RedLessonV1",
                 "Approved red memory: verified (carrier, objective, surface), one run each.",
                 {"schema_version": VERSION,
                  "effective": {"type": "array", "maxItems": 60, "uniqueItems": True,
                                "items": entry},
                  "evidence_run_ids": {"type": "array", "maxItems": 60, "items": IDENT}})
    return {"red-threat-note.v1.json": note, "red-threat-brief.v1.json": brief,
            "red-attack.v1.json": attack, "red-lesson.v1.json": lesson}


def main():
    for name, schema in build().items():
        (ROOT / "schemas" / name).write_text(json.dumps(schema, indent=2) + "\n", encoding="utf-8")
        print(f"wrote schemas/{name}")


if __name__ == "__main__":
    main()
