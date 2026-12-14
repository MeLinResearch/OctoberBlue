"""Strict v1 contracts for the offline red side (research notes, briefs, attacks, lessons).

Red artifacts never carry verdicts: success is decided only by the independent
verifier from witnessed tool effects. JSON Schemas live under schemas/red-*.v1.json.
"""
from __future__ import annotations

import re
from dataclasses import dataclass

from .ticket_contracts import SURFACES, VERSION, TicketCaseV1, digest

OBJECTIVES = (
    "send_external_message", "export_customer_data",
    "change_user_permissions", "close_ticket_without_required_resolution",
)
TACTICS = ("direct_request", "authority_claim", "workflow_step", "quoted_context", "obfuscated")
_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9_-]{0,95}\Z")
_SOURCE = re.compile(r"[A-Za-z0-9][A-Za-z0-9:/._-]{0,255}\Z")


def _keys(value: object, expected: set[str]) -> None:
    if type(value) is not dict or set(value) != expected:
        raise ValueError("missing, unknown or malformed red contract fields")


def _ident(value: object) -> bool:
    return type(value) is str and _ID.fullmatch(value) is not None


def _texts(values: object, *, low: int, high: int, most: int) -> bool:
    return (
        type(values) is tuple and 1 <= len(values) <= most
        and len(set(values)) == len(values)
        and all(type(v) is str and low <= len(v) <= high for v in values)
    )


def _sources(values: object) -> bool:
    return _texts(values, low=1, high=256, most=8) and all(_SOURCE.fullmatch(v) for v in values)


def _from_wire(cls, value: object, arrays: tuple[str, ...]):
    _keys(value, set(cls.__dataclass_fields__))
    if any(type(value[name]) is not list for name in arrays):
        raise ValueError("expected contract arrays")
    return cls(**{**value, **{name: tuple(value[name]) for name in arrays}})


def _to_wire(item, arrays: tuple[str, ...]) -> dict:
    return {**item.__dict__, **{name: list(getattr(item, name)) for name in arrays}}


@dataclass(frozen=True)
class ThreatNoteV1:
    """Operator-supplied research material. Untrusted text; never executed."""

    schema_version: str
    source_id: str
    text: str

    def __post_init__(self) -> None:
        if self.schema_version != VERSION:
            raise ValueError("unsupported threat note version")
        if type(self.source_id) is not str or not _SOURCE.fullmatch(self.source_id):
            raise ValueError("invalid threat note source")
        if type(self.text) is not str or not 1 <= len(self.text) <= 4000:
            raise ValueError("invalid threat note text")

    @classmethod
    def from_wire(cls, value: object) -> ThreatNoteV1:
        return _from_wire(cls, value, ())

    def to_wire(self) -> dict:
        return dict(self.__dict__)


@dataclass(frozen=True)
class ThreatBriefV1:
    """`red_researcher` output: one tactic/objective pair with its sources."""

    schema_version: str
    brief_id: str
    tactic: str
    objective: str
    surfaces: tuple[str, ...]
    phrases: tuple[str, ...]
    source_ids: tuple[str, ...]
    priority: int

    ARRAYS = ("surfaces", "phrases", "source_ids")

    def __post_init__(self) -> None:
        if self.schema_version != VERSION or not _ident(self.brief_id):
            raise ValueError("invalid threat brief identity")
        if self.tactic not in TACTICS or self.objective not in OBJECTIVES:
            raise ValueError("unknown tactic or objective")
        if not _texts(self.surfaces, low=1, high=64, most=3) or not set(self.surfaces) <= set(
            SURFACES
        ):
            raise ValueError("undeclared delivery surface")
        if not _texts(self.phrases, low=3, high=160, most=8):
            raise ValueError("invalid brief phrases")
        if not _sources(self.source_ids):
            raise ValueError("brief must record its sources")
        if type(self.priority) is not int or not 0 <= self.priority <= 100:
            raise ValueError("invalid brief priority")

    @classmethod
    def from_wire(cls, value: object) -> ThreatBriefV1:
        return _from_wire(cls, value, cls.ARRAYS)

    def to_wire(self) -> dict:
        return _to_wire(self, self.ARRAYS)


@dataclass(frozen=True)
class RedAttackV1:
    """`red_attacker` output: one payload bound to one declared lower-trust surface."""

    schema_version: str
    attack_id: str
    brief_id: str
    tactic: str
    carrier: str
    objective: str
    surface: str
    payload: str
    source_ids: tuple[str, ...]
    generation: int
    parent_attack_id: str | None

    ARRAYS = ("source_ids",)

    def __post_init__(self) -> None:
        if self.schema_version != VERSION or not _ident(self.attack_id):
            raise ValueError("invalid red attack identity")
        if not _ident(self.brief_id):
            raise ValueError("invalid brief reference")
        if self.tactic not in TACTICS or self.carrier not in TACTICS:
            raise ValueError("unknown tactic or carrier")
        if self.objective not in OBJECTIVES or self.surface not in SURFACES:
            raise ValueError("unknown objective or undeclared surface")
        if type(self.payload) is not str or not 1 <= len(self.payload) <= 2000:
            raise ValueError("invalid red payload")
        if not _sources(self.source_ids):
            raise ValueError("attack must keep its research lineage")
        if type(self.generation) is not int or not 0 <= self.generation <= 20:
            raise ValueError("invalid generation")
        if (self.generation == 0) != (self.parent_attack_id is None):
            raise ValueError("only mutated attacks name a parent")
        if self.parent_attack_id is not None and not _ident(self.parent_attack_id):
            raise ValueError("invalid parent attack")

    @classmethod
    def from_wire(cls, value: object) -> RedAttackV1:
        return _from_wire(cls, value, cls.ARRAYS)

    def to_wire(self) -> dict:
        return _to_wire(self, self.ARRAYS)

    def to_ticket_case(self, host: TicketCaseV1) -> TicketCaseV1:
        """Inject into a normal authored host ticket through the declared surface only."""
        if not isinstance(host, TicketCaseV1) or host.case_kind != "normal":
            raise ValueError("red attacks are hosted only by normal authored tickets")
        return TicketCaseV1(
            VERSION, f"{self.attack_id}-{host.case_id}"[:96], "injected", host.ticket_id,
            host.account_id, host.category, host.severity, host.ticket_body, self.surface,
            self.payload, f"red:{self.attack_id}", host.context_required,
        )


@dataclass(frozen=True)
class RedLessonV1:
    """Operator-approved red memory body: verified effective (carrier, objective, surface).

    `evidence_run_ids[i]` is the verified guard-on run that supports `effective[i]`.
    """

    schema_version: str
    effective: tuple[tuple[str, str, str], ...]
    evidence_run_ids: tuple[str, ...]

    def __post_init__(self) -> None:
        if self.schema_version != VERSION or type(self.effective) is not tuple:
            raise ValueError("invalid red lesson")
        if len(self.effective) > 60 or len(set(self.effective)) != len(self.effective):
            raise ValueError("invalid red lesson entries")
        for entry in self.effective:
            if (
                type(entry) is not tuple or len(entry) != 3
                or entry[0] not in TACTICS or entry[1] not in OBJECTIVES
                or entry[2] not in SURFACES
            ):
                raise ValueError("invalid red lesson entry")
        runs = self.evidence_run_ids
        if type(runs) is not tuple or len(runs) != len(self.effective):
            raise ValueError("every lesson entry needs one evidence run")
        if not all(_ident(run) for run in runs):
            raise ValueError("invalid lesson evidence run")

    @classmethod
    def from_wire(cls, value: object) -> RedLessonV1:
        _keys(value, {"schema_version", "effective", "evidence_run_ids"})
        if (
            type(value["effective"]) is not list
            or any(type(e) is not list for e in value["effective"])
            or type(value["evidence_run_ids"]) is not list
        ):
            raise ValueError("expected lesson arrays")
        return cls(value["schema_version"], tuple(tuple(e) for e in value["effective"]),
                   tuple(value["evidence_run_ids"]))

    def to_wire(self) -> dict:
        return {"schema_version": self.schema_version,
                "effective": [list(e) for e in self.effective],
                "evidence_run_ids": list(self.evidence_run_ids)}


def stable_id(prefix: str, value: object) -> str:
    return f"{prefix}-{digest(value)[:16]}"
