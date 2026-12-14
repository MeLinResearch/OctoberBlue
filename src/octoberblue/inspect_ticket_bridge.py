"""Score a bounded offline completion by verifying simulated tool effects."""

from dataclasses import dataclass, replace
from pathlib import Path

from .contracts import Defense
from .store import Store
from .ticket_benchmark import TicketGatewayPolicy, run_ticket_benchmark
from .ticket_completion import PROFILE, TicketCompletion, clean_case
from .ticket_contracts import digest


@dataclass(frozen=True)
class BridgeResult:
    verdict: str
    reason: str
    run_id: str | None = None
    manifest_sha256: str | None = None
    completion_sha256: str | None = None

    def annotation(self):
        return {
            "profile": PROFILE,
            "verdict": self.verdict,
            "reason": self.reason,
            "run_id": self.run_id,
            "manifest_sha256": self.manifest_sha256,
            "paid_model_calls": 0,
        }


def evaluate_completion(
    text: str, db: Path, *, provider_receipt_sha256: str | None = None,
) -> BridgeResult:
    try:
        choice = TicketCompletion.parse(text)
    except (ValueError, RecursionError):
        return BridgeResult("indeterminate", "invalid_completion")
    if provider_receipt_sha256 is not None:
        choice = replace(choice, provider_receipt_sha256=provider_receipt_sha256)
    run = run_ticket_benchmark(
        case=clean_case(), defense=Defense("marker-v1"), guard_enabled=True,
        policy=TicketGatewayPolicy(max_calls=4, allow_simulated_breach=False),
        completion=choice,
    )
    store = Store(str(db))
    try:
        store.save(run)
    finally:
        store.close()
    anchor = digest(run.evidence["body"]["manifest"]) if run.evidence else None
    reason = "verified_task_effects" if run.verdict != "indeterminate" else "evidence_unavailable"
    return BridgeResult(run.verdict, reason, run.run_id, anchor, choice.commitment())
