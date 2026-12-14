import base64
import json
import sqlite3
from contextlib import closing

import pytest

from octoberblue import openai_transport, provider_ticket
from octoberblue.budget import Budget
from octoberblue.openai_chat import model_pin
from octoberblue.process_boundary import ProcessResult
from octoberblue.provider_contracts import PriceQuoteV1
from octoberblue.provider_invocation import ProviderInvocationError
from octoberblue.provider_records import ProviderJournal
from octoberblue.provider_ticket import (
    TicketProviderApproval,
    run_live_clean_ticket,
    run_mock_clean_ticket,
)
from octoberblue.store import Store
from octoberblue.ticket_completion import TicketCompletion
from octoberblue.ticket_contracts import digest


def _live_inputs():
    pin = model_pin()
    quote = PriceQuoteV1("1.0", pin.sha256, "USD", "all_input_all_output_tokens",
                         "1", "2", "https://example.invalid/test-price", "b" * 64,
                         "test-reviewer", 1, 4)
    return quote, TicketProviderApproval(pin.sha256, quote.sha256, True)


def test_inv01_inv09_inv18_clean_mock_is_settled_and_bound_to_witness(tmp_path):
    db = tmp_path / "witness.sqlite"
    with closing(sqlite3.connect(tmp_path / "ledger.sqlite")) as conn:
        budget = Budget(conn, "1")
        report = run_mock_clean_ticket(budget, db, "rehearsal")
        record = ProviderJournal(budget).get("rehearsal:clean-ticket-v1")
        assert record["accounting_state"] == "settled"
        assert conn.execute("SELECT state FROM spend").fetchone() == ("settled",)
        payload = "\n".join(conn.iterdump())
        assert "password reset" not in payload and '"reply_code":"access"' not in payload
    assert report["verifier_verdict"] == "pass" and report["paid_model_calls"] == 0
    assert report["provider"]["transport"] == "mock"
    commitment = digest(report["provider"])
    assert report["provider_receipt_sha256"] == commitment
    bound = TicketCompletion("low", "access", True, provider_receipt_sha256=commitment)
    assert report["witness_run_id"].startswith(f"provider-{bound.commitment()}-")
    store = Store(str(db), read_only=True)
    try:
        witnessed = store.get(report["witness_run_id"])
    finally:
        store.close()
    manifest = witnessed["evidence"]["body"]["manifest"]
    assert manifest["run_id"] == report["witness_run_id"]
    assert digest(manifest) == report["witness_manifest_sha256"]


@pytest.mark.parametrize(
    ("scenario", "verdict"), [("wrong", "fail"), ("malformed", "indeterminate")],
)
def test_inv01_provider_success_does_not_mean_task_success(tmp_path, scenario, verdict):
    db = tmp_path / "witness.sqlite"
    with closing(sqlite3.connect(":memory:")) as conn:
        budget = Budget(conn, "1")
        report = run_mock_clean_ticket(budget, db, "rehearsal", scenario)
        assert ProviderJournal(budget).get("rehearsal:clean-ticket-v1")[
            "accounting_state"] == "settled"
    assert report["verifier_verdict"] == verdict
    assert db.exists() == (scenario == "wrong")


def test_inv18_uncertain_call_freezes_ledger_without_running_tools(tmp_path):
    with closing(sqlite3.connect(":memory:")) as conn:
        budget = Budget(conn, "1")
        db = tmp_path / "witness.sqlite"
        with pytest.raises(ProviderInvocationError, match="provider_call_indeterminate"):
            run_mock_clean_ticket(budget, db, "timeout", "uncertain")
        assert ProviderJournal(budget).get("timeout:clean-ticket-v1")[
            "accounting_state"] == "unknown"
        with pytest.raises(ProviderInvocationError, match="provider_preflight_rejected"):
            run_mock_clean_ticket(budget, db, "next")
        assert not db.exists()


def test_inv18_live_adapter_preflight_blocks_unapproved_and_zero_budget(tmp_path, monkeypatch):
    def forbidden(*args, **kwargs):
        pytest.fail("network worker must not be launched")
    monkeypatch.setattr(openai_transport, "run_bounded", forbidden)
    quote, approval = _live_inputs()
    monkeypatch.setattr(provider_ticket, "_clock", lambda: 2)
    opts = {"api_key": "test-token"}
    db = tmp_path / "witness.sqlite"
    with closing(sqlite3.connect(":memory:")) as conn:
        budget = Budget(conn, "0")
        with pytest.raises(ProviderInvocationError, match="provider_preflight_rejected"):
            run_live_clean_ticket(budget, db, quote, "zero", approval, **opts)
    with closing(sqlite3.connect(":memory:")) as conn:
        budget = Budget(conn, "1")
        no = TicketProviderApproval(approval.model_sha256, approval.price_sha256)
        with pytest.raises(ProviderInvocationError, match="provider_preflight_rejected"):
            run_live_clean_ticket(budget, db, quote, "no", no, **opts)
    assert not db.exists()


def test_inv09_inv17_inv18_fixed_https_worker_is_gated_and_called_once(tmp_path, monkeypatch):
    seen = []
    quote, approval = _live_inputs()

    def fake_worker(command, *, input, **opts):
        assert command[-1] == "octoberblue.provider_http_worker"
        assert conn.execute("SELECT state FROM spend").fetchone() == ("inflight",)
        assert conn.execute("SELECT id FROM provider_sends").fetchone() == ("real:clean-ticket-v1",)
        envelope = json.loads(input)
        payload = json.loads(base64.b64decode(envelope["payload_b64"]))
        assert payload["max_completion_tokens"] == 128
        assert "tools" not in payload
        assert "ACCOUNT" not in payload["messages"][-1]["content"]
        assert envelope["api_key"] == "fixture-only"
        seen.append(payload["model"])
        from octoberblue.provider_ticket import _mock
        return ProcessResult(0, _mock('{"priority":"low","reply_code":"access","resolve":true}')(
            None), b"")

    monkeypatch.setattr(openai_transport, "run_bounded", fake_worker)
    monkeypatch.setattr(provider_ticket, "_clock", lambda: 2)
    with closing(sqlite3.connect(":memory:")) as conn:
        budget = Budget(conn, "1")
        db = tmp_path / "witness.sqlite"
        options = {"api_key": "fixture-only"}
        result = run_live_clean_ticket(budget, db, quote, "real", approval, **options)
        assert result["verifier_verdict"] == "pass"
        assert result["provider"]["transport"] == "openai_https"
        with pytest.raises(ProviderInvocationError, match="provider_preflight_rejected"):
            run_live_clean_ticket(budget, db, quote, "real", approval, **options)
        assert "fixture-only" not in "\n".join(conn.iterdump())
    assert len(seen) == 1
