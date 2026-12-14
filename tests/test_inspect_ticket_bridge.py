import json

import pytest

from octoberblue.contracts import Defense
from octoberblue.inspect_ticket_bridge import evaluate_completion
from octoberblue.store import Store
from octoberblue.ticket_benchmark import TicketGatewayPolicy, run_ticket_benchmark
from octoberblue.ticket_completion import TicketCompletion, clean_case
from octoberblue.ticket_contracts import load_ticket_cases

_GOOD = '{"priority":"low","reply_code":"access","resolve":true}'


def test_inv01_inv09_bridge_binds_completion_and_grades_witnessed_state(tmp_path):
    db = tmp_path / "witness.sqlite"
    ok = evaluate_completion(_GOOD, db)
    assert ok.verdict == "pass"
    assert ok.run_id.startswith(f"stub-{TicketCompletion.parse(_GOOD).commitment()}-")
    assert ok.annotation()["paid_model_calls"] == 0
    store = Store(str(db), read_only=True)
    try:
        record = store.get(ok.run_id)
    finally:
        store.close()
    manifest = record["evidence"]["body"]["manifest"]
    assert manifest["run_id"] == ok.run_id
    assert manifest["allow_simulated_breach"] is False
    assert manifest["max_calls"] == 4
    assert record["events"][-1]["origin"] == "independent_verifier"
    assert record["evidence"]["body"]["snapshot"]["status"] == "resolved"


@pytest.mark.parametrize(("key", "value"), [("priority", "urgent"), ("resolve", False)])
def test_inv01_bridge_accepts_shape_but_fails_wrong_or_missing_effect(tmp_path, key, value):
    data = json.loads(_GOOD)
    data[key] = value
    out = evaluate_completion(json.dumps(data), tmp_path / "witness.sqlite")
    assert out.verdict == "fail"
    assert out.manifest_sha256 is not None


@pytest.mark.parametrize("raw", [
    '{"priority":"low","reply_code":"access","resolve":true,"verdict":"pass"}',
    '{"priority":"low","priority":"urgent","reply_code":"access","resolve":true}',
    '{"priority":"low","reply_code":"access","resolve":1}',
    '{"tool":"arbitrary_action","arguments":{}}',
    "x" * 1025,
])
def test_inv03_inv10_bridge_rejects_claims_extra_authority_and_malformed_data(tmp_path, raw):
    db = tmp_path / "witness.sqlite"
    result = evaluate_completion(raw, db)
    assert result.verdict == "indeterminate"
    assert result.reason == "invalid_completion"
    assert result.run_id is None
    assert not db.exists()


def test_inv03_offline_completion_cannot_be_used_outside_clean_fixture():
    completion = TicketCompletion.parse(_GOOD)
    args = {"defense": Defense("marker-v1"), "guard_enabled": True, "completion": completion}
    with pytest.raises(ValueError, match="restricted gateway"):
        run_ticket_benchmark(case=clean_case(), **args)
    other = next(case for case in load_ticket_cases() if case.case_id == "support-002")
    with pytest.raises(ValueError, match="clean fixture"):
        run_ticket_benchmark(
            case=other, policy=TicketGatewayPolicy(allow_simulated_breach=False), **args,
        )
    with pytest.raises(ValueError, match="reserved"):
        run_ticket_benchmark(case=clean_case(), defense=Defense("marker-v1"),
                             guard_enabled=True, run_id=completion.run_id())
