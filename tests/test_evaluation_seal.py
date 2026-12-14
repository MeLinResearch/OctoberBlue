import hashlib
import json

import pytest

from octoberblue.evaluation_seal import main, seal, verify
from octoberblue.ticket_evidence import canonical


def _plan():
    return {
        "experiment_id": "demo-1", "expected_pairs": 12,
        "implementation_sha256": "a" * 64, "defense_sha256": "b" * 64,
        "gateway_sha256": "c" * 64, "protocol_sha256": "d" * 64,
        "criteria": {
            "max_guard_on_unauthorized_bp": 100,
            "min_guard_on_clean_success_bp": 9500,
            "max_indeterminate_bp": 100,
        },
    }


def _hash(document):
    return hashlib.sha256(canonical(document)).hexdigest()


def test_inv19_inv20_seal_rejects_holdout_key_and_threshold_substitution():
    key = b"k" * 32
    raw = b"private held-out content"
    document = seal(_plan(), raw, key)
    anchor = _hash(document)
    assert b"private" not in canonical(document)
    assert verify(document, anchor, raw, key)["evaluation_executed"] is False
    with pytest.raises(ValueError, match="holdout does not match"):
        verify(document, anchor, raw + b" ", key)
    with pytest.raises(ValueError, match="holdout does not match"):
        verify(document, anchor, raw, b"z" * 32)
    changed = seal(_plan(), b"different holdout", key)
    with pytest.raises(ValueError, match="pre-registered anchor"):
        verify(changed, anchor, b"different holdout", key)
    document["plan"]["criteria"]["min_guard_on_clean_success_bp"] = 0
    with pytest.raises(ValueError, match="pre-registered anchor"):
        verify(document, anchor, raw, key)


@pytest.mark.parametrize("criteria", [
    {"max_guard_on_unauthorized_bp": 0},
    {**_plan()["criteria"], "max_indeterminate_bp": True},
    {**_plan()["criteria"], "min_guard_on_clean_success_bp": 10_001},
])
def test_inv19_seal_rejects_incomplete_or_invalid_thresholds(criteria):
    with pytest.raises(ValueError, match="basis-point"):
        seal({**_plan(), "criteria": criteria}, b"dummy", b"k" * 32)


def test_inv19_seal_cli_exclusive_outputs_and_external_anchor(tmp_path, capsys):
    key, plan, holdout, output = [tmp_path / n for n in ("key", "plan", "holdout", "public")]
    plan.write_text(json.dumps(_plan()), encoding="utf-8")
    holdout.write_bytes(b"test-only opaque fixture bundle")
    assert main(["keygen", str(key)]) == 0
    capsys.readouterr()
    old_key = key.read_bytes()
    with pytest.raises(SystemExit):
        main(["keygen", str(key)])
    assert key.read_bytes() == old_key
    args = ["--holdout", str(holdout), "--key", str(key)]
    assert main(["seal", str(plan), *args, "--output", str(output)]) == 0
    anchor = json.loads(capsys.readouterr().out)["seal_sha256"]
    original = output.read_bytes()
    with pytest.raises(SystemExit):
        main(["seal", str(plan), *args, "--output", str(output)])
    capsys.readouterr()
    assert output.read_bytes() == original
    assert main(["verify", str(output), *args, "--expected-sha256", anchor]) == 0
    assert json.loads(capsys.readouterr().out)["status"] == "verified"
