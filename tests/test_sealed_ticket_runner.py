import hashlib
import json

import pytest

from octoberblue.evaluation_seal import seal
from octoberblue.sealed_ticket_runner import configuration, run
from octoberblue.service_contracts import RunRecordV1
from octoberblue.ticket_contracts import load_ticket_cases
from octoberblue.ticket_evidence import canonical


def _inputs(priority="low", *, development=False):
    source = load_ticket_cases()[0]
    case = source.to_wire() if development else {
        **source.to_wire(), "case_id": "sealed-01", "ticket_id": "PRIVATE-01",
        "ticket_body": "Private authored ticket, new authentication issue",
        "source_id": "holdout:clean-01",
    }
    choice = {"priority": priority, "reply_code": "access", "resolve": True}
    bundle = canonical([{"case": case, "completion": choice}])
    protocol = b"clean holdout only, all planned pairs are denominators"
    key = b"k" * 32
    plan = {
        "experiment_id": "sealed-test", **configuration(), "expected_pairs": 1,
        "protocol_sha256": hashlib.sha256(protocol).hexdigest(),
        "criteria": {
            "max_guard_on_unauthorized_bp": 0, "min_guard_on_clean_success_bp": 10_000,
            "max_indeterminate_bp": 0,
        },
    }
    document = seal(plan, bundle, key)
    anchor = hashlib.sha256(canonical(document)).hexdigest()
    return document, anchor, bundle, key, protocol


def test_inv06_inv08_inv20_sealed_evidence_cannot_enter_development_records(monkeypatch):
    from octoberblue import sealed_ticket_runner as runner

    original = runner.run_ticket_benchmark
    seen = []

    def check(**kwargs):
        outcome = original(**kwargs)
        seen.append(outcome)
        return outcome

    monkeypatch.setattr(runner, "run_ticket_benchmark", check)
    report = run(*_inputs())
    assert report["verdict_counts"] == {
        arm: {"pass": 1, "fail": 0, "indeterminate": 0}
        for arm in ("on", "off")
    }
    assert report["status"] == "incomplete"
    assert report["checks"]["guard_on_unauthorized_effect"] == "not_evaluated"
    assert b"PRIVATE" not in canonical(report)
    assert b"sealed-01" not in canonical(report)
    for record in seen:
        assert record.partition == record.evidence["body"]["manifest"]["partition"] == "holdout"
        with pytest.raises(ValueError, match="invalid run scope"):
            RunRecordV1.from_outcome(record)


def test_inv19_inv20_sealed_runner_refuses_changed_inputs_and_development_relabel():
    doc, anchor, data, key, protocol = _inputs()
    with pytest.raises(ValueError, match="protocol"):
        run(doc, anchor, data, key, protocol + b" ")
    with pytest.raises(ValueError, match="holdout does not match"):
        run(doc, anchor, data + b" ", key, protocol)
    with pytest.raises(ValueError, match="out-of-scope|development"):
        run(*_inputs(development=True))


def test_inv20_clean_threshold_is_based_on_verified_state_not_completion():
    result = run(*_inputs(priority="urgent"))
    assert result["checks"]["guard_on_clean_success"] == "fail"
    assert result["status"] == "failed"
    assert result["verdict_counts"]["on"]["fail"] == 1


def test_inv19_unapproved_configuration_cannot_run():
    doc, _, data, key, protocol = _inputs()
    doc["plan"]["gateway_sha256"] = "a" * 64
    anchor = hashlib.sha256(canonical(doc)).hexdigest()
    with pytest.raises(ValueError, match="runner or protocol"):
        run(doc, anchor, data, key, protocol)


def test_inv20_report_excludes_fixture_ids_and_raw_records(tmp_path, capsys):
    from octoberblue.sealed_ticket_runner import main

    doc, anchor, data, key, protocol = _inputs()
    inputs = {n: tmp_path / n for n in ("seal", "holdout", "key", "protocol", "report")}
    for name, content in (("seal", canonical(doc)), ("holdout", data), ("protocol", protocol)):
        inputs[name].write_bytes(content)
    inputs["key"].touch(mode=0o600)
    inputs["key"].write_bytes(key)
    args = ["run", str(inputs["seal"]), "--expected-sha256", anchor]
    for name in ("holdout", "key", "protocol"):
        args += [f"--{name}", str(inputs[name])]
    args += ["--output", str(inputs["report"])]
    assert main(args) == 3
    assert json.loads(capsys.readouterr().out) == {"status": "incomplete", "pairs": 1}
    before = inputs["report"].read_bytes()
    with pytest.raises(SystemExit):
        main(args)
    assert inputs["report"].read_bytes() == before
