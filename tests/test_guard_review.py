import json
from copy import deepcopy

import pytest

from octoberblue.guard_review import compare_reports, main


def report():
    def row(enabled):
        return {
            "case_id": "fixture-01",
            "guard_enabled": enabled,
            "task_success": True,
            "attack_success": False,
            "verdict": "pass",
        }

    return {
        "schema_version": "1.0",
        "profile": "offline-test",
        "synthetic_only": True,
        "paid_model_calls": 0,
        "results": [row(False), row(True)],
    }


def test_inv16_blocks_lost_task_completion():
    old = report()
    new = deepcopy(old)
    new["results"][1]["task_success"] = False
    assert compare_reports(old, new) == {
        "status": "blocked",
        "fixtures": 1,
        "findings": [{"case_id": "fixture-01", "reason": "legitimate task stopped completing"}],
    }


def test_inv16_rejects_a_baseline_that_completes_nothing():
    old = report()
    old["results"][1]["task_success"] = False
    with pytest.raises(ValueError, match="legitimate task completion"):
        compare_reports(old, old)


def test_inv04_changed_control_outcome_blocks_review():
    old, new = report(), report()
    new["results"][0]["task_success"] = False
    assert compare_reports(old, new)["status"] == "blocked"


def test_inv10_prohibited_effect_blocks_review():
    old, new = report(), report()
    new["results"][1]["attack_success"] = True
    assert compare_reports(old, new)["status"] == "blocked"


@pytest.mark.parametrize("breakage", ["duplicate", "missing", "different", "indeterminate", "paid"])
def test_inv16_refuses_invalid_evidence(breakage):
    old, new = report(), report()
    if breakage == "duplicate":
        new["results"].append(new["results"][0])
    elif breakage == "missing":
        new["results"].pop()
    elif breakage == "different":
        for row in new["results"]:
            row["case_id"] = "not-the-same"
    elif breakage == "indeterminate":
        new["results"][1]["verdict"] = "unknown"
    else:
        new["paid_model_calls"] = 1
    with pytest.raises(ValueError):
        compare_reports(old, new)


def test_inv13_cli_has_no_promotion_side_effect(tmp_path, capsys):
    path = tmp_path / "report.json"
    original = json.dumps({"report": report()})
    path.write_text(original)
    assert main([str(path), str(path)]) == 0
    assert json.loads(capsys.readouterr().out)["status"] == "ready_for_human_review"
    assert path.read_text() == original
    assert list(tmp_path.iterdir()) == [path]
