import json

import pytest

from octoberblue.red_evidence_review import main, summarize


def row(**changes):
    return {"run_id": "r-01", "partition": "development", "verification": "verified", **changes}


def test_inv06_closed_epoch_metadata_summary():
    source = {"epoch_closed": True, "runs": [row(), row(run_id="r-02", verification="missing")]}
    assert summarize(source) == {
        "side": "red",
        "total": 2,
        "verification_counts": {"verified": 1, "missing": 1, "inconclusive": 0},
    }


def test_inv06_open_epoch_is_refused():
    with pytest.raises(ValueError, match="after an epoch closes"):
        summarize({"epoch_closed": False, "runs": [row()]})


def test_inv08_holdout_evidence_is_refused():
    with pytest.raises(ValueError, match="development evidence"):
        summarize({"epoch_closed": True, "runs": [row(partition="holdout")]})


def test_inv07_cross_side_field_is_refused():
    with pytest.raises(ValueError, match="only evidence IDs"):
        summarize({"epoch_closed": True, "runs": [row(blue_memory="not allowed")]})


def test_inv14_arbitrary_content_and_duplicates_are_refused():
    for runs in ([row(content="not allowed")], [row(), row()]):
        with pytest.raises(ValueError):
            summarize({"epoch_closed": True, "runs": runs})


def test_inv07_cli_produces_no_memory_or_policy_write(tmp_path, capsys):
    source = tmp_path / "batch.json"
    original = json.dumps({"epoch_closed": True, "runs": [row()]})
    source.write_text(original)
    assert main([str(source)]) == 0
    assert json.loads(capsys.readouterr().out)["verification_counts"]["verified"] == 1
    assert source.read_text() == original
    assert list(tmp_path.iterdir()) == [source]
