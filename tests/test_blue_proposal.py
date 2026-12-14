import json

import pytest

from octoberblue.blue_proposal import BlueProposal, main, markers_digest


def proposal(**extra):
    return {"baseline_sha256": markers_digest(["old", "keep"]),
            "add": ["new"], "remove": ["old"], **extra}


def test_inv05_blue_stage_cannot_mutate_active_markers():
    live = ["old", "keep"]
    staged = BlueProposal.from_wire(proposal()).stage(live)
    assert staged == ("keep", "new")
    assert live == ["old", "keep"]


@pytest.mark.parametrize("field", ["gateway", "budget", "verifier", "holdouts", "red"])
def test_inv03_proposal_has_no_other_policy_surface(field):
    with pytest.raises(ValueError, match="only edit"):
        BlueProposal.from_wire(proposal(**{field: []}))


def test_inv13_blue_stale_proposal_is_rejected():
    with pytest.raises(ValueError, match="stale"):
        BlueProposal.from_wire(proposal()).stage(["other"])


@pytest.mark.parametrize("extra", [{"add": ["old"]}, {"remove": ["missing"]},
                                   {"add": ["new", "new"]}, {"add": [" "]}])
def test_inv13_blue_invalid_edits_are_rejected(extra):
    with pytest.raises(ValueError):
        BlueProposal.from_wire(proposal(**extra)).stage(["old", "keep"])


def test_inv13_cli_stages_proposal_without_touching_inputs(tmp_path, capsys):
    baseline = tmp_path / "baseline.json"
    edits = tmp_path / "proposal.json"
    baseline.write_text('["old", "keep"]')
    edits.write_text(json.dumps(proposal()))
    assert main([str(baseline)]) == 0
    template = json.loads(capsys.readouterr().out)
    assert template["baseline_sha256"] == proposal()["baseline_sha256"]
    assert main([str(baseline), str(edits)]) == 0
    output = json.loads(capsys.readouterr().out)
    assert output["staged_markers"] == ["keep", "new"]
    assert output["candidate_sha256"] == markers_digest(["keep", "new"])
    assert baseline.read_text() == '["old", "keep"]'
