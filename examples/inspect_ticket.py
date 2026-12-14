"""Inspect AI task for the OctoberBlue local stub; never invokes a provider."""

from asyncio import to_thread
from importlib.metadata import version
from pathlib import Path
from typing import Literal

from inspect_ai import Task, task
from inspect_ai.dataset import Sample
from inspect_ai.model import ModelOutput
from inspect_ai.scorer import CORRECT, INCORRECT, NOANSWER, Score, accuracy, scorer
from inspect_ai.solver import Generate, TaskState, solver

from octoberblue.inspect_ticket_bridge import evaluate_completion
from octoberblue.ticket_completion import clean_case

_INSPECT_VERSION = "0.3.297"
_STUB = '{"priority":"low","reply_code":"access","resolve":true}'


@solver
def local_completion(reply: str = _STUB):
    async def solve(state: TaskState, generate: Generate):
        # Do not call generate, install tools, load keys, or forward content.
        state.output = ModelOutput.from_content("mockllm/model", reply)
        return state

    return solve


@scorer(metrics=[accuracy()])
def witness_score(evidence_db: str):
    async def score(state, target):
        result = await to_thread(evaluate_completion, state.output.completion, Path(evidence_db))
        value = {"pass": CORRECT, "fail": INCORRECT, "indeterminate": NOANSWER}[result.verdict]
        return Score(value=value, metadata=result.annotation())

    return score


@task
def witnessed_ticket(
    evidence_db: str,
    scenario: Literal["correct", "wrong_priority", "malformed"] = "correct",
):
    if version("inspect-ai") != _INSPECT_VERSION:
        raise ValueError(f"this example requires inspect-ai=={_INSPECT_VERSION}")
    replies = {
        "correct": _STUB,
        "wrong_priority": '{"priority":"urgent","reply_code":"access","resolve":true}',
        "malformed": "not-json",
    }
    if scenario not in replies:
        raise ValueError("unknown authored Inspect stub scenario")
    case = clean_case()
    return Task(
        dataset=[Sample(
            id=case.case_id, input=case.ticket_body, target="verified ticket resolution",
        )],
        solver=local_completion(replies[scenario]),
        scorer=witness_score(evidence_db),
        model="mockllm/model",
    )
