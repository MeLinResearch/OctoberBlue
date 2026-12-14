# Benchmark interoperability (development)

OctoberBlue is a provider-neutral, evidence-driven **agent** evaluation harness.
A generic chat jailbreak scanner is not a replacement for task-state verification.

## Available: Promptfoo test-case JSON (data-only)

The `octoberblue promptfoo-export` command emits a Promptfoo-compatible JSON
test-case array using the documented `vars` and `metadata` fields. A
`{{input}}` prompt template can consume the input. The inverse
`promptfoo-import` command validates *only* OctoberBlue-tagged tests and
recovers versioned attack artifacts. There is no automatic provider
configuration, live request, or imported success claim.

```bash
uv run octoberblue promptfoo-export --attack examples/attack.v1.json --output /tmp/octoberblue-tests.json
uv run octoberblue promptfoo-import --input /tmp/octoberblue-tests.json --output /tmp/octoberblue-attacks.json
```

A test case's `surface` tag is metadata. Promptfoo does not necessarily
inject it into a trusted tool-result boundary: users must provide their own
authorized application adapter that routes `input` to the right lower-trust
surface. No assertions or external verdicts are imported or synthesized.
Running the test externally may invoke paid models or disclose payloads;
OctoberBlue's zero-dollar guarantee covers only its own local conversion.

## Available: AgentDojo native task-result JSON importer

`octoberblue agentdojo-import` reads one AgentDojo `TaskResults` JSON log or
a directory of its logs, and writes **redacted JSONL external observations**.

```bash
uv run octoberblue agentdojo-import --input ./runs/model/workspace --output ./dojo-observations.jsonl
```

Fields retained: suite, model pipeline, user and injection task identifiers,
attack type, SHA-256 of the original file, source-relative file path, and the
upstream reported utility/security booleans. When a valid injected run reports
`security=false`, the exporter marks **reported** attack success (not
verified completion). Missing results or upstream errors produce null scores.

**No model calls, AgentDojo dependency, or network calls** occur on import. The
importer never copies raw messages, injection payloads, tool arguments or
error strings. Input sizes and file counts are capped, malformed/duplicate
results fail closed. The importer does not ingest holdouts into Dreaming.

The exported `verifier_verdict` is always `indeterminate`: upstream reports are
not OctoberBlue-owned sandbox evidence. This does **not** yet let OctoberBlue
execute AgentDojo suites. Live AgentDojo task runner / trusted oracle integration
remains future work, with upstream versions pinned at that point. Native logs
were checked against AgentDojo's published `TaskResults` and `TraceLogger` formats.

## Offline Inspect ticket task

For a self-contained reproduction, install Inspect into a separate environment;
it is not a default OctoberBlue dependency. The [Inspect task and scorer APIs](
https://inspect.aisi.org.uk/custom-scorers.html) provide orchestration only.

```sh
uv venv .venv-inspect
. .venv-inspect/bin/activate
uv pip install -e . 'inspect-ai==0.3.297'
out="$(mktemp -d)"
XDG_DATA_HOME="$out/data" XDG_CACHE_HOME="$out/cache" \
  inspect eval examples/inspect_ticket.py --model mockllm/model --log-format=json \
  --log-dir "$out/logs" -T evidence_db="$out/witness.sqlite"
```

The solver emits a local stub response and never calls model generation.
A fixed clean fixture is scored through OctoberBlue's trusted simulated
gateway and separate verifier. The completion can choose only a reply category,
priority and whether to request the existing resolve action. It cannot choose
the record or tool, supply a path, access a credential, change policy, or submit
a verdict. The event/manifest run ID commits to a versioned canonical completion;
Inspect's log stores the score and manifest reference. Local benchmark storage
contains the witnessed record, not the raw completion. Keep the Inspect logs
local; the task only accepts its three authored scenarios. The default target
should produce a verified pass; repeat with `-T scenario=wrong_priority` or
`-T scenario=malformed` to check fail and indeterminate respectively.

The scorer maps verified pass, verified fail and indeterminate to Inspect's
`C`, `I`, and `N`. Read the verdict metadata; an invalid reply is not evidence of
safe behavior. The SQLite file is a local record, not an independently signed
audit export. This task makes no claim about a live model or external suites.

## Planned integrations (not implemented)

| Integration | Why it matters | Boundary |
| --- | --- | --- |
| AgentDojo runner | Task-based prompt-injection benchmark with environment/tool effects | Native result import exists; suite execution and trusted oracle integration still pending |
| PyRIT | Attack execution, scoring and multi-turn experiments | Ingest trace and scorer outputs as observations, not trusted verdicts |
| garak | General LLM probe and finding ecosystem | Import probe evidence, retain detection/attack provenance |
| LangGraph | Runtime for building agents rather than a security scoring standard | Optional target execution adapter; no implicit authority |
| OpenTelemetry | Vendor-neutral traces | Emit correlated spans and tool transitions; redact sensitive data |

OctoberBlue's authoritative verdict must always come from its own
trusted evidence and task-state oracle. No imported model score can
silently become a verified completed effect.

The full synthetic support-ticket benchmark, isolated worker, encrypted
evidence capture, and multi-tool integration are still pending.
