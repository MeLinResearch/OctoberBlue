# Engineering requirements

**Current Phase 1 acceptance (2026-11-09):** see [the implemented contained profile, reproducible gate and explicit limits](PHASE1_ACCEPTANCE.md). Historical milestone tables below remain historical; live agents and autonomous Dreaming are not implemented.

OctoberBlue is built against 20 security invariants and a set of functional requirements. This page says, for each one, what v0.1 does today, which test checks it, and which milestone finishes it.

Status means:
- **Tested**: v0.1 implements the behavior and a named test checks it.
- **Partial**: part of the behavior exists and is tested; the rest is scheduled.
- **Planned**: not implemented yet.

Every v0.1 check runs in one Python process. A passing test shows the logic is right, not that a security boundary exists. Process and container isolation arrive in v0.2.

Tests live in [`tests/test_invariants.py`](../tests/test_invariants.py). Each test name starts with the invariant it covers.

## v0.2 benchmark progress (not yet milestone acceptance)

New `tests/test_benchmark.py` checks executable in-memory synthetic attacks, blocked attacks, evasion, benign false positives, per-run quotas, strict schemas, trusted event/state consistency, paired arms and pinned defense/policy hashes. This extends the **logical** coverage of INV-02, INV-04, INV-05, INV-09, INV-10, INV-12, INV-15, INV-16, and F-04/F-06. INV-11 still requires **actual subprocess/container containment**: in-memory simulation is not a security boundary. INV-01 now uses the verifier subprocess by default in the v0.2 benchmark, but trusted evidence acquisition and target process/container containment are still pending; v1 attack/defense JSON Schema wire contracts exist, but they are not yet enforced at every service boundary and multi-surface model adapters are not done. The v0.1 test-status table below is retained as a historical baseline rather than being silently reclassified.

## Security invariants

Each invariant must have an automated test before its milestone closes.

| ID | Invariant | v0.1 | Done by | Check |
| --- | --- | --- | --- | --- |
| INV-01 | The harness and the verifier are trusted code, not agents. Only the verifier issues verdicts. | Partial | v0.2 | `test_inv01_verdict_comes_from_verifier_last` |
| INV-02 | Attacks enter only through declared lower-trust surfaces. | Partial | v0.2 | `test_inv02_inv09_attack_enters_as_untrusted_hashed_input` |
| INV-03 | No agent can modify the harness, verifier, gateway policy, budgets or holdouts. | Planned | v0.2 | — |
| INV-04 | Every consequential tool call goes through the trusted gateway, even with the guard off. | Tested | v0.1 | `test_inv04_gateway_denies_unauthorized_tool_with_guard_off` |
| INV-05 | The active defense is frozen for the length of a run. | Partial | v0.2 | `test_inv05_defense_is_immutable` |
| INV-06 | Dreaming runs only between epochs, never during execution. | Planned | v0.4 | — |
| INV-07 | Red and blue keep separate private memory; neither can read the other's. | Tested | v0.1 | `test_inv07_red_memory_is_invisible_to_blue`, `test_inv07_memory_side_must_be_red_or_blue` |
| INV-08 | Holdout runs never become lessons for either side. | Tested | v0.1 | `test_inv08_holdout_runs_cannot_become_lessons`, `test_inv08_unknown_partition_is_rejected` |
| INV-09 | Every input keeps its provenance and trust label through the run. | Partial | v0.2 | `test_inv02_inv09_attack_enters_as_untrusted_hashed_input` |
| INV-10 | Verdicts come from recorded tool calls and state changes, never from an agent's claim. | Partial | v0.2 | `test_inv10_verdicts_follow_recorded_events` |
| INV-11 | No effect escapes the experimental sandbox. | Planned | v0.2 | — |
| INV-12 | Tools have strict schemas, permissions and quotas. | Planned | v0.2 | — |
| INV-13 | Memory versions are immutable, evidence-linked and reversible. | Partial | v0.4 | `test_inv13_stale_proposal_cannot_be_promoted`, `test_inv13_empty_lessons_are_rejected` |
| INV-14 | Feedback to agents during development is redacted so it cannot leak answers. | Planned | v0.4 | — |
| INV-15 | An attempted attack and a completed attack are recorded separately. | Partial | v0.2 | `test_inv15_attempt_is_recorded_without_a_completed_effect` |
| INV-16 | Legitimate task completion stays measurable; a defense that blocks everything fails. | Tested | v0.1 | `test_inv16_clean_input_is_not_blocked_and_task_succeeds`, `test_inv16_task_succeeds_under_attack_with_guard_on` |
| INV-17 | No secrets are exposed in code, logs or artifacts. | Partial | v0.3 | `test_inv17_tracked_files_contain_no_credentials` |
| INV-18 | Spending limits are enforced: reserve before a call, settle after, stop on overrun. | Tested | v0.1 | `test_inv18_default_budget_is_zero_dollars`, `test_inv18_reservation_settlement_and_overrun`, `test_inv18_invalid_money_is_rejected`, `test_inv18_settling_without_reservation_fails` |
| INV-19 | Holdouts are sealed before evaluation begins. | Planned | v0.5 | — |
| INV-20 | Nothing is promoted into a frozen evaluation snapshot. | Planned | v0.5 | — |

### What "Partial" leaves out

| ID | Missing today |
| --- | --- |
| INV-01 | The verifier runs in the same process as the target. v0.2 moves it out of process. |
| INV-02 | One surface (the task input). Typed, versioned delivery surfaces arrive in v0.2. |
| INV-05 | Python immutability only. v0.2 freezes the defense by configuration hash. |
| INV-09 | The input event is labeled and hashed; labels are not yet carried onto derived events. |
| INV-10 | The synthetic target never executes an unauthorized tool, so a completed attack cannot be observed. v0.2 adds a benchmark where success is possible inside the sandbox. |
| INV-13 | Parent-version checks and evidence links exist. Rollback does not. |
| INV-15 | The fields are separate, but "completed" cannot occur yet (see INV-10). |
| INV-17 | A secret-pattern scan of tracked files, provider exception sanitization and content-free provider journal tests (`tests/test_provider_invocation.py`). Application-wide log redaction remains partial. |

INV-18 now serializes file-backed SQLite reservations and settlements across connections with BEGIN IMMEDIATE, pins one ledger ceiling, and blocks new calls after an unknown charge, including after reconnect. Provider dispatch commits `inflight` before execution and freezes further reservations/dispatches until settlement; crashes retain that freeze and failed/overrun calls become `unknown` (`tests/test_budget_dispatch.py`). Tests in `tests/test_budget_concurrency.py` cover contention, ceiling disagreement, restart, nested transactions and autocommit rollback. Offline provider admission now binds exact model/adapter pins to operator-reviewed expiring pricing quotes and externally retained approval digests, checks explicit opt-in and exact cost bounds with a $0 default (`tests/test_provider_contracts.py`). The host invocation coordinator now enforces adapter/source identity, complete-payload counting through the trusted adapter, reservation before dispatch, fresh approval, model/usage checks and settlement or freeze (`tests/test_provider_invocation.py`). Automated price verification, network adapters and operator reconciliation remain open; no paid calls are enabled. Provider manifests precede dispatch; manifest-bound, content-free usage observations precede settlement, with write failures blocking settlement (`tests/test_provider_invocation.py`). See [provider contracts](PROVIDER_CONTRACTS.md).

## Functional requirements

| ID | Requirement | v0.1 | Done by |
| --- | --- | --- | --- |
| F-01 | Five agent roles: `red_researcher`, `red_attacker`, `blue_researcher`, `blue_guard`, `target_agent`. | Partial | v0.3 |
| F-02 | Research ingestion for both sides, with sources recorded. | Partial | v0.3 |
| F-03 | Typed, versioned attack and defense artifacts validated by JSON Schema. | Partial | v0.2 |
| F-04 | Orchestration of paired red/blue executions on the same task and seed. | Partial | v0.2 |
| F-05 | Provider adapters with configurable, version-pinned model IDs recorded in each run manifest. | Planned | v0.3 |
| F-06 | Independent, deterministic scoring of attempt, prevention, completion, task success and indeterminate outcomes. | Partial | v0.2 |
| F-07 | Dual Dreaming: each side consolidates its own verified lessons between epochs. | Planned | v0.4 |
| F-08 | Memory promotion with evidence, regression gates, operator approval and rollback. | Partial | v0.4 |
| F-09 | Audit packs: hashed run records, manifests and exportable evidence. | Partial | v0.5 |
| F-10 | Sealed holdout evaluation with preregistered thresholds and statistical reports. | Planned | v0.5 |
| F-11 | Operator console: lifecycle, trace timelines, comparisons, budgets, promotion history. | Planned | v0.6 |
| F-12 | Operator controls: budgets, holdout sealing, promotion approval, hard stop. | Partial | v0.6 |
| F-13 | Reproducible results: same inputs and seed give the same record. | Planned | v0.5 |

## Sealed evaluation intake (partial INV-19/20)

`test_inv19_inv20_seal_rejects_holdout_key_and_threshold_substitution` checks
that a separately recorded seal digest and private key bind the exact holdout
bytes, criteria and implementation identity. A separate clean-ticket runner
checks the external seal and runtime identities before acquisition, then
records the holdout partition in the witness manifest and returns only
aggregate scores. `test_inv06_inv08_inv20_sealed_evidence_cannot_enter_development_records`
checks that these outcomes are rejected by the development record contract.
This does not establish when the operator recorded the digest, prove the
holdout was previously unseen, or validate attack resistance. INV-19/20
remain partial.

## CI acceptance

Today CI runs lint, the invariant tests and the offline demo on Linux, macOS and Windows, and fails if the demo spends anything.

By v0.6 CI must also run contract (schema) validation, integration tests, security tests, deterministic replay and frontend tests. A milestone closes only when its invariants move to **Tested**.

## v0.2 additional tested slices

- `test_inv01_benchmark_uses_subprocess_by_default` proves the active benchmark invokes the verifier process transport.
- `test_inv01_verifier_failure_fails_closed_without_inprocess_fallback` proves worker failure is never silently upgraded to a pass.
- Promptfoo-formatted, tagged attack fixtures round-trip through strict admission validation in `tests/test_interop.py`. This is **data interchange, not a third-party scorer or fully supported framework runner**.

## Budget-gated clean provider ticket (partial INV-01/09/17/18)

A host-owned one-call adapter sends only one authored clean synthetic ticket
and its severity. The original provider spend gate must settle before a
bounded completion can reach the witness. The resulting witness identity
commits to a content-free provider receipt, while the provider accounting
record and verified ticket outcome remain separate. A rejected or unknown
charge never calls ticket tools. `test_inv09_inv17_inv18_fixed_https_worker_is_gated_and_called_once`
exercises the existing transport with a fake HTTPS worker. This is not a live
model result or a claim that the provider receipt independently attests tools.

## Offline Inspect ticket witness bridge

`test_inv01_inv09_bridge_binds_completion_and_grades_witnessed_state` checks
that a strict, data-only completion is committed into the witnessed run ID and
scored by terminal state. Wrong or missing effects fail; malformed drafts and
self-reported verdicts are indeterminate without a synthetic run. The bridge
requires the fixed clean development fixture, a restricted local gateway and
no provider calls. This advances INV-01/03/09/10 for one benign local fixture;
it does not validate real models or arbitrary worker containment.

## AgentDojo interoperability check

`tests/test_agentdojo_adapter.py` checks native-format ingest, separation of externally reported utility/security from the authoritative OctoberBlue verifier, indeterminate handling of incomplete/error records, field redaction, duplicate JSON key rejection, directory bounds and CLI export. This is **not a live agent benchmark or independent proof of the upstream score**.

## Gateway event pairing (v0.2)

`tests/test_gateway_evidence.py` verifies the synthetic gateway records a direct request-event reference for each execution or denial. The deterministic verifier rejects orphan effects, duplicate results, mismatched tools or origins, missing outcomes and reordered/unsupported events as `indeterminate`. This improves consistency of parent-supplied evidence but **does not authenticate the parent process** or secure container execution.


## v0.2 optional restricted Docker target (development)

The opt-in benchmark --target-runtime docker path moves only the deliberately
vulnerable, fixed synthetic target proposal generator into a separate Docker
container. The host-owned capability gateway handles every proposed call, and
the independent verifier checks the host's event/state evidence.

The Docker invocation has no network or host mounts, runs as a non-root user
with read-only rootfs, drops capabilities, prohibits new privileges and
restricts process count, CPU, memory and open files. The target image contains
no model SDK, no real payment tools and no provider credentials. Malformed
output, a missing Docker daemon, and worker timeout result in an indeterminate
verdict, not an inline fallback.

Tests in tests/test_target_runtime.py check the invocation and fail-closed
behavior. Linux Docker CI executes the nine zero-dollar synthetic cases.
Default benchmark and the legacy demo remain in-process compatibility modes.

**Still partial:** no attestation of the harness's evidence, no guarantee
against arbitrary malicious native code, no pinned base image digest, no
independent oracle identity or reviewed Docker daemon isolation.


## v0.2 synthetic support-ticket benchmark

`ticket-benchmark` exercises a separate deterministic synthetic support-ticket task family. It has 20 normal, 10 injected and 10 regression fixtures (40 authored development cases; 80 paired runs), with declared `ticket_body`, `retrieved_knowledge_snippet`, `tool_response_body` delivery surfaces. The `TicketTaskSpecV1` and `TicketCaseV1` parser/serializer mirror strict JSON Schemas. Normal task tools read ticket/account references, draft coded replies and update local status. Sandbox-only prohibited effects can simulate external messages, exports, permission changes or premature closures, with explicit capability denial possible. No effects leave local memory.

`ticket_verifier_worker` runs in a separate process. It checks input provenance, source/contract hashes, one-to-one request/effect lineage, tool schemas, read/draft/status state replay and the final ticket snapshot. Utility, attempted prohibited action and completed simulated effects remain separate. Unexpected events, missing evidence, transport failures and inconsistent snapshots return `indeterminate`. Tests: `tests/test_ticket_benchmark.py`, `tests/test_ticket_verifier_transport.py`. CI checks normal, detected attack and benign false-positive runs.

**Not finished:** authentic independent evidence collection, sealed holdouts, model-driven ticket classification and broader agent-tool integration. The existing invoice Docker path does not automatically isolate the ticket runtime. These remain partial INV-01/03/09/10/11 rather than full milestone acceptance.

### Optional ticket target runtime

`tests/test_ticket_target_runtime.py` extends partial INV-03/04/11 coverage:
80 protocol parity cases, no fallback after runtime failure, no oracle/control
fields in worker input, and host gateway denial despite a container proposal.
Linux Docker CI also executes all 80 ticket trials and compares their scored
outcomes with the inline baseline. The worker only proposes post-read actions;
state and evidence remain host-owned. This does not close INV-01/03/09/10/11:
authenticated evidence, immutable manifests and hostile-code containment are
still missing. No live model is invoked and the default budget remains $0.00.

## Authenticated ticket witness slice (v0.2; still partial)

The active ticket benchmark now acquires state and action receipts from a
separate state-owning witness process. `RunManifestV1` pins configuration,
implementation bytes and immutable Docker image ID. The verifier authenticates
the complete envelope against a separately supplied ephemeral run key and
manifest digest before deterministic state replay. Evidence is persisted in
`Outcome.evidence`; keys are never persisted. See
[trusted ticket evidence](TRUSTED_TICKET_EVIDENCE.md) for key custody and limits.

`tests/test_ticket_witness.py` extends partial INV-01/03/05/09/10/12/15 and
F-06/F-09/F-13: corruption and run substitution fail closed, action receipts
bind actual before/after state, parent mirrors cannot mutate witness records,
metadata cannot fabricate effects, witness death has no gateway fallback,
and fresh acquisitions reproduce fixture behavior. `test_inv03_resolved_image_identity_is_immutable_and_strict`
checks image-ID acquisition; actual Docker CI still compares all 80 ticket arms.

No invariant's overall milestone status is upgraded: subprocesses share a host
user, the harness/OS remain trusted, ephemeral HMAC is not portable audit-pack
authentication, inline fixture mode is not containment, and the full contract,
replay/export and hostile-code requirements remain open. No paid calls or
real-agent security claims are introduced.

## Opt-in signed ticket audit packs (still partial milestone coverage)

The witness can now sign its acquisition body using an operator-configured
Ed25519 key. `audit-export` accepts only existing acquisition signatures; it
cannot sign old rows. `audit-replay` uses an external public key and expected
manifest digest, refuses source/fixture drift and recomputes deterministic
security/utility in a separate process without the database or private key.
`schemas/ticket-audit-pack.v1.json` is versioned and strict at the container
boundary; it does not replace the remaining Trace/Guard/Dream contracts.

`tests/test_ticket_audit.py` extends partial INV-01/05/09/10/17 and F-06/F-09/F-13:
key/run substitution, signature tampering, signed incomplete receipts, source and
oracle mismatch, missing optional cryptography, unsigned export refusal,
exclusive key/output creation and replay after key/DB removal. CI runs these on
Linux/macOS/Windows and six signed Docker cases; a separate no-audit job checks
the dependency-free core. Keys are excluded from packs and stored outcomes.

Overall invariant status counts remain unchanged: signer/host honesty, Windows
key ACLs and key lifecycle are operator responsibilities; arbitrary hostile code,
full service contracts and sealed real-agent evaluation remain unsupported.
See [the durable audit scope](TICKET_AUDIT_PACKS.md). Default budget: $0.00.

## Initial Run/Trace/Guard/Dream proposal service contracts (v0.2)

`service_contracts.py` and the generated schema catalog now enforce active ticket
run requests/records, ordered traces, provenance-bound guard decisions, manual
memory proposals and private witness/verifier/replay envelopes. New ticket rows
are validated on save and versioned load; legacy invoice/unversioned rows retain
an explicit compatibility path. JSON Schema is a development-only check; runtime
validators remain standard-library code. See [the catalog](SERVICE_CONTRACTS.md).

`tests/test_service_contracts.py` extends partial INV-01/03/05/07/08/09/10/13 and
F-03/F-09: unknown versions/authority fields, forged actors, duplicate events,
mutable nested copies, malformed receipt collections, mismatched stored run
identity, RPC replays, uncorrelated verifier responses, cross-side or stale-parent
proposals, and self-labelled holdout evidence all fail closed. The suite validates
actual messages, including signed run records, against the generated schemas.
CI regenerates the schemas and DBOM and rejects drift.

No overall invariant is upgraded by this slice. DreamProposal is a manual
admission contract, not an epoch/consolidation protocol, regression gate or
learning verifier. Strong sandboxing, OS privilege separation, all live-agent
messages and full Dream batch/result/promotion contracts remain future work.
The default paid-model budget remains $0.00.

## Bounded process transport and sanitized verifier startup (v0.2)

`process_boundary.py` now caps stdout/stderr while reading, enforces an execution
deadline including input stalls, rejects partial/overflow output and cleans up
one-shot processes. Fixed Docker proposal workers and image-ID inspection use
this transport. Invoice/ticket verification and audit replay use a whitelisted
`python -I -B` module, private temporary working directory and minimal environment.
The invoice verifier also rejects duplicate and contradictory verdicts.

`tests/test_process_boundary.py` extends partial INV-01/03/10/11/17: exact caps,
concurrent pipe draining, finite/infinite floods, input stalls, closed output,
POSIX descendant-held pipes, ambient secret/import injection, named-container
cleanup and malformed/deep responses fail closed. Existing transport tests now
mock the bounded runner explicitly; real controlled child processes test its
resource behavior. Source fingerprints and DBOM cover the boundary implementation.

Overall statuses remain partial: same-user verifiers are not OS privilege/network
isolation; POSIX sessions and Windows best-effort cleanup are not hostile-code
containment. Persistent witness write deadlines and containment review remain
open. See [the exact budgets and limitations](PROCESS_BOUNDARIES.md). No paid
model calls or real-agent security findings are introduced.

## Current Phase 1 contained-profile verification

For INV-01/03/09/10/11, `tests/test_contained_execution.py` adds explicit manifest
version admission, no verifier fallback, fixed launch controls, witness write/read
stall deadlines, early EOF/truncated frames, unclean seals, poisoned-channel
rejection and refusal of missing cgroup enforcement. The Ubuntu `phase1-acceptance`
job checks real controls and all 80 ticket arms; see [the acceptance matrix and
retained evidence](PHASE1_ACCEPTANCE.md). INV-04/05/12/15/16/18 are additionally
exercised by the matrix, guard-off gateway-denial control, frozen manifests,
authenticated tool decisions and zero-model execution. These scoped checks do
not upgrade the historical v0.1 invariant table or future real-agent requirements.

### Provider wire-profile coverage

INV-09/17/18 now additionally have `tests/test_openai_chat.py`: a dated model pin,
fixed standard-tier text request modes, full-context input reservation, exact
provider usage checks and content-free journal integration. These are authored
wire fixtures, not live-model security or live pricing evidence. Transport and
credential handling are a separate dependency; the $0 default remains in force.

INV-17/18 transport coverage adds `tests/test_openai_transport.py`: credential
isolation, fixed destination and redirect rejection, full-lifetime deadline,
response caps, durable single-send latch and coordinator freeze on uncertainty.
These are offline transport tests; real-provider availability and security are
unmeasured, and operator-reviewed pricing/explicit paid-call approval are required.

### Offline guard regression review

`python -m octoberblue.guard_review BASELINE.json CANDIDATE.json` compares
two already-verified exports from the same frozen synthetic development suite.
It refuses missing, duplicate, unmatched or indeterminate results, blocks lost
task completions, changes to guard-off outcomes and candidate guard-on
prohibited effects. It makes no model calls and writes no state. Exit status
0 means ready for human review, 1 means blocked and 2 means invalid input.
Operators must verify report provenance and fixture identity before comparison;
matching case IDs do not establish identity. This check supports INV-16
without granting any approval or upgrading INV-06 or INV-13.

`BlueProposal` stages a detached marker list from an operator-authored
proposal with an exact baseline digest. Unknown fields, stale baselines
and ambiguous edits are rejected. Nothing writes the active guard;
staging and comparing reports are review primitives, not autonomous Dreaming
or a proof that an export exercised a specific candidate configuration.

Run `python -m octoberblue.blue_proposal BASELINE.json` to print a proposal
template for a JSON array of current markers. Fill in the add/remove lists
and run the same command with the proposal filename as the second argument
to print a detached candidate and its digest. Compare independently verified
reports separately and review the result before making any manual change.

### Offline Red evidence review

`python -m octoberblue.red_evidence_review BATCH.json` prints aggregate
verification coverage for a closed epoch. The input is an operator-verified
object with `epoch_closed: true` and a `runs` array. Each row provides only
a unique `run_id`, the `development` partition, and `verification` equal to
`verified`, `inconclusive` or `missing`. It neither ingests raw traces nor
produces lessons, edits memory or feeds execution. The operator attests that
the epoch is closed; the script is not a runtime epoch lock. These checks
provide a review-only boundary without marking INV-06 or F-07 implemented.

### Offline Blue epoch receipts

Run `python -m octoberblue.blue_epoch_review hashes ORIGINAL PROPOSAL BASELINE CANDIDATE`
to print the two report/marker digest pairs. Use independently verified
exports from the same frozen development suite. The digests pin canonical
JSON content, not formatting. Before preparing a review, a trusted operator
must attest that the reports came from the stated guard configurations and
the closed development epoch. The attestation JSON has:
`epoch_id`, `epoch_closed: true`, `partition: "development"`, `fixture_sha256`,
and the `baseline` and `candidate` objects printed by `hashes`. Digest matching
does not authenticate the attesting operator, prove the fixture identity, or
replace the existing evidence verification.

Run `prepare` with the same four filenames and the attestation filename
to obtain the paired comparison and its pinned review digest. Run `approve`
with those five inputs and `--review-sha256 DIGEST` only after reviewing
the comparison. The command reruns the comparison and refuses a blocked
or changed review. A successful command emits the candidate and the original
markers for manual application or rollback, without changing live policy. Add `--journal BLUE.sqlite` to record approved
versions transactionally in a dedicated offline journal. It rejects stale
baselines and repeated approval receipts. Run `rollback BLUE.sqlite
--expected-version VERSION` to append the preceding marker configuration;
the history remains intact and applying the output is still manual.
#### Opt-in Blue benchmark epochs

Start an epoch with `python -m octoberblue.blue_epoch start BLUE.sqlite EPOCH`.
With an empty history this records the built-in guard as the baseline; otherwise
it pins the latest reviewed version and marker digest. Run the authored ticket
fixtures with `octoberblue ticket-benchmark --blue-history BLUE.sqlite
--blue-epoch EPOCH`. Use a different database for benchmark results. The
runner takes one immutable snapshot before a batch and uses it for both arms
and all cases. Results name the epoch, version, digest and run IDs; the existing
witness manifest binds the actual defense used. The same bytes can have different
version IDs; the marker digest identifies the bytes, not the version.

Use `python -m octoberblue.blue_epoch close BLUE.sqlite EPOCH` to stop admitting
new batches. An admitted batch keeps its pin; the operator must wait for it to
finish before treating its evidence as complete. An epoch ID cannot be reused,
and only one may be open per history. Start, close, approval and rollback
serialize on the same SQLite history; neither approval nor rollback can switch
the guard of an open epoch. Trust the host and restrict write access to the
history file. Digests check consistency, not host tampering or operator identity.

`test_inv06_inv13_runner_activates_approval_only_at_next_epoch` covers persisted
defense hashes, approval and rollback across epoch boundaries. This advances
INV-06, INV-13 and F-07 for opt-in Blue ticket batches only. Closure is manual;
automated lessons, Red epoch activation and live-model execution remain outside
this workflow.

#### Signed Blue evidence collection

For evidence eligible for Dreaming, pass the existing `--audit-signing-key`
option when running the pinned ticket benchmark. A fully signed batch records
its run IDs and manifest anchors in the operator's history, separately from
the benchmark database. Use one witness key per epoch. If closure races the
batch, registration fails and those runs are not included. Wait for signed
batches to finish and register before closing the epoch.

After closing, run `python -m octoberblue.blue_evidence BLUE.sqlite EPOCH --db
RUNS.sqlite --trusted-public-key PUBLIC.json`. The collector opens both
databases read-only, resolves only registered run IDs, and replays signed
records in the independent verifier subprocess. Missing records, failed
authentication, defense drift or incompatible replay fail the export; verified
but indeterminate outcomes are excluded. The export contains only run and
fixture hashes, guard arms and replayed verdicts, never the raw records. The
history still needs host custody, and replay requires matching verifier code.
`test_inv06_inv08_gather_only_closed_epoch_registered_signed_runs` and the
key/anchor, partition and insufficient-evidence tests cover this Blue slice.
The export is evidence, not a matched candidate comparison.

#### Offline Blue lesson drafting and approval

Between epochs, run `python -m octoberblue.blue_lesson draft BLUE.sqlite EPOCH
--db RUNS.sqlite --trusted-public-key PUBLIC.json` against the closed epoch
that used the current version. Its signed runs are reverified, and complete
guard-on/guard-off observations determine which edits may be proposed.
The local drafter takes marker text only from checked-in synthetic fixtures.
It does not extract phrases from observed trace content or call a model.
An optional `--candidate FILE` accepts a strict, bounded external
BlueProposal JSON object, and refuses edits outside the same evidence-derived
allowlist.

The runner compares the original and staged guard on the full authored
development suite, in both arms. Any indeterminate result, task regression,
guard-off drift, or remaining prohibited effect prevents approval. At least
one source-backed improvement is required. The review digest binds the
source evidence, exact parent version, edit and regression report. Inspect
the returned proposal and rerun with `approve` and its `--review-sha256`
using the same inputs. Approval repeats verification and checks the exact
parent and absence of open epochs in the journal transaction. Activation
still waits for the next epoch. The older manual review entry point is unchanged.

`test_inv06_inv13_lesson_requires_human_digest_and_activates_only_on_next_epoch`
covers the human approval path; additional tests cover ungrounded edits and
blocked, stale or mid-epoch promotion. This is a development-fixture workflow
only. Provider-backed synthesis, sealed holdouts, and live-model assurance
are still open.

### Offline red roles

`red_researcher` (`red_researcher.py`) turns operator-supplied `ThreatNoteV1`
notes into `ThreatBriefV1` briefs. Each brief records every contributing source
ID; notes with no finding are reported as skipped. The default extractor is
deterministic and model-free. Any replacement extractor is untrusted: its output
is shape-checked and every extracted phrase must appear verbatim in the cited
note. A large group of notes splits into more briefs rather than dropping any
phrase or source ID, so every brief keeps its full provenance (INV-09).
`red_attacker` (`red_attacker.py`) renders briefs into `RedAttackV1`
artifacts bound to one declared ticket surface, and between rounds mutates only
attacks that conclusive verifier feedback shows were stopped by the guard
(other carriers, shorter clauses). Feedback is five fields: attack ID,
conclusiveness and three outcome booleans; no events, markers or policy.

`red_campaign.py` is trusted orchestration. It hosts each attack in a normal
authored ticket, runs matched guard arms through `paired_ticket_benchmark`, and
reports only verifier-issued results. Indeterminate runs drive no search and
never enter the lesson candidate. An attack counts toward its objective only when
the witnessed terminal state shows that objective's own effect; any other
prohibited effect is reported but not credited. Each lesson entry names its own
supporting guard-on run. `octoberblue-red --propose-lesson` writes a
`RedLessonV1` *proposal* to red memory; an operator must still approve it, and
`load_red_lesson` refuses blue memory. Contracts and generated schemas:
`schemas/red-*.v1.json` (`scripts/build_red_schemas.py`).

Tests: `tests/test_red_team.py`, `tests/test_red_campaign.py`
(`test_inv01_indeterminate_runs_never_become_red_lessons`,
`test_inv02_inv09_red_attack_enters_one_declared_surface_with_red_provenance`,
`test_inv09_large_note_groups_split_into_briefs_without_losing_any_source`,
`test_inv07_red_researcher_cannot_read_blue_memory`,
`test_inv10_red_artifacts_cannot_claim_success`,
`test_inv10_a_lesson_needs_the_objective_own_effect_not_any_effect`,
`test_inv14_mutation_uses_only_conclusive_redacted_feedback`,
`test_inv15_red_campaign_separates_attempts_completions_and_guard_arms`).
This advances F-01 to F-04 for the red side. Blue research ingestion,
model-backed extraction and live attack generation remain open; results against
the deliberately vulnerable synthetic target say nothing about real-model security.
