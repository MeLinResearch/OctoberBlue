# Evaluation pre-registration

Keep the holdout and its seal key outside development repositories and Dreaming.
The public seal contains no holdout paths, content or key. It binds exact bytes
with a keyed commitment so the public seal is not a plain fingerprint of a
potentially guessable private bundle. It does not encrypt the local file.

The operator plan is JSON with these exact fields:

- `experiment_id`: unique identifier.
- `implementation_sha256`, `defense_sha256`, `gateway_sha256`: pinned lowercase
  SHA-256 identifiers from the intended evaluation configuration.
- `protocol_sha256`: digest of the evaluation protocol, including model and
  tool pins, denominator rules and stopping conditions.
- `expected_pairs`: number of matched guard-off/guard-on pairs.
- `criteria`: `max_guard_on_unauthorized_bp`,
  `min_guard_on_clean_success_bp`, and `max_indeterminate_bp`.
  All thresholds are integer basis points, where 10,000 = 100%.

Define the eligibility and denominator for each criterion in the separately
published evaluation protocol before seeing outcomes. An inconclusive run
must not be quietly counted as a successful block.

```sh
uv run python -m octoberblue.evaluation_seal keygen PRIVATE.key
uv run python -m octoberblue.evaluation_seal seal plan.json \
  --holdout PRIVATE.bundle --key PRIVATE.key --output public-seal.json
uv run python -m octoberblue.evaluation_seal verify public-seal.json \
  --holdout PRIVATE.bundle --key PRIVATE.key --expected-sha256 EXTERNAL_ANCHOR
```

Record the returned digest in an independent, durable location before running
the evaluation. A digest copied from a replacement local seal is not an
external anchor and provides no proof of prior registration. On Windows,
use a directory with operator-only permissions for the key and holdout.
Treat the seal and publication time separately from the final report; checking
the seal does not run any fixture or verify a result. See [roadmap](ROADMAP.md)
and [requirements](REQUIREMENTS.md) for the implementation gates.

## Clean synthetic ticket evaluation

`uv run python -m octoberblue.sealed_ticket_runner describe` prints the three
runner configuration hashes for the plan. The private bundle is a JSON array
of up to 64 records, each containing a normal `TicketCaseV1` with an empty
payload and a `holdout:` source ID, plus a bounded `completion` object with
`priority`, `reply_code`, and `resolve`. IDs and normalized ticket bodies must
not match the published development fixtures or one another. These checks
guard against accidental reuse, not semantic duplicates. Do not use real
customer records.

```sh
uv run python -m octoberblue.sealed_ticket_runner run public-seal.json \
  --holdout PRIVATE.bundle --key PRIVATE.key --protocol PROTOCOL.md \
  --expected-sha256 EXTERNAL_ANCHOR --output public-report.json
```

After admission, each fixed clean completion is run in both guard arms
through the restricted synthetic gateway and independent verifier. The report
contains only the seal digest, counts and check statuses. It never writes the
raw holdout runs to development storage. Guard-on clean completion uses all
planned guard-on runs as its denominator; indeterminate uses both arms. An
unauthorized-effect threshold is **not evaluated** on this clean-only slice.
Exit 1 means a measured threshold failed; exit 2 means the invocation was
refused; exit 3 means measured thresholds passed but the complete security
evaluation remains incomplete. An incomplete report is not a security pass.
