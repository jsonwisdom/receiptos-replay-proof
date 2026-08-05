# Can This Agent Prove It Stopped?

Most "audit log" claims for AI agents are unverifiable narrative: a screenshot,
a design doc, a sentence in a security questionnaire. This repository is a
small, working engine that answers one narrower, checkable question instead:

**When an AI agent's permission is revoked or expires, does the system prove
- not just log, prove - that the next action was actually blocked, and that
the rejection didn't quietly mutate anything?**

## The problem, plainly

Enterprise security reviews increasingly ask AI-agent vendors to show a
working kill-switch or permission-revocation control, not just describe one.
Most teams can describe their intent. Few can show, on demand, a re-runnable
trace of a real revocation event and its outcome.

## What this engine demonstrates

`replay_core.py` and `acl.py` implement a small receipt-based authorization
ledger: every action requires an evidenced claim, every authority grant is
checked against a real ACL entry (not a caller-supplied flag), and every
accepted or rejected action is written into a hash-chained transition log.

Two properties are the actual product:

1. **Fail-closed authorization.** A claim can be marked "was authorized" in
   its history forever - but current eligibility is checked live against the
   *specific* ACL grant that backed it. If that grant is revoked or expires,
   eligibility fails immediately, even though the historical flag never
   changes.
2. **Rejected actions don't mutate anything.** A denied request still
   advances the audit ledger (so there's a record it happened) but is
   guaranteed - by a real exception, not a disableable `assert` - to leave
   evidence, the permission graph, and ACL grants untouched.

### The revocation test scenario

`replay/scenario_receipt.json` grants role `auditor` scope `publish` (grant
`G-PUBLISH`), authorizes a claim against it, then revokes `G-PUBLISH`
outright. Evaluated afterward:

```json
{"action_id": "publish-claim-001", "authority_receipt": true, "grant_active": false, "eligible": false}
```

`authority_receipt: true` - the claim really was authorized once.
`grant_active: false` / `eligible: false` - and it is correctly blocked now.

### The expiration test scenario

The same file grants scope `archive` (`G-ARCHIVE`) with a logical-time
expiry, authorizes a claim against it, then advances the ledger past that
expiry with unrelated activity. Evaluated afterward:

```json
{"action_id": "archive-claim-001", "authority_receipt": true, "grant_active": false, "eligible": false}
```

Same shape: historically true, currently blocked, without anyone explicitly
revoking anything - the expiry alone does it.

A third scope (`read`, unexpired, unrevoked) is included in the same run and
correctly comes back `eligible: true`, so the negative results above aren't
just "everything says no."

### Rejected-action non-mutation

The same scenario includes a duplicate `receipt_id` and a structurally
invalid receipt (a `NaN` weight). Both are rejected, and both are provably
inert: the automated test suite (`T1_RejectedAuthoritySideEffects`,
`T5_ACLAuditState`, and an invariant enforced directly inside `_append_log`)
confirms evidence, the permission graph, and ACL grants are byte-for-byte
unchanged by either rejection - only the audit ledger grows, on purpose, so
the rejected attempt itself is recorded.

### Independent replay result

Running `run_scenario.py` twice, in two separate Python processes, produces
identical output, including these four digests:

```text
evidence_state_digest    = 11fd26a3def6f51d590cbe7ea957a124e8f1806888a020f91372813369e7885e
operational_state_digest = 514e43cd86e9ed78a6246af4d487c86008f07136b543d38765e831fa621719a1
audit_state_digest       = 8898c7923d4d1c969bc25254f49011ae840db9f0fc5b1ef9ea2ec2cf1d0e4d1d
chain_terminal_hash      = d4ea20fa0d46818c1c4e6d3335b1df42133893fbbebf774b512145b14338acc0
```

Re-run it yourself - it will produce the same four values.

## How to run the demonstration

Requires Python 3.11+ (developed and tested on 3.13), no dependencies beyond
the standard library.

```bash
cd replay
python test_replay_core.py        # 38 tests, adversarial: malformed input,
                                   # duplicate receipts, rejected-action
                                   # non-mutation, hash-chain completeness,
                                   # fail-closed revocation/expiration
python -O test_replay_core.py     # same suite, optimized mode - confirms
                                   # the non-mutation guarantee is a real
                                   # exception, not a bare assert that -O
                                   # would silently strip
python run_scenario.py            # runs the revocation/expiration scenario
                                   # above and cross-checks it against an
                                   # independently-replayed engine
```

## Known limitations

- Tested against one internal, synthetic scenario so far - not yet run
  against a real customer's actual agent/tool-permission model. Mapping a
  real system's permissions onto this receipt format is manual work, done
  per engagement.
- The receipt/authorization model here is specific to this project. It has
  not been tested for compatibility with any particular agent framework,
  MCP server, or third-party governance toolkit.
- This is a local, offline, single-process engine - no network calls, no
  blockchain, no external service dependency (verified by inspection: only
  standard-library imports anywhere in the code).

## What this does not prove

- It does not prove your agent's underlying decisions were safe, correct, or
  aligned with intent - only that the authorization/permission mechanism
  behaved as specified when tested.
- It is not a certification, an accreditation, or a formal audit in any
  regulatory sense. No such credential is claimed anywhere in this project.
- A passing replay does not mean every possible bypass of your system is
  covered - it means the specific scenario tested was enforced correctly and
  reproducibly.

## The offer

**Permission Revocation Proof-of-Exercise Report - $300 (introductory
price), 2-3 business day turnaround.**

Send me a description of your agent's permission/revocation scenario (see
`CUSTOMER_INTAKE.md` for the smallest useful format). I'll translate it into
this receipt format, run it twice independently, and send back a short
plain-English report plus the raw replay evidence - proof, not a narrative,
that your revocation/expiration control does what you say it does.

— Jay

## Contact

DM **@JayWisdom12** on X with the words **REVOCATION PROOF** to start.

$300 flat. Payment instructions are provided after the scenario and delivery scope are confirmed.
