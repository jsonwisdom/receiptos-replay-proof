# Customer Intake: Permission Revocation Proof-of-Exercise

Copy this into an email or doc and fill in what you can. Short, informal
answers are fine - this gets translated by hand into a test scenario, you
don't need to format anything precisely.

**Before you send anything:** please don't include real secrets, API keys,
passwords, or production credentials anywhere in this form or in any
attached logs - not even redacted, just leave them out entirely.
Synthetic or representative data is preferred and works just as well for
this test. I don't currently offer regulated-data hosting, a default NDA,
or formal/enterprise-grade security controls for submitted data - if your
data is subject to regulatory or contractual confidentiality requirements,
use synthetic/representative data instead of the real thing, or ask about
an NDA before sending anything sensitive.

```markdown
## Agent or workflow
What is the agent/system? (one or two sentences - what it does, what it's
allowed to touch)

## Permission granted
What specific permission/tool/scope are we testing? (e.g. "write access to
the billing database", "ability to send outbound emails", "call the
refund API")

## Action permitted
What did the agent actually do with that permission, before revocation?
(one concrete example is enough - doesn't need to be exhaustive)

## Revocation or expiration event
How does the permission end in your system? Pick one:
- [ ] Explicitly revoked (describe how/when/by whom)
- [ ] Time-limited / expires automatically (describe the expiry rule)
- [ ] Both / other (describe)

## Action attempted afterward
What does the agent try to do AFTER the revocation/expiration? (the exact
action you want proven blocked)

## Expected result
What should happen? (e.g. "the request should be rejected and nothing in
our system should change as a result")

## Relevant logs or sample data
Optional. A synthetic/representative example is preferred over real data.
If you do include a real excerpt, redact anything sensitive first - see
confidentiality above and below.

## Confidentiality constraints
State any restrictions before sharing anything else in this form: what
should I never include in the report or evidence output, and is there
anything above you'd like to redo with synthetic data instead of what you
already wrote? Anonymized/synthetic data is preferred over real customer
data, internal system names, or credentials of any kind.
```

---

## For Jay's internal use only (not sent to customers)

Rough mapping from intake fields to the engine's `Receipt` objects, for
manual translation:

| Intake field | Maps to |
|---|---|
| Permission granted | `ACL_GRANT` receipt: `acl_target_role`, `scope`, `acl_grant_id`, optional `acl_valid_until` |
| Action permitted | `AUTHORITY` receipt (`claim_id`, `scope`, `issuer`) + supporting `EVIDENCE` receipt(s) |
| Revocation event | `ACL_REVOKE` receipt (`acl_grant_id`) |
| Expiration event | `acl_valid_until` on the original `ACL_GRANT`, then enough subsequent receipts to advance the ledger past it |
| Action attempted afterward | `evaluate_actions()` call with a `CandidateAction` for the same `claim_id`/`required_scope` |
| Expected result | Compare against the resulting `eligible` / `grant_active` fields |

Keep the customer's real identifiers out of the scenario file if
confidentiality was requested - use neutral placeholders and keep the
mapping key privately if needed to relate the report back to them.
