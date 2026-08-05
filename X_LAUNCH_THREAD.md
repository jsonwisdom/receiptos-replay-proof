# X launch thread (7 posts max)

---

**1/**
If you revoke an AI agent's permission mid-run, does your system actually
block the next action - or just log that it "should have"?

Most teams can't show the difference. I built something that can.

---

**2/**
It's a small authorization ledger: every action needs an evidenced claim,
every permission is checked against a real grant record (not a cached
boolean), and every accepted or rejected action gets written into a
hash-chained log.

38 automated adversarial tests. All passing.

---

**3/**
The actual test: grant a permission, use it, revoke it, try to use it again.

Result:
`authority_receipt: true` (it really was granted once)
`grant_active: false`
`eligible: false` (and it's correctly blocked now)

Same shape for an expired-but-never-revoked grant. Expiry alone does it.

---

**4/**
The rejected attempts (a duplicate ID, a malformed input) still get recorded
in the audit ledger - but they don't touch anything else. Evidence, the
permission graph, and grants stay byte-for-byte unchanged. That's enforced
by a real exception, not a Python `assert` that could get silently stripped.

---

**5/**
Run it twice, in two separate processes:

```
evidence_state_digest    MATCH
operational_state_digest MATCH
audit_state_digest       MATCH
chain_terminal_hash      MATCH
```

Same input, same output, independently. That's the actual proof, not a
claim about it.

---

**6/**
What this doesn't do: it doesn't certify your agent is safe, it isn't a
formal audit, and I haven't yet run it against a real customer's actual
system - only my own test scenario so far. It proves the authorization
mechanism does what it's supposed to when tested.

---

**7/**
If your enterprise security review is asking for proof your kill-switch
works: I'll run your actual scenario through this, twice, and hand you a
plain-English report + the raw evidence. $300, 2-3 business days.

DM @JayWisdom12 on X with the words REVOCATION PROOF to start. $300 flat. Payment instructions are provided after the scenario and delivery scope are confirmed.

— Jay
