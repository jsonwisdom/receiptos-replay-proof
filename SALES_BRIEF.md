# Can This Agent Prove It Stopped?

**A Permission Revocation Proof-of-Exercise Report**

---

**The problem**

Enterprise security reviews now routinely ask AI-agent vendors to demonstrate
a working kill-switch or permission-revocation control - not just describe
one. Most teams can describe intent. Few can hand over a re-runnable,
independently-checkable trace of a real revocation event and its outcome.

**What I test**

I take your agent's actual (or closely representative) permission model -
what it was granted, what it did with that grant, and how the grant was
revoked or expired - and run it through a receipt-based authorization
ledger, twice, in two separate processes. The ledger checks eligibility
against the specific grant that backed the authorization, not a cached flag,
so revocation and expiration are enforced live, not just logged.

**What you receive**

- A 2-4 page plain-English report: what was authorized, what was
  revoked/expired, and what was correctly blocked as a result
- The raw replay output and hashes, so you (or your reviewer) can verify it
  independently rather than take my word for it
- A short note on what the result does and does not prove

**Turnaround**

2-3 business days from receiving your scenario.

**Introductory price**

$300 flat (first engagements; price may rise as demand is validated).

**Evidence provided**

Every claim in the report traces back to an actual test run: which
receipts were accepted or rejected and why, the resulting authorization
state, and matching digests from two independently-executed replays of the
same scenario - not a summary, the actual output.

**Limitations**

This proves the specific authorization mechanism was enforced correctly and
reproducibly for the scenario tested. It does not certify your agent's
overall safety, does not constitute a formal audit or accreditation, and (for
a first engagement) has not yet been run against your exact system - mapping
your real permission model into the test format is manual work done as part
of the engagement.

**Call to action**

Send your scenario - what was granted, what happened, how it was
revoked/expired, what should happen next - and I'll turn it into a report
within 2-3 business days.

DM **@JayWisdom12** on X with the words **REVOCATION PROOF** to start.

$300 flat. Payment instructions are provided after the scenario and delivery scope are confirmed.

— Jay
