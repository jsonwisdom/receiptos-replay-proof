# Farcaster launch cast (single long cast, adapted from - not copied from - the X thread)

Been building a small thing for builders shipping AI agents: an
authorization ledger where permission checks are tied to the actual grant
record, not a cached flag - so revoking or expiring a grant provably blocks
the next action, not just logs it.

Not a framework, not a platform. One Python module, 38 adversarial tests,
zero network calls, runs offline. Clone it and run it yourself:

```
python test_replay_core.py     # 38 tests
python run_scenario.py         # revoke/expire scenario, replayed twice
```

Two separate processes, same scenario, identical digests both times. That's
the part worth checking yourself rather than trusting me on - the repo's
the proof, not the post.

Worth being direct about the limits: this proves the authorization
mechanism enforced the scenario correctly and reproducibly. It doesn't
certify your agent is safe, isn't a formal audit, and hasn't been run yet
against a real customer's actual system - only my own test scenario so far.

Where this is going: I want the final version of this proof artifact
timestamped and signed under my own onchain identity once it's stable and
someone's actually looked at it - not yet, nothing's anchored right now,
this is just the working code and the claim.

If you're building agents and your enterprise customers are starting to ask
"can you prove the kill switch actually works" - that's exactly what this
tests. Happy to run your scenario for $300, 2-3 business day turnaround,
real plain-English report + the raw replay output.

DM @JayWisdom12 on X with the words REVOCATION PROOF to start. $300 flat. Payment instructions are provided after the scenario and delivery scope are confirmed.

— Jay
