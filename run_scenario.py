#!/usr/bin/env python3
"""
Deterministic scenario runner for replay_core.py / acl.py.

Loads a fixed receipt sequence from scenario_receipt.json (relative to
this file), submits it to a ReplayEngine, prints a deterministic summary
of every transition and the resulting digests, evaluates action
eligibility, and then cross-checks the result against a fully independent
ENGINE.replay() of the same receipts (REQUIRED BEHAVIOR #7) - a
mismatch is treated as a hard failure (nonzero exit), not just a warning.

Running this script twice, in two separate clean processes, must print
byte-identical output (same digests, same chain terminal hash) - that is
what "replaying the same receipt set reproduces the same state" means at
the process level, not just within a single Python interpreter.
"""

from __future__ import annotations

import json
import os
import sys

from replay_core import (
    CandidateAction,
    EdgeType,
    Receipt,
    ReceiptKind,
    ReplayEngine,
    evaluate_actions,
)

SCENARIO_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "scenario_receipt.json")

_RECEIPT_FIELDS = (
    "receipt_id", "kind", "claim_id", "edge_type", "weight", "scope", "issuer",
    "required_evidence_slots", "acl_target_role", "acl_grant_id", "acl_valid_until",
)


def _load_receipts(path: str) -> list[Receipt]:
    with open(path, "r", encoding="utf-8") as f:
        raw_list = json.load(f)

    receipts = []
    for raw in raw_list:
        kwargs = {k: raw[k] for k in _RECEIPT_FIELDS if k in raw}
        if "kind" in kwargs:
            kwargs["kind"] = ReceiptKind(kwargs["kind"])
        if "edge_type" in kwargs and kwargs["edge_type"] is not None:
            kwargs["edge_type"] = EdgeType(kwargs["edge_type"])
        receipts.append(Receipt(**kwargs))
    return receipts


def _run_once(receipts: list[Receipt], owner_role: str = "OWNER") -> dict:
    engine = ReplayEngine(owner_role=owner_role)
    transitions = []
    for r in receipts:
        accepted = engine.submit(r)
        rec = engine.log[-1]
        transitions.append({
            "seq": rec.seq,
            "receipt_id": rec.receipt_id,
            "accepted": accepted,
            "reason": rec.reason,
            "this_hash": rec.this_hash,
        })

    actions = [
        CandidateAction(action_id="publish-claim-001", claim_id="claim-001",
                         required_scope="publish", revenue=100.0, cost=10.0, delay=1.0, risk=2.0),
        CandidateAction(action_id="archive-claim-001", claim_id="claim-001",
                         required_scope="archive", revenue=50.0, cost=5.0, delay=0.5, risk=1.0),
        CandidateAction(action_id="read-claim-001", claim_id="claim-001",
                         required_scope="read", revenue=10.0, cost=1.0, delay=0.0, risk=0.0),
    ]
    evaluations = evaluate_actions(engine, actions)

    return {
        "engine": engine,
        "transitions": transitions,
        "evidence_state_digest": engine.evidence_state_digest(),
        "operational_state_digest": engine.operational_state_digest(),
        "audit_state_digest": engine.audit_state_digest(),
        "chain_terminal_hash": engine.chain_terminal_hash(),
        "operational_state_repeat_events": list(engine.operational_state_repeat_events),
        "evaluations": [
            {
                "action_id": ev.action_id,
                "valid_evidence": ev.valid_evidence,
                "authority_receipt": ev.authority_receipt,
                "scope_match": ev.scope_match,
                "grant_active": ev.grant_active,
                "eligible": ev.eligible,
                "J": ev.J,
            }
            for ev in evaluations
        ],
    }


def main() -> int:
    receipts = _load_receipts(SCENARIO_PATH)

    print(f"SCENARIO: loaded {len(receipts)} receipts from {os.path.basename(SCENARIO_PATH)}")
    print()

    primary = _run_once(receipts)

    print("TRANSITIONS:")
    for t in primary["transitions"]:
        print(f"  seq={t['seq']:>2} accepted={str(t['accepted']):5} "
              f"reason={t['reason']:<40} receipt_id={t['receipt_id']} "
              f"this_hash={t['this_hash']}")
    print()

    print("CLAIM STATE (claim-001):")
    claim = primary["engine"].claims.get("claim-001")
    if claim is not None:
        print(f"  {claim.snapshot()}")
    print()

    print("ACTION ELIGIBILITY:")
    for ev in primary["evaluations"]:
        print(f"  {ev}")
    print()

    print("OPERATIONAL_STATE_REPEAT_EVENTS:")
    for ev in primary["operational_state_repeat_events"]:
        print(f"  {ev}")
    print()

    print("DIGESTS:")
    print(f"  evidence_state_digest    = {primary['evidence_state_digest']}")
    print(f"  operational_state_digest = {primary['operational_state_digest']}")
    print(f"  audit_state_digest       = {primary['audit_state_digest']}")
    print(f"  chain_terminal_hash      = {primary['chain_terminal_hash']}")
    print()

    # REQUIRED BEHAVIOR #7 cross-check: an INDEPENDENT engine built via
    # ReplayEngine.replay() on the exact same receipt objects must land on
    # identical digests and chain terminal hash. A mismatch here is a hard
    # failure, not a warning - it would mean replay is not deterministic.
    replayed_engine = primary["engine"].replay(receipts)
    replayed_digests = {
        "evidence_state_digest": replayed_engine.evidence_state_digest(),
        "operational_state_digest": replayed_engine.operational_state_digest(),
        "audit_state_digest": replayed_engine.audit_state_digest(),
        "chain_terminal_hash": replayed_engine.chain_terminal_hash(),
    }
    primary_digests = {
        "evidence_state_digest": primary["evidence_state_digest"],
        "operational_state_digest": primary["operational_state_digest"],
        "audit_state_digest": primary["audit_state_digest"],
        "chain_terminal_hash": primary["chain_terminal_hash"],
    }

    print("REPLAY_CONSISTENCY_CHECK:")
    mismatches = []
    for key in primary_digests:
        match = primary_digests[key] == replayed_digests[key]
        print(f"  {key}: {'MATCH' if match else 'MISMATCH'}")
        if not match:
            mismatches.append(key)

    print()
    if mismatches:
        print(f"RESULT: FAIL - replay produced different digests for: {', '.join(mismatches)}")
        return 1

    print("RESULT: PASS - replay reproduced identical digests and chain terminal hash")
    return 0


if __name__ == "__main__":
    sys.exit(main())
