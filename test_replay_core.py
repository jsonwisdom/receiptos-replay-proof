#!/usr/bin/env python3
"""
Adversarial test suite for replay_core.py / acl.py.

Written to describe the REQUIRED (target) behavior first; some of these
tests are expected to fail against the pre-patch production code. Uses
unittest's assert* methods throughout (never a bare `assert` statement in
this file, verified by test_no_bare_assert_in_test_module), so the suite
itself is immune to python -O stripping checks.

Groups map 1:1 to the eight risk areas under test:
  T1 RejectedAuthoritySideEffects
  T2 TransitionHashCompleteness
  T3 MalformedInputMustNotCrash
  T4 DuplicateReceiptPolicy
  T5 ACLAuditState
  T6 RevocationExpirationPolicy
  T7 DigestSeparation
  T8 NoAssertOnlyInvariants
"""

from __future__ import annotations

import ast
import hashlib
import inspect
import json
import math
import unittest

import acl as acl_module
import replay_core
from replay_core import (
    ActionEvaluation,
    CandidateAction,
    EdgeType,
    InvariantViolation,
    Receipt,
    ReceiptKind,
    ReplayEngine,
    evaluate_actions,
)


# ---------------------------------------------------------------------------
# T1: Rejected AUTHORITY receipts must not create claims or mutate state,
# but ledger + ACL audit state must still advance, and that advance must
# be cryptographically bound into the resulting transition hash.
# ---------------------------------------------------------------------------

class T1_RejectedAuthoritySideEffects(unittest.TestCase):
    def test_denied_authority_no_claim_no_state_mutation(self):
        engine = ReplayEngine(owner_role="OWNER")
        ev_before = engine.evidence_state_digest()
        edges_before = list(engine.edges)
        acl_snapshot_before = engine.acl.snapshot()
        ledger_len_before = len(engine.log)
        audit_len_before = len(engine.acl.audit_log)

        r = Receipt(receipt_id="auth1", kind=ReceiptKind.AUTHORITY,
                    claim_id="c1", scope="trade", issuer="alice")
        accepted = engine.submit(r)

        self.assertFalse(accepted)
        self.assertNotIn("c1", engine.claims, "denied AUTHORITY must not create a claim")
        self.assertEqual(engine.evidence_state_digest(), ev_before)
        self.assertEqual(engine.edges, edges_before)
        self.assertEqual(engine.acl.snapshot(), acl_snapshot_before)

        # ledger must still advance
        self.assertEqual(len(engine.log), ledger_len_before + 1)
        # ACL audit log (denied CHECK) must still advance
        self.assertGreater(len(engine.acl.audit_log), audit_len_before)

    def test_denied_authority_audit_growth_is_bound_into_transition_hash(self):
        engine = ReplayEngine(owner_role="OWNER")
        r = Receipt(receipt_id="auth1", kind=ReceiptKind.AUTHORITY,
                    claim_id="c1", scope="trade", issuer="alice")
        engine.submit(r)

        rec = engine.log[-1]
        actual_audit_hash = engine._acl_audit_log_hash()
        self.assertEqual(
            rec.acl_audit_hash_after, actual_audit_hash,
            "the resulting ACL-audit digest must be bound into the transition record",
        )

        # tamper-evidence: an audit log that had NOT grown would hash
        # differently, proving this field is sensitive to the CHECK_DENIED
        # entry that was appended during processing of this rejected receipt.
        empty_audit_hash = hashlib.sha256(
            json.dumps([], sort_keys=True, default=str).encode("utf-8")
        ).hexdigest()
        self.assertNotEqual(rec.acl_audit_hash_after, empty_audit_hash)


# ---------------------------------------------------------------------------
# T2: every transition hash must commit to: full canonical receipt payload,
# accepted/reason, prev_hash, resulting operational-state digest, resulting
# ACL-audit digest, and (via hash chaining) a chain terminal commitment.
# ---------------------------------------------------------------------------

class T2_TransitionHashCompleteness(unittest.TestCase):
    def _manual_payload(self, rec):
        return {
            "seq": rec.seq,
            "receipt_id": rec.receipt_id,
            "accepted": rec.accepted,
            "reason": rec.reason,
            "claim_id": rec.claim_id,
            "state_after": rec.state_after,
            "prev_hash": rec.prev_hash,
            "receipt_payload": rec.receipt_payload,
            "operational_state_hash_after": rec.operational_state_hash_after,
            "acl_audit_hash_after": rec.acl_audit_hash_after,
        }

    def test_hash_matches_manual_recomputation(self):
        engine = ReplayEngine(owner_role="OWNER")
        engine.submit(Receipt(receipt_id="e1", kind=ReceiptKind.EVIDENCE, claim_id="c1",
                               edge_type=EdgeType.SUPPORTS, weight=2.0, issuer="bob"))
        rec = engine.log[-1]
        payload = self._manual_payload(rec)
        recomputed = hashlib.sha256(json.dumps(payload, sort_keys=True).encode("utf-8")).hexdigest()
        self.assertEqual(recomputed, rec.this_hash)

    def test_hash_sensitive_to_every_committed_field(self):
        engine = ReplayEngine(owner_role="OWNER")
        engine.submit(Receipt(receipt_id="g1", kind=ReceiptKind.ACL_GRANT, claim_id="",
                               acl_target_role="trader", scope="trade",
                               acl_grant_id="G1", issuer="OWNER"))
        engine.submit(Receipt(receipt_id="e1", kind=ReceiptKind.EVIDENCE, claim_id="c1",
                               edge_type=EdgeType.SUPPORTS, weight=3.0, issuer="bob"))
        rec = engine.log[-1]
        base_payload = self._manual_payload(rec)

        mutations = {
            "receipt_payload": {**base_payload["receipt_payload"], "weight": 999.0},
            "accepted": not base_payload["accepted"],
            "reason": str(base_payload["reason"]) + "_TAMPERED",
            "prev_hash": "f" * 64,
            "operational_state_hash_after": "0" * 64,
            "acl_audit_hash_after": "0" * 64,
            "state_after": {**(base_payload["state_after"] or {}), "S_c": 999.0},
        }
        for field_name, mutated_value in mutations.items():
            mutated = dict(base_payload)
            mutated[field_name] = mutated_value
            mutated_hash = hashlib.sha256(
                json.dumps(mutated, sort_keys=True).encode("utf-8")
            ).hexdigest()
            self.assertNotEqual(
                mutated_hash, rec.this_hash,
                f"transition hash is not sensitive to field {field_name!r}",
            )

    def test_chain_terminal_commitment(self):
        engine = ReplayEngine(owner_role="OWNER")
        engine.submit(Receipt(receipt_id="e1", kind=ReceiptKind.EVIDENCE, claim_id="c1",
                               edge_type=EdgeType.SUPPORTS, weight=1.0, issuer="bob"))
        engine.submit(Receipt(receipt_id="e2", kind=ReceiptKind.EVIDENCE, claim_id="c1",
                               edge_type=EdgeType.CONTRADICTS, weight=1.0, issuer="carol"))
        engine.submit(Receipt(receipt_id="e3", kind=ReceiptKind.EVIDENCE, claim_id="c2",
                               edge_type=EdgeType.SUPPORTS, weight=1.0, issuer="dave"))

        self.assertEqual(engine.log[0].prev_hash, ReplayEngine.GENESIS_HASH)
        self.assertEqual(engine.log[1].prev_hash, engine.log[0].this_hash)
        self.assertEqual(engine.log[2].prev_hash, engine.log[1].this_hash)
        self.assertEqual(engine.chain_terminal_hash(), engine.log[-1].this_hash)


# ---------------------------------------------------------------------------
# T3: malformed input must be deterministically rejected and recorded,
# never raise an uncontrolled exception.
# ---------------------------------------------------------------------------

class T3_MalformedInputMustNotCrash(unittest.TestCase):
    def _assert_rejected_and_recorded(self, engine, receipt):
        ledger_before = len(engine.log)
        accepted = engine.submit(receipt)  # must not raise
        self.assertFalse(accepted)
        self.assertEqual(len(engine.log), ledger_before + 1, "rejection must still be recorded")

    def test_receipt_id_none(self):
        engine = ReplayEngine()
        r = Receipt(receipt_id=None, kind=ReceiptKind.EVIDENCE, claim_id="c1",
                    edge_type=EdgeType.SUPPORTS, issuer="x")
        self._assert_rejected_and_recorded(engine, r)

    def test_receipt_id_list(self):
        engine = ReplayEngine()
        r = Receipt(receipt_id=[1, 2, 3], kind=ReceiptKind.EVIDENCE, claim_id="c1",
                    edge_type=EdgeType.SUPPORTS, issuer="x")
        self._assert_rejected_and_recorded(engine, r)

    def test_receipt_id_dict(self):
        engine = ReplayEngine()
        r = Receipt(receipt_id={"a": 1}, kind=ReceiptKind.EVIDENCE, claim_id="c1",
                    edge_type=EdgeType.SUPPORTS, issuer="x")
        self._assert_rejected_and_recorded(engine, r)

    def test_receipt_id_empty_string(self):
        engine = ReplayEngine()
        r = Receipt(receipt_id="", kind=ReceiptKind.EVIDENCE, claim_id="c1",
                    edge_type=EdgeType.SUPPORTS, issuer="x")
        self._assert_rejected_and_recorded(engine, r)

    def test_claim_id_list_on_evidence(self):
        # a malformed claim_id must not crash the rejection-logging path
        # either (state_after lookup does `claim_id in self.claims`,
        # which raises for an unhashable claim_id if not guarded)
        engine = ReplayEngine()
        r = Receipt(receipt_id="cid_bad", kind=ReceiptKind.EVIDENCE, claim_id=[1, 2],
                    edge_type=EdgeType.SUPPORTS, issuer="x")
        self._assert_rejected_and_recorded(engine, r)

    def test_unknown_kind(self):
        engine = ReplayEngine()
        r = Receipt(receipt_id="k1", kind="NOT_A_REAL_KIND", claim_id="c1", issuer="x")
        self._assert_rejected_and_recorded(engine, r)

    def test_unknown_edge_type_on_evidence(self):
        engine = ReplayEngine()
        r = Receipt(receipt_id="e_bad", kind=ReceiptKind.EVIDENCE, claim_id="c1",
                    edge_type="NOT_A_REAL_EDGE_TYPE", issuer="x")
        self._assert_rejected_and_recorded(engine, r)

    def test_non_json_serializable_scope_on_evidence(self):
        engine = ReplayEngine()
        r = Receipt(receipt_id="s_bad", kind=ReceiptKind.EVIDENCE, claim_id="c1",
                    edge_type=EdgeType.SUPPORTS, issuer="x", scope=object())
        self._assert_rejected_and_recorded(engine, r)

    def test_non_json_serializable_acl_fields_on_non_acl_kind(self):
        engine = ReplayEngine()
        r = Receipt(receipt_id="af_bad", kind=ReceiptKind.EVIDENCE, claim_id="c1",
                    edge_type=EdgeType.SUPPORTS, issuer="x", acl_target_role=object())
        self._assert_rejected_and_recorded(engine, r)

    def test_non_json_serializable_edge_type_on_non_evidence(self):
        engine = ReplayEngine()
        r = Receipt(receipt_id="et_bad", kind=ReceiptKind.AUTHORITY, claim_id="c1",
                    scope="x", issuer="x", edge_type=object())
        self._assert_rejected_and_recorded(engine, r)

    def test_weight_infinity(self):
        engine = ReplayEngine()
        r = Receipt(receipt_id="w1", kind=ReceiptKind.EVIDENCE, claim_id="c1",
                    edge_type=EdgeType.SUPPORTS, weight=math.inf, issuer="x")
        self._assert_rejected_and_recorded(engine, r)

    def test_weight_negative_infinity(self):
        engine = ReplayEngine()
        r = Receipt(receipt_id="w2", kind=ReceiptKind.EVIDENCE, claim_id="c1",
                    edge_type=EdgeType.SUPPORTS, weight=-math.inf, issuer="x")
        self._assert_rejected_and_recorded(engine, r)

    def test_weight_nan(self):
        engine = ReplayEngine()
        r = Receipt(receipt_id="w3", kind=ReceiptKind.EVIDENCE, claim_id="c1",
                    edge_type=EdgeType.SUPPORTS, weight=math.nan, issuer="x")
        self._assert_rejected_and_recorded(engine, r)

    def test_weight_bool_true(self):
        engine = ReplayEngine()
        r = Receipt(receipt_id="w4", kind=ReceiptKind.EVIDENCE, claim_id="c1",
                    edge_type=EdgeType.SUPPORTS, weight=True, issuer="x")
        self._assert_rejected_and_recorded(engine, r)

    def test_weight_bool_false(self):
        engine = ReplayEngine()
        r = Receipt(receipt_id="w5", kind=ReceiptKind.EVIDENCE, claim_id="c1",
                    edge_type=EdgeType.SUPPORTS, weight=False, issuer="x")
        self._assert_rejected_and_recorded(engine, r)

    def test_weight_string(self):
        engine = ReplayEngine()
        r = Receipt(receipt_id="w6", kind=ReceiptKind.EVIDENCE, claim_id="c1",
                    edge_type=EdgeType.SUPPORTS, weight="5", issuer="x")
        self._assert_rejected_and_recorded(engine, r)

    def test_weight_negative(self):
        engine = ReplayEngine()
        r = Receipt(receipt_id="w7", kind=ReceiptKind.EVIDENCE, claim_id="c1",
                    edge_type=EdgeType.SUPPORTS, weight=-1.0, issuer="x")
        self._assert_rejected_and_recorded(engine, r)


# ---------------------------------------------------------------------------
# T4: duplicate receipt_id policy.
# ---------------------------------------------------------------------------

class T4_DuplicateReceiptPolicy(unittest.TestCase):
    def test_duplicate_after_acceptance_is_rejected_and_no_new_claim(self):
        engine = ReplayEngine()
        r1 = Receipt(receipt_id="d1", kind=ReceiptKind.EVIDENCE, claim_id="c1",
                     edge_type=EdgeType.SUPPORTS, issuer="x")
        self.assertTrue(engine.submit(r1))

        r_dup = Receipt(receipt_id="d1", kind=ReceiptKind.EVIDENCE, claim_id="c2",
                        edge_type=EdgeType.CONTRADICTS, issuer="y")
        self.assertFalse(engine.submit(r_dup))
        self.assertEqual(engine.log[-1].reason, "DUPLICATE_RECEIPT_ID")
        self.assertNotIn("c2", engine.claims)

    def test_duplicate_after_rejection_is_still_rejected(self):
        engine = ReplayEngine(owner_role="OWNER")
        # denied AUTHORITY (no matching grant) still consumes the receipt_id
        r1 = Receipt(receipt_id="d2", kind=ReceiptKind.AUTHORITY, claim_id="c1",
                     scope="x", issuer="nobody")
        self.assertFalse(engine.submit(r1))

        r_again = Receipt(receipt_id="d2", kind=ReceiptKind.EVIDENCE, claim_id="c9",
                          edge_type=EdgeType.SUPPORTS, issuer="z")
        self.assertFalse(engine.submit(r_again))
        self.assertEqual(engine.log[-1].reason, "DUPLICATE_RECEIPT_ID")
        self.assertNotIn("c9", engine.claims)

    def test_receipt_id_must_be_nonempty_string(self):
        engine = ReplayEngine()
        for bad_id in (None, "", [], {}):
            r = Receipt(receipt_id=bad_id, kind=ReceiptKind.EVIDENCE, claim_id="c1",
                        edge_type=EdgeType.SUPPORTS, issuer="x")
            self.assertFalse(engine.submit(r))
            self.assertEqual(engine.log[-1].reason, "INVALID_RECEIPT")


# ---------------------------------------------------------------------------
# T5: ACL audit state - rejections still mutate audit_log, never grants
# snapshot, and the mutation is bound into the resulting transition hash.
# ---------------------------------------------------------------------------

class T5_ACLAuditState(unittest.TestCase):
    def test_check_denied_mutates_audit_not_grants(self):
        engine = ReplayEngine(owner_role="OWNER")
        snap_before = engine.acl.snapshot()
        audit_before = engine._acl_audit_log_hash()

        engine.submit(Receipt(receipt_id="a1", kind=ReceiptKind.AUTHORITY,
                               claim_id="c1", scope="x", issuer="nobody"))

        self.assertEqual(engine.acl.snapshot(), snap_before)
        audit_after = engine._acl_audit_log_hash()
        self.assertNotEqual(audit_after, audit_before)
        self.assertEqual(engine.log[-1].acl_audit_hash_after, audit_after)

    def test_failed_grant_mutates_audit_not_grants(self):
        engine = ReplayEngine(owner_role="OWNER")
        audit_before = engine._acl_audit_log_hash()

        engine.submit(Receipt(receipt_id="g1", kind=ReceiptKind.ACL_GRANT, claim_id="",
                               acl_target_role="trader", scope="trade",
                               acl_grant_id="G1", issuer="NOT_OWNER"))

        self.assertEqual(engine.acl.snapshot(), [])
        audit_after = engine._acl_audit_log_hash()
        self.assertNotEqual(audit_before, audit_after)
        self.assertEqual(engine.log[-1].acl_audit_hash_after, audit_after)

    def test_failed_revoke_mutates_audit_not_grants(self):
        engine = ReplayEngine(owner_role="OWNER")
        self.assertTrue(engine.submit(Receipt(
            receipt_id="g2", kind=ReceiptKind.ACL_GRANT, claim_id="", acl_target_role="trader",
            scope="trade", acl_grant_id="G2", issuer="OWNER")))

        snap_before = engine.acl.snapshot()
        audit_before = engine._acl_audit_log_hash()

        self.assertFalse(engine.submit(Receipt(
            receipt_id="rv1", kind=ReceiptKind.ACL_REVOKE, claim_id="", acl_grant_id="G2",
            issuer="NOT_OWNER")))

        self.assertEqual(engine.acl.snapshot(), snap_before)
        audit_after = engine._acl_audit_log_hash()
        self.assertNotEqual(audit_before, audit_after)
        self.assertEqual(engine.log[-1].acl_audit_hash_after, audit_after)


# ---------------------------------------------------------------------------
# T6: fail-closed action eligibility - requires a CURRENTLY ACTIVE backing
# ACL grant, not merely a historical AUTHORITY receipt.
# ---------------------------------------------------------------------------

class T6_RevocationExpirationPolicy(unittest.TestCase):
    def _base_engine_with_authority(self, valid_until=None):
        engine = ReplayEngine(owner_role="OWNER")
        self.assertTrue(engine.submit(Receipt(
            receipt_id="g1", kind=ReceiptKind.ACL_GRANT, claim_id="", acl_target_role="trader",
            scope="trade", acl_grant_id="G1", issuer="OWNER", acl_valid_until=valid_until)))
        self.assertTrue(engine.submit(Receipt(
            receipt_id="e1", kind=ReceiptKind.EVIDENCE, claim_id="c1",
            edge_type=EdgeType.SUPPORTS, weight=5.0, issuer="bob")))
        self.assertTrue(engine.submit(Receipt(
            receipt_id="a1", kind=ReceiptKind.AUTHORITY, claim_id="c1",
            scope="trade", issuer="trader")))
        return engine

    def test_active_grant_allows_eligibility(self):
        engine = self._base_engine_with_authority()
        action = CandidateAction(action_id="act1", claim_id="c1", required_scope="trade",
                                  revenue=10, cost=1, delay=0, risk=0)
        [ev] = evaluate_actions(engine, [action])
        self.assertTrue(ev.grant_active)
        self.assertTrue(ev.eligible)

    def test_revoked_grant_blocks_eligibility_despite_historical_authority(self):
        engine = self._base_engine_with_authority()
        self.assertTrue(engine.submit(Receipt(
            receipt_id="rv1", kind=ReceiptKind.ACL_REVOKE, claim_id="", acl_grant_id="G1",
            issuer="OWNER")))

        action = CandidateAction(action_id="act1", claim_id="c1", required_scope="trade",
                                  revenue=10, cost=1, delay=0, risk=0)
        [ev] = evaluate_actions(engine, [action])

        # historical marker still true - the AUTHORITY receipt really was accepted once
        self.assertTrue(ev.authority_receipt)
        self.assertTrue(ev.scope_match)
        # but current eligibility must be fail-closed
        self.assertFalse(ev.grant_active)
        self.assertFalse(ev.eligible)

    def test_expired_grant_blocks_eligibility(self):
        # G1 issued at logical_time 0, valid_until=2
        engine = self._base_engine_with_authority(valid_until=2)
        # push the ledger forward past the expiry point
        engine.submit(Receipt(receipt_id="e2", kind=ReceiptKind.EVIDENCE, claim_id="c1",
                               edge_type=EdgeType.SUPPORTS, weight=1.0, issuer="bob"))
        engine.submit(Receipt(receipt_id="e3", kind=ReceiptKind.EVIDENCE, claim_id="c1",
                               edge_type=EdgeType.SUPPORTS, weight=1.0, issuer="bob"))

        action = CandidateAction(action_id="act1", claim_id="c1", required_scope="trade",
                                  revenue=10, cost=1, delay=0, risk=0)
        [ev] = evaluate_actions(engine, [action])
        self.assertFalse(ev.grant_active)
        self.assertFalse(ev.eligible)

    def test_unrelated_grant_does_not_satisfy_eligibility(self):
        engine = ReplayEngine(owner_role="OWNER")
        # grant exists, but for a DIFFERENT scope
        engine.submit(Receipt(receipt_id="g1", kind=ReceiptKind.ACL_GRANT, claim_id="",
                               acl_target_role="trader", scope="withdraw",
                               acl_grant_id="G1", issuer="OWNER"))
        engine.submit(Receipt(receipt_id="e1", kind=ReceiptKind.EVIDENCE, claim_id="c1",
                               edge_type=EdgeType.SUPPORTS, weight=5.0, issuer="bob"))
        # AUTHORITY for "trade" must fail - no grant for that scope
        accepted = engine.submit(Receipt(receipt_id="a1", kind=ReceiptKind.AUTHORITY,
                                          claim_id="c1", scope="trade", issuer="trader"))
        self.assertFalse(accepted)

        action = CandidateAction(action_id="act1", claim_id="c1", required_scope="trade",
                                  revenue=10, cost=1, delay=0, risk=0)
        [ev] = evaluate_actions(engine, [action])
        self.assertFalse(ev.authority_receipt)
        self.assertFalse(ev.eligible)

    def test_new_unrelated_grant_does_not_retroactively_reauthorize(self):
        engine = self._base_engine_with_authority()
        engine.submit(Receipt(receipt_id="rv1", kind=ReceiptKind.ACL_REVOKE, claim_id="",
                               acl_grant_id="G1", issuer="OWNER"))
        # a fresh grant for the SAME role+scope, but never bound via a new
        # AUTHORITY receipt to c1
        engine.submit(Receipt(receipt_id="g2", kind=ReceiptKind.ACL_GRANT, claim_id="",
                               acl_target_role="trader", scope="trade",
                               acl_grant_id="G2", issuer="OWNER"))

        action = CandidateAction(action_id="act1", claim_id="c1", required_scope="trade",
                                  revenue=10, cost=1, delay=0, risk=0)
        [ev] = evaluate_actions(engine, [action])
        self.assertFalse(ev.grant_active)
        self.assertFalse(ev.eligible)


# ---------------------------------------------------------------------------
# T7: digest separation, with genesis operational state seeded so the
# first rejected (operationally-inert) receipt is recognized as a repeat.
# ---------------------------------------------------------------------------

class T7_DigestSeparation(unittest.TestCase):
    def test_genesis_operational_repeat_detected_on_first_rejected_receipt(self):
        engine = ReplayEngine(owner_role="OWNER")
        genesis_hash = engine._operational_state_hash()

        r = Receipt(receipt_id="bad1", kind=ReceiptKind.AUTHORITY,
                    claim_id="c1", scope="x", issuer="nobody")
        self.assertFalse(engine.submit(r))
        self.assertEqual(engine._operational_state_hash(), genesis_hash)

        self.assertEqual(len(engine.operational_state_repeat_events), 1)
        event = engine.operational_state_repeat_events[0]
        self.assertEqual(event["seq"], 0)
        self.assertEqual(event["repeats_seq"], -1)

    def test_digests_are_independent(self):
        engine = ReplayEngine(owner_role="OWNER")
        engine.submit(Receipt(receipt_id="g1", kind=ReceiptKind.ACL_GRANT, claim_id="",
                               acl_target_role="trader", scope="trade",
                               acl_grant_id="G1", issuer="OWNER"))
        ev1 = engine.evidence_state_digest()
        op1 = engine.operational_state_digest()
        au1 = engine.audit_state_digest()

        engine.submit(Receipt(receipt_id="rv1", kind=ReceiptKind.ACL_REVOKE, claim_id="",
                               acl_grant_id="G1", issuer="OWNER"))
        ev2 = engine.evidence_state_digest()
        op2 = engine.operational_state_digest()
        au2 = engine.audit_state_digest()

        self.assertEqual(ev1, ev2, "ACL-only activity must not move the evidence digest")
        self.assertNotEqual(op1, op2, "operational digest must reflect ACL grant changes")
        self.assertNotEqual(au1, au2, "audit digest must advance monotonically")

        op3 = engine.operational_state_digest()
        au3 = engine.audit_state_digest()
        engine.submit(Receipt(receipt_id="bad2", kind=ReceiptKind.AUTHORITY,
                               claim_id="c9", scope="nope", issuer="nobody"))
        self.assertEqual(engine.operational_state_digest(), op3,
                          "a denied receipt must not move the operational digest")
        self.assertNotEqual(engine.audit_state_digest(), au3,
                             "a denied receipt must still move the audit digest")


# ---------------------------------------------------------------------------
# T8: no critical invariant may depend only on Python `assert`.
# ---------------------------------------------------------------------------

class T8_NoAssertOnlyInvariants(unittest.TestCase):
    def test_invariant_guard_fires_via_real_exception_not_assert(self):
        engine = ReplayEngine(owner_role="OWNER")
        orig_hash_fn = engine._evidence_state_hash
        call_count = {"n": 0}

        def poisoned():
            call_count["n"] += 1
            if call_count["n"] == 2:
                return "POISONED_TO_SIMULATE_A_VIOLATION"
            return orig_hash_fn()

        engine._evidence_state_hash = poisoned
        bad = Receipt(receipt_id="poison1", kind=ReceiptKind.EVIDENCE, claim_id="c1",
                      edge_type=EdgeType.SUPPORTS, weight=-1.0, issuer="x")
        with self.assertRaises(InvariantViolation):
            engine.submit(bad)

    def test_no_bare_assert_statements_in_replay_core(self):
        src = inspect.getsource(replay_core)
        tree = ast.parse(src)
        assert_nodes = [n for n in ast.walk(tree) if isinstance(n, ast.Assert)]
        self.assertEqual(len(assert_nodes), 0,
                          "replay_core.py must not use bare `assert` for control flow")

    def test_no_bare_assert_statements_in_acl(self):
        src = inspect.getsource(acl_module)
        tree = ast.parse(src)
        assert_nodes = [n for n in ast.walk(tree) if isinstance(n, ast.Assert)]
        self.assertEqual(len(assert_nodes), 0,
                          "acl.py must not use bare `assert` for control flow")


if __name__ == "__main__":
    unittest.main(verbosity=2)
