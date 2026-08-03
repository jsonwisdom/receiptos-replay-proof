#!/usr/bin/env python3
"""
RePlay Core V0 — Receipt-Backed Claim Graph

Status: SYNTHETIC_REFERENCE_IMPLEMENTATION (per spec discussion)
CANONICAL_MODEL = RECEIPT-BACKED GRAPH
GRID = OPTIONAL VIEW (not load-bearing)
PHYSICS LANGUAGE = NONE (dropped per spec revision)

This implements exactly the spec as given, with EXPLICIT, FLAGGED
assumptions filled in for the items the spec left open. Every
assumption is marked ASSUMPTION_V0 so it can be challenged/replaced
without hunting through code.

SPEC MAPPING
  CLAIMS      = nodes                         -> Claim class
  RECEIPTS    = evidence objects               -> Receipt class
  EDGES       = SUPPORTS | CONTRADICTS | DEPENDS_ON -> Edge class
  AUTHORITY   = separate explicit grants        -> Receipt(kind=AUTHORITY), gated by acl.py
  STATE       = deterministic result of replaying receipts -> Engine.replay()

  X_c(t) = (S_c, K_c, U_c, A_c) -> ClaimState dataclass

Required behaviors (spec, verbatim numbering):
  1. No receipt -> no evidentiary state change [tested in test suite, T1]
  2. Invalid receipt -> rejected and recorded [T2]
  3. Contradictions remain visible [T3]
  4. Missing evidence remains unresolved [T4]
  5. Authority never emerges from confidence [T5]
  6. Every transition produces a hash-linked receipt [T6]
  7. Replaying the same receipt set reproduces same state [T7]
  8. Exact repeated SYSTEM state is detected and flagged (not called a
     helix); a receipt that leaves evidence unchanged while the
     ledger/graph still advance is a DISTINCT, WEAKER signal
     (NO_EVIDENCE_DELTA), not a full state repeat. [T8]
"""

from __future__ import annotations

import hashlib
import json
import math
from dataclasses import dataclass, field
from enum import Enum
from typing import Optional

from acl import ACL, ACLDecision


# ---------------------------------------------------------------------------
# Core enums / spec primitives
# ---------------------------------------------------------------------------

class EdgeType(str, Enum):
    SUPPORTS = "SUPPORTS"
    CONTRADICTS = "CONTRADICTS"
    DEPENDS_ON = "DEPENDS_ON"


class ReceiptKind(str, Enum):
    EVIDENCE = "EVIDENCE"        # affects S_c / K_c
    AUTHORITY = "AUTHORITY"      # affects A_c only, never evidence
    ACL_GRANT = "ACL_GRANT"      # issues a role->scope grant (owner only)
    ACL_REVOKE = "ACL_REVOKE"    # revokes an existing grant (owner only)


class InvariantViolation(RuntimeError):
    """Raised when a critical engine invariant is violated. Deliberately
    a real exception rather than a bare `assert`, so the check cannot be
    disabled by running Python with -O / PYTHONOPTIMIZE."""


# ---------------------------------------------------------------------------
# Claim state: X_c(t) = (S_c, K_c, U_c, A_c)
# ---------------------------------------------------------------------------

@dataclass
class ClaimState:
    claim_id: str
    S_c: float = 0.0   # verified supporting weight
    K_c: float = 0.0   # verified contradicting weight
    U_c: float = 1.0   # unresolved/missing evidence
    # ASSUMPTION_V0: starts at 1.0 (fully unresolved),
    # since spec does not define initial U_c.
    A_c: bool = False  # authority status - True iff authorized_scopes is non-empty
    authorized_scopes: set = field(default_factory=set)
    # Structural source of truth for "which scopes has authority been
    # granted for on this claim." evaluate_actions() reads THIS, not a
    # caller-supplied dict, closing the scope-injection gap (finding #3).
    # HISTORICAL marker only - stays set even after the backing ACL grant
    # is revoked or expires. Action eligibility must NOT rely on this
    # alone; see authorization_backing below.

    authorization_backing: dict = field(default_factory=dict)
    # scope -> {"grant_id": ..., "role": ...}: the SPECIFIC ACL grant that
    # backed the AUTHORITY receipt which set this scope. This is what
    # action eligibility actually checks (live, via ACL.is_active()),
    # making authorization fail-closed on revocation/expiry instead of
    # trusting the historical authorized_scopes marker forever.

    required_evidence_slots: int = 0
    # ASSUMPTION_V0: f(required evidence still absent) is implemented as
    # U_c = max(0, remaining_slots) / max(1, required_evidence_slots)
    # i.e. fraction of declared required-evidence slots still unfilled.
    # If a claim declares zero required slots, U_c is defined by presence
    # of ANY evidence at all.
    filled_evidence_slots: int = 0

    def snapshot(self) -> dict:
        return {
            "claim_id": self.claim_id,
            "S_c": round(self.S_c, 10),
            "K_c": round(self.K_c, 10),
            "U_c": round(self.U_c, 10),
            "A_c": self.A_c,
            "authorized_scopes": sorted(self.authorized_scopes),
            "authorization_backing": dict(self.authorization_backing),
        }


# ---------------------------------------------------------------------------
# Receipts
# ---------------------------------------------------------------------------

def _json_safe(value):
    """Coerce a value into something json.dumps() can always handle.
    JSON-native scalars/containers pass through unchanged; anything else
    (a stray object(), a custom class instance, etc.) becomes a
    deterministic type-name marker rather than being passed through raw
    (which would crash json.dumps) or str()'d (which for objects without
    a meaningful __str__ embeds a non-deterministic memory address)."""
    if value is None or isinstance(value, (str, int, float, bool)):
        return value
    if isinstance(value, (list, tuple)):
        return [_json_safe(v) for v in value]
    if isinstance(value, dict):
        return {str(k): _json_safe(v) for k, v in value.items()}
    if isinstance(value, Enum):
        return value.value
    return f"<non_serializable:{type(value).__name__}>"


@dataclass
class Receipt:
    receipt_id: str
    kind: ReceiptKind
    claim_id: str
    edge_type: Optional[EdgeType] = None  # required for EVIDENCE receipts
    weight: float = 1.0  # w_r
    # ASSUMPTION_V0: default receipt weight w_r = 1.0 when not specified
    # by caller. Spec defines w_r as summed but never fixes its scale.
    scope: Optional[str] = None  # required for AUTHORITY receipts
    # ASSUMPTION_V0: "scope" is a free-text tag (e.g. an action name or
    # claim namespace) that SCOPE_MATCH is checked against later.
    issuer: str = "unknown"
    required_evidence_slots: Optional[int] = None
    # If set on an EVIDENCE receipt targeting a NEW claim, declares how
    # many independent evidence items are required before U_c can reach 0.
    acl_target_role: Optional[str] = None  # required for ACL_GRANT: the role being granted
    acl_grant_id: Optional[str] = None     # required for ACL_GRANT and ACL_REVOKE
    acl_valid_until: Optional[int] = None  # optional expiry, logical time (ledger seq), for ACL_GRANT

    def is_structurally_valid(self) -> bool:
        """
        REQUIRED BEHAVIOR #2: Invalid receipt -> rejected and recorded.
        ASSUMPTION_V0: a receipt is INVALID if any of:
          - receipt_id is not a nonempty string (universal - a receipt_id
            of the wrong type must never reach a set-membership check,
            which would raise TypeError for unhashable types like list/dict)
          - kind is not a ReceiptKind member
          - claim_id is empty (except for ACL_GRANT/ACL_REVOKE, which are
            not claim-scoped)
          - weight is not a finite, non-negative real number (rejects
            negative, NaN, +inf, -inf, and non-numeric types)
          - scope, edge_type, acl_target_role, acl_grant_id, or
            acl_valid_until are present with the WRONG TYPE, regardless of
            kind (universal type checks - a value of the wrong type in any
            of these fields would otherwise reach json.dumps() during
            transition-hash computation and raise an uncontrolled
            TypeError, since canonical_payload() includes every field
            unconditionally)
          - it's an EVIDENCE receipt with edge_type not an EdgeType member
          - it's an AUTHORITY receipt with empty/missing scope
          - it's an ACL_GRANT receipt missing acl_target_role, scope, or
            acl_grant_id, any of which are empty, OR acl_valid_until is
            present but not a non-negative int
          - it's an ACL_REVOKE receipt missing acl_grant_id
          - issuer is empty
          - required_evidence_slots is present but not a non-negative int
        Duplicate receipt_id detection is NOT part of structural validity
        (a Receipt object can't know about prior receipts) - it is checked
        at the engine level in submit(), see DUPLICATE_RECEIPT_ID.
        This is the full and only validity check in v0. Anything else
        (e.g. cryptographic signature checks on the receipt itself) is
        out of scope for v0 and NOT implemented.
        """
        if not isinstance(self.receipt_id, str) or not self.receipt_id:
            return False
        if not isinstance(self.kind, ReceiptKind):
            return False
        if self.kind not in (ReceiptKind.ACL_GRANT, ReceiptKind.ACL_REVOKE):
            if not isinstance(self.claim_id, str) or not self.claim_id:
                return False
        if not isinstance(self.issuer, str) or not self.issuer:
            return False
        if not isinstance(self.weight, (int, float)) or isinstance(self.weight, bool):
            return False
        if not math.isfinite(self.weight) or self.weight < 0:
            return False
        if self.required_evidence_slots is not None:
            if not isinstance(self.required_evidence_slots, int) or isinstance(self.required_evidence_slots, bool):
                return False
            if self.required_evidence_slots < 0:
                return False
        # Universal type checks: these fields are always included in
        # canonical_payload() regardless of kind, so a wrong-typed value
        # must be rejected here rather than crashing json.dumps() later.
        if self.scope is not None and not isinstance(self.scope, str):
            return False
        if self.edge_type is not None and not isinstance(self.edge_type, EdgeType):
            return False
        if self.acl_target_role is not None and not isinstance(self.acl_target_role, str):
            return False
        if self.acl_grant_id is not None and not isinstance(self.acl_grant_id, str):
            return False
        if self.acl_valid_until is not None:
            if not isinstance(self.acl_valid_until, int) or isinstance(self.acl_valid_until, bool):
                return False
            if self.acl_valid_until < 0:
                return False
        if self.kind == ReceiptKind.EVIDENCE and not isinstance(self.edge_type, EdgeType):
            return False
        if self.kind == ReceiptKind.AUTHORITY and (not isinstance(self.scope, str) or not self.scope):
            return False
        if self.kind == ReceiptKind.ACL_GRANT:
            if not isinstance(self.acl_target_role, str) or not self.acl_target_role:
                return False
            if not isinstance(self.scope, str) or not self.scope:
                return False
            if not isinstance(self.acl_grant_id, str) or not self.acl_grant_id:
                return False
        if self.kind == ReceiptKind.ACL_REVOKE:
            if not isinstance(self.acl_grant_id, str) or not self.acl_grant_id:
                return False
        return True

    def canonical_payload(self) -> dict:
        """The FULL receipt content, deterministically serialized, for
        binding into the transition hash (finding #2). Enums are reduced
        to their .value so JSON serialization is stable across processes.

        Every field is passed through _json_safe(): is_structurally_valid()
        rejects receipts carrying non-JSON-native garbage (e.g. scope=
        object()) so they are never ACCEPTED, but a REJECTED receipt must
        still be logged - canonical_payload() must never itself raise
        while json.dumps()-ing an invalid receipt's content. Unrecognized
        types are rendered as a deterministic type-name marker rather than
        str(x) (which for a bare object() embeds a non-deterministic
        memory address) so the transition hash stays reproducible when the
        SAME receipt objects are resubmitted via replay().
        """
        return {
            "receipt_id": _json_safe(self.receipt_id),
            "kind": self.kind.value if isinstance(self.kind, ReceiptKind) else _json_safe(self.kind),
            "claim_id": _json_safe(self.claim_id),
            "edge_type": self.edge_type.value if isinstance(self.edge_type, EdgeType) else _json_safe(self.edge_type),
            "weight": _json_safe(self.weight),
            "scope": _json_safe(self.scope),
            "issuer": _json_safe(self.issuer),
            "required_evidence_slots": _json_safe(self.required_evidence_slots),
            "acl_target_role": _json_safe(self.acl_target_role),
            "acl_grant_id": _json_safe(self.acl_grant_id),
            "acl_valid_until": _json_safe(self.acl_valid_until),
        }


# ---------------------------------------------------------------------------
# Hash-chained transition log
# ---------------------------------------------------------------------------

@dataclass
class TransitionRecord:
    seq: int
    receipt_id: str
    accepted: bool
    reason: str
    claim_id: str
    state_after: dict
    prev_hash: str
    receipt_payload: dict
    # Finding #2: the FULL receipt content (all fields), not just its
    # id/kind. Without this, two structurally different receipts that
    # happen to share a receipt_id could hash identically.
    operational_state_hash_after: str
    # The resulting OPERATIONAL_STATE_DIGEST, bound in so any tamper with
    # evidence/edges/ACL-grant state after this transition is detectable
    # from the transition hash alone, not just by recomputing digests.
    acl_audit_hash_after: str
    # The resulting ACL-audit-log digest, bound in so growth of the ACL
    # audit log (e.g. a CHECK_DENIED / GRANT_DENIED entry recorded during
    # a REJECTED receipt) is cryptographically committed even though a
    # rejected receipt must not otherwise mutate evidence/graph/ACL state.
    # Chain terminal commitment is provided by prev_hash/this_hash chaining
    # below (each hash transitively commits to the entire prior chain).
    this_hash: str = field(init=False)

    def __post_init__(self):
        payload = json.dumps(
            {
                "seq": self.seq,
                "receipt_id": self.receipt_id,
                "accepted": self.accepted,
                "reason": self.reason,
                "claim_id": self.claim_id,
                "state_after": self.state_after,
                "prev_hash": self.prev_hash,
                "receipt_payload": self.receipt_payload,
                "operational_state_hash_after": self.operational_state_hash_after,
                "acl_audit_hash_after": self.acl_audit_hash_after,
            },
            sort_keys=True,
        ).encode("utf-8")
        self.this_hash = hashlib.sha256(payload).hexdigest()


# ---------------------------------------------------------------------------
# Engine
# ---------------------------------------------------------------------------

class ReplayEngine:
    GENESIS_HASH = "0" * 64

    def __init__(self, owner_role: str = "OWNER"):
        self.claims: dict[str, ClaimState] = {}
        self.edges: list[tuple[str, str, EdgeType]] = []
        self.log: list[TransitionRecord] = []
        self.acl = ACL(owner_role=owner_role)
        # ASSUMPTION_V0: one ACL per engine instance, single owner_role.
        # Multi-owner or owner-transfer is NOT implemented.
        self._seen_receipt_ids: set[str] = set()
        # Finding #4: duplicate receipt_id is now rejected explicitly.
        self._seen_operational_hashes: dict[str, int] = {}  # hash -> first seq seen
        self.operational_state_repeat_events: list[dict] = []
        # Seed with the GENESIS operational state (empty claims/edges/ACL
        # grants), keyed to sentinel seq -1 (before any real transition
        # exists). Without this seed, the very first receipt's resulting
        # operational hash is never "seen before" even if it is a rejected
        # receipt that changed nothing operationally - it would silently
        # fail to register as a repeat of genesis.
        self._seen_operational_hashes[self._operational_state_hash()] = -1
        # OPERATIONAL_STATE_DIGEST = evidence + edges + ACL grants -
        # deliberately EXCLUDES the ledger and the ACL audit log, both
        # of which grow monotonically. This means operational-state
        # repetition IS meaningfully detectable (finding #7), unlike
        # the old system-digest-includes-everything version where a
        # "repeat" was structurally near-impossible and the check
        # proved nothing.
        self.state_delta_log: list[dict] = []
        # Finding #5: one entry per receipt processed (accepted OR
        # rejected), with GRANULAR before/after flags - replaces the
        # old single "NO_EVIDENCE_DELTA" note that falsely claimed
        # GRAPH_STATE_CHANGED=True even for ACL-only transitions that
        # never touched an edge.

    # -- internal helpers ---------------------------------------------------

    def _get_or_create_claim(self, claim_id: str) -> ClaimState:
        if claim_id not in self.claims:
            self.claims[claim_id] = ClaimState(claim_id=claim_id)
        return self.claims[claim_id]

    def _evidence_state_hash(self) -> str:
        """EVIDENCE_STATE_DIGEST = hash of claims + S_c + K_c + U_c + A_c +
        authorized_scopes across all claims. Excludes edges, ACL grants,
        and ledger history - answers ONLY 'has any claim's evidentiary/
        authority status moved'."""
        snapshot = sorted((c.snapshot() for c in self.claims.values()),
                           key=lambda d: d["claim_id"])
        payload = json.dumps(snapshot, sort_keys=True, default=list).encode("utf-8")
        return hashlib.sha256(payload).hexdigest()

    def _operational_state_hash(self) -> str:
        """OPERATIONAL_STATE_DIGEST = evidence state + graph edges + ACL
        grants. Deliberately EXCLUDES the ledger and the ACL audit log -
        both grow monotonically and would make repetition structurally
        unreachable (finding #7). This digest CAN meaningfully repeat:
        e.g. an ACL grant followed by an unrelated evidence receipt that
        gets rejected leaves operational state unchanged even though the
        ledger and audit log both advanced."""
        payload = json.dumps({
            "evidence_state_hash": self._evidence_state_hash(),
            "edges": sorted(f"{rid}|{cid}|{et.value}" for rid, cid, et in self.edges),
            "acl_grants": self.acl.snapshot(),
        }, sort_keys=True).encode("utf-8")
        return hashlib.sha256(payload).hexdigest()

    def _acl_audit_log_hash(self) -> str:
        """Binds the ACL's audit log into a hash so tampering with it is
        detectable (finding #6) - it was previously an unauthenticated
        side-channel, absent from every digest."""
        payload = json.dumps(self.acl.audit_log, sort_keys=True, default=str).encode("utf-8")
        return hashlib.sha256(payload).hexdigest()

    def _audit_state_hash(self) -> str:
        """AUDIT_STATE_DIGEST = operational state + full ordered ledger of
        accepted AND rejected receipt ids + ACL audit log hash. Grows
        monotonically by design - this is the one that should never repeat,
        analogous to chain_terminal_hash but independent of hash-chaining
        mechanics."""
        payload = json.dumps({
            "operational_state_hash": self._operational_state_hash(),
            "ledger_receipt_ids_in_order": [r.receipt_id for r in self.log],
            "acl_audit_log_hash": self._acl_audit_log_hash(),
        }, sort_keys=True).encode("utf-8")
        return hashlib.sha256(payload).hexdigest()

    def _append_log(self, receipt: Receipt, accepted: bool, reason: str, claim_id: str,
                     before: dict):
        """`before` is a snapshot of {evidence_hash, edges_count, acl_snapshot}
        captured at the TRUE start of submit(), before any mutation -
        fixes finding #1 (a rejected receipt must never leave evidentiary
        or ACL side-effects, and this lets us prove it didn't)."""
        prev_hash = self.log[-1].this_hash if self.log else self.GENESIS_HASH
        state_after = self.claims[claim_id].snapshot() if claim_id in self.claims else {}

        # Computed BEFORE constructing the record so both digests can be
        # bound directly into this_hash (finding #2 / transition hash
        # completeness), not just recomputed later for the repeat check.
        evidence_after = self._evidence_state_hash()
        edges_after = len(self.edges)
        acl_after = self.acl.snapshot()
        operational_after = self._operational_state_hash()
        acl_audit_after = self._acl_audit_log_hash()

        rec = TransitionRecord(
            seq=len(self.log),
            receipt_id=receipt.receipt_id,
            accepted=accepted,
            reason=reason,
            claim_id=claim_id,
            state_after=state_after,
            prev_hash=prev_hash,
            receipt_payload=receipt.canonical_payload(),
            operational_state_hash_after=operational_after,
            acl_audit_hash_after=acl_audit_after,
        )
        self.log.append(rec)  # ledger advances for BOTH accepted and rejected receipts

        delta = {
            "seq": rec.seq,
            "receipt_id": receipt.receipt_id,
            "accepted": accepted,
            "EVIDENCE_CHANGED": evidence_after != before["evidence_hash"],
            "GRAPH_CHANGED": edges_after != before["edges_count"],
            "ACL_CHANGED": acl_after != before["acl_snapshot"],
            "LEDGER_CHANGED": True,  # the ledger append above always advances it
        }
        self.state_delta_log.append(delta)

        # REQUIRED BEHAVIOR #2 / finding #1: a REJECTED receipt must show
        # no evidentiary, graph, or ACL mutation whatsoever. Enforced with
        # an explicit raise (not `assert`) so this cannot be stripped by
        # running Python with -O / PYTHONOPTIMIZE.
        if not accepted:
            violated = [name for name, changed in (
                ("EVIDENCE_CHANGED", delta["EVIDENCE_CHANGED"]),
                ("GRAPH_CHANGED", delta["GRAPH_CHANGED"]),
                ("ACL_CHANGED", delta["ACL_CHANGED"]),
            ) if changed]
            if violated:
                raise InvariantViolation(
                    f"rejected receipt {receipt.receipt_id!r} mutated state: "
                    f"{', '.join(violated)}"
                )

        if operational_after in self._seen_operational_hashes:
            self.operational_state_repeat_events.append({
                "seq": rec.seq,
                "repeats_seq": self._seen_operational_hashes[operational_after],
                "operational_state_hash": operational_after,
            })
        else:
            self._seen_operational_hashes.setdefault(operational_after, rec.seq)

    def _recompute_U(self, c: ClaimState):
        # ASSUMPTION_V0 (documented on ClaimState): fraction of declared
        # required evidence slots still unfilled. If no slots were ever
        # declared, U_c collapses to 0 once ANY evidence (support or
        # contradiction) exists, else stays at 1.
        if c.required_evidence_slots > 0:
            remaining = max(0, c.required_evidence_slots - c.filled_evidence_slots)
            c.U_c = remaining / c.required_evidence_slots
        else:
            c.U_c = 0.0 if (c.S_c > 0 or c.K_c > 0) else 1.0

    # -- public API -----------------------------------------------------

    def submit(self, receipt: Receipt) -> bool:
        """
        Process one receipt deterministically.
        Returns True if accepted, False if rejected.
        REQUIRED BEHAVIOR #1: no receipt -> no change (trivially true: this
        method is the only mutator, and it's a no-op unless called).
        """
        before = {
            "evidence_hash": self._evidence_state_hash(),
            "edges_count": len(self.edges),
            "acl_snapshot": self.acl.snapshot(),
        }

        # Structural validity is checked FIRST, before any set-membership
        # test on receipt_id: is_structurally_valid() guarantees receipt_id
        # is a hashable, nonempty string, so the duplicate check below can
        # never be reached with an unhashable receipt_id (e.g. a list or
        # dict), which would otherwise raise an uncontrolled TypeError.
        safe_claim_id = receipt.claim_id if isinstance(receipt.claim_id, str) and receipt.claim_id else "UNKNOWN"

        if not receipt.is_structurally_valid():
            self._append_log(receipt, accepted=False, reason="INVALID_RECEIPT",
                              claim_id=safe_claim_id, before=before)
            return False

        # Finding #4: duplicate receipt_id rejected explicitly.
        if receipt.receipt_id in self._seen_receipt_ids:
            self._append_log(receipt, accepted=False, reason="DUPLICATE_RECEIPT_ID",
                              claim_id=safe_claim_id, before=before)
            return False

        self._seen_receipt_ids.add(receipt.receipt_id)

        if receipt.kind == ReceiptKind.ACL_GRANT:
            logical_time = len(self.log)  # deterministic: ledger position, never wall-clock
            decision = self.acl.grant(
                grant_id=receipt.acl_grant_id, role=receipt.acl_target_role,
                scope=receipt.scope, requested_by=receipt.issuer,
                issued_at=logical_time, valid_until=receipt.acl_valid_until,
            )
            self._append_log(receipt, accepted=decision.ok,
                              reason=f"ACL_GRANT:{decision.reason}",
                              claim_id="SYSTEM_ACL", before=before)
            return decision.ok

        if receipt.kind == ReceiptKind.ACL_REVOKE:
            logical_time = len(self.log)
            decision = self.acl.revoke(
                grant_id=receipt.acl_grant_id, requested_by=receipt.issuer,
                at=logical_time,
            )
            self._append_log(receipt, accepted=decision.ok,
                              reason=f"ACL_REVOKE:{decision.reason}",
                              claim_id="SYSTEM_ACL", before=before)
            return decision.ok

        if receipt.kind == ReceiptKind.AUTHORITY:
            # Finding #1 FIX: the ACL check happens BEFORE any claim is
            # created or mutated. A rejected AUTHORITY receipt against a
            # claim_id that has never been seen must leave NO trace in
            # self.claims - not even a fresh, all-default ClaimState.
            logical_time = len(self.log)
            decision = self.acl.check(role=receipt.issuer, scope=receipt.scope,
                                       at=logical_time)
            if not decision.ok:
                self._append_log(receipt, accepted=False,
                                  reason=f"AUTHORITY_DENIED:{decision.reason}",
                                  claim_id=receipt.claim_id, before=before)
                return False

            # REQUIRED BEHAVIOR #5: authority never emerges from confidence.
            # It is set ONLY here, and only after a real ACL grant check.
            c = self._get_or_create_claim(receipt.claim_id)
            c.A_c = True
            c.authorized_scopes.add(receipt.scope)
            c.authorization_backing[receipt.scope] = {
                "grant_id": decision.grant.grant_id,
                "role": receipt.issuer,
            }
            self._append_log(receipt, accepted=True,
                              reason=f"AUTHORITY_GRANTED:scope={receipt.scope}:grant={decision.grant.grant_id}",
                              claim_id=c.claim_id, before=before)
            return True

        # EVIDENCE receipt
        c = self._get_or_create_claim(receipt.claim_id)

        if receipt.required_evidence_slots is not None:
            # Only allow raising the requirement, deterministically, once.
            c.required_evidence_slots = max(c.required_evidence_slots,
                                             receipt.required_evidence_slots)

        if receipt.edge_type == EdgeType.SUPPORTS:
            c.S_c += receipt.weight
            c.filled_evidence_slots += 1
            self.edges.append((receipt.receipt_id, c.claim_id, EdgeType.SUPPORTS))
        elif receipt.edge_type == EdgeType.CONTRADICTS:
            c.K_c += receipt.weight
            c.filled_evidence_slots += 1
            self.edges.append((receipt.receipt_id, c.claim_id, EdgeType.CONTRADICTS))
        elif receipt.edge_type == EdgeType.DEPENDS_ON:
            # DEPENDS_ON records structure but does not itself move S/K.
            # ASSUMPTION_V0: dependency edges are evidentiary metadata only
            # in v0; propagation of dependency effects is NOT implemented
            # (flagged as a known limitation, not silently assumed away).
            self.edges.append((receipt.receipt_id, c.claim_id, EdgeType.DEPENDS_ON))

        self._recompute_U(c)  # REQUIRED BEHAVIOR #4
        self._append_log(receipt, accepted=True, reason="EVIDENCE_APPLIED",
                          claim_id=c.claim_id, before=before)
        return True

    def replay(self, receipts: list[Receipt]) -> "ReplayEngine":
        """
        REQUIRED BEHAVIOR #7: replaying the same receipt set reproduces the
        same state. Returns a FRESH engine so the caller can compare hashes
        against an independently-run engine.
        """
        fresh = ReplayEngine(owner_role=self.acl.owner_role)
        for r in receipts:
            fresh.submit(r)
        return fresh

    def evidence_state_digest(self) -> str:
        return self._evidence_state_hash()

    def operational_state_digest(self) -> str:
        return self._operational_state_hash()

    def audit_state_digest(self) -> str:
        return self._audit_state_hash()

    def chain_terminal_hash(self) -> str:
        return self.log[-1].this_hash if self.log else self.GENESIS_HASH


# ---------------------------------------------------------------------------
# Economic selection layer: J(a) = V_verified + Revenue - Cost - Delay - Risk
# Applied ONLY to actions passing the gate:
#   VALID_EVIDENCE = TRUE AND AUTHORITY_RECEIPT = TRUE AND SCOPE_MATCH = TRUE
# ---------------------------------------------------------------------------

@dataclass
class CandidateAction:
    action_id: str
    claim_id: str  # the claim this action depends on
    required_scope: str  # must match an AUTHORITY receipt's scope on that claim
    revenue: float
    cost: float
    delay: float
    risk: float
    v_verified_weight: float = 1.0
    # ASSUMPTION_V0: V_verified(a) = v_verified_weight * S_c (net of K_c),
    # i.e. verified value scales with net supporting evidence on the
    # claim the action depends on. Spec defines V_verified(a) as a
    # symbol only; this is the simplest defensible instantiation.


@dataclass
class ActionEvaluation:
    action_id: str
    valid_evidence: bool
    authority_receipt: bool
    scope_match: bool
    grant_active: bool
    eligible: bool
    J: Optional[float]
    components: dict


def evaluate_actions(engine: ReplayEngine, actions: list[CandidateAction],
                      at: Optional[int] = None) -> list[ActionEvaluation]:
    """
    Finding #3 FIX: scope authorization is read directly from
    claim.authorized_scopes (structural engine state), NOT from a
    caller-supplied dict. The old signature accepted
    `granted_scopes: dict[str, set[str]]` from the caller, which meant
    any caller could fabricate an authorization that was never actually
    granted through the ACL. There is no such parameter anymore - there
    is no way to call this function with an injected scope.

    Fail-closed eligibility: action eligibility requires a CURRENTLY
    ACTIVE backing ACL grant, not merely a historical AUTHORITY receipt.
    `authority_receipt` / `scope_match` remain historical indicators
    (were they ever granted), while `grant_active` is a LIVE check
    against the specific ACL grant that backed the authorization -
    checked via ACL.is_active(), which fails closed on revocation or
    expiry and does not let an unrelated later grant for the same
    (role, scope) silently reactivate authority for a different claim.

    `at` is the logical-time point to evaluate against; defaults to the
    engine's current ledger length (i.e. "now").
    """
    if at is None:
        at = len(engine.log)

    results = []
    for a in actions:
        claim = engine.claims.get(a.claim_id)
        valid_evidence = claim is not None and (claim.S_c > 0 or claim.K_c > 0)
        authority_receipt = claim is not None and claim.A_c
        scope_match = claim is not None and a.required_scope in claim.authorized_scopes

        backing = claim.authorization_backing.get(a.required_scope) if claim is not None else None
        grant_active = backing is not None and engine.acl.is_active(
            grant_id=backing["grant_id"], role=backing["role"],
            scope=a.required_scope, at=at,
        )

        eligible = valid_evidence and authority_receipt and scope_match and grant_active

        J = None
        components = {}
        if eligible:
            net_support = claim.S_c - claim.K_c
            v_verified = a.v_verified_weight * net_support
            J = v_verified + a.revenue - a.cost - a.delay - a.risk
            components = {
                "V_verified": round(v_verified, 6),
                "Revenue": a.revenue,
                "Cost": a.cost,
                "Delay": a.delay,
                "Risk": a.risk,
            }

        results.append(ActionEvaluation(
            action_id=a.action_id,
            valid_evidence=valid_evidence,
            authority_receipt=authority_receipt,
            scope_match=scope_match,
            grant_active=grant_active,
            eligible=eligible,
            J=J,
            components=components,
        ))
    return results


def display_only_granted_scopes(engine: ReplayEngine) -> dict[str, set[str]]:
    """DISPLAY/REPORTING ONLY - reads authorized_scopes directly off each
    claim for presentation purposes (e.g. printing a summary table). This
    is NOT used for any eligibility decision; evaluate_actions() never
    calls this. Renamed from derive_granted_scopes to make the
    non-authoritative nature explicit after finding #3."""
    return {cid: set(c.authorized_scopes) for cid, c in engine.claims.items() if c.authorized_scopes}


# ---------------------------------------------------------------------------
# Grid view (optional, non-load-bearing per spec)
# ---------------------------------------------------------------------------

def render_grid_view(engine: ReplayEngine, claim_order: list[str]) -> dict:
    """
    rows: claims
    columns: [S_c, K_c, U_c, A_c] (a "state at current time" slice — v0
    does not implement multiple time windows, since the spec left the
    time-window semantics undefined beyond 'columns: states or time
    windows')
    cell intensity: the raw values themselves.

    ASSUMPTION_V0: single time-window snapshot only. Multi-window history
    would require deciding what a 'window' boundary is, which the spec
    does not define. Flagged as a v0 limitation, not implemented.
    """
    rows = []
    for cid in claim_order:
        c = engine.claims.get(cid)
        if c is None:
            rows.append({"claim_id": cid, "S_c": 0, "K_c": 0, "U_c": 1.0, "A_c": False,
                         "authorized_scopes": []})
        else:
            rows.append(c.snapshot())
    return {"rows": rows, "columns": ["S_c", "K_c", "U_c", "A_c"]}
