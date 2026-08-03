#!/usr/bin/env python3
"""
ACL — role/scope grant ledger backing replay_core.py's AUTHORITY,
ACL_GRANT, and ACL_REVOKE receipt kinds.

Status: SYNTHETIC_REFERENCE_IMPLEMENTATION, inferred from replay_core.py's
call sites (that file was supplied without this one). Every inferred
behavior is marked ASSUMPTION_V0.

Call sites in replay_core.py that fix this interface:
  ACL(owner_role=...)
  self.acl.grant(grant_id, role, scope, requested_by, issued_at, valid_until) -> ACLDecision
  self.acl.revoke(grant_id, requested_by, at) -> ACLDecision
  self.acl.check(role, scope, at) -> ACLDecision
  self.acl.snapshot() -> JSON-comparable value, compared with != for change detection
  self.acl.audit_log -> JSON-serializable list, hashed via json.dumps(default=str)
  self.acl.owner_role -> read by ReplayEngine.replay() to reconstruct a fresh engine

ASSUMPTION_V0: only owner_role may grant or revoke. There is no
delegation of granting power in v0 — a role holding a grant for scope X
cannot itself grant scope X to others. Flagged as a known limitation,
not implemented.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Optional


@dataclass
class Grant:
    grant_id: str
    role: str
    scope: str
    issued_by: str
    issued_at: int
    valid_until: Optional[int] = None
    revoked: bool = False
    revoked_at: Optional[int] = None
    revoked_by: Optional[str] = None

    def snapshot(self) -> dict:
        return {
            "grant_id": self.grant_id,
            "role": self.role,
            "scope": self.scope,
            "issued_by": self.issued_by,
            "issued_at": self.issued_at,
            "valid_until": self.valid_until,
            "revoked": self.revoked,
            "revoked_at": self.revoked_at,
            "revoked_by": self.revoked_by,
        }


@dataclass
class ACLDecision:
    ok: bool
    reason: str
    grant: Optional[Grant] = None


class ACL:
    def __init__(self, owner_role: str = "OWNER"):
        self.owner_role = owner_role
        self.grants: dict[str, Grant] = {}
        self.audit_log: list[dict] = []

    def _log(self, event: str, **kwargs) -> None:
        self.audit_log.append({"event": event, **kwargs})

    def grant(self, grant_id: str, role: str, scope: str, requested_by: str,
              issued_at: int, valid_until: Optional[int] = None) -> ACLDecision:
        """
        ASSUMPTION_V0: rejects if
          - requested_by != owner_role (only the owner issues grants)
          - grant_id already exists (grant ids are immutable identity,
            not a mutable-update key)
          - valid_until is present and < issued_at (an already-expired
            grant is meaningless to issue)
        """
        if requested_by != self.owner_role:
            self._log("GRANT_DENIED", grant_id=grant_id, requested_by=requested_by,
                       reason="NOT_OWNER")
            return ACLDecision(ok=False, reason="NOT_OWNER")
        if grant_id in self.grants:
            self._log("GRANT_DENIED", grant_id=grant_id, requested_by=requested_by,
                       reason="DUPLICATE_GRANT_ID")
            return ACLDecision(ok=False, reason="DUPLICATE_GRANT_ID")
        if valid_until is not None and valid_until < issued_at:
            self._log("GRANT_DENIED", grant_id=grant_id, requested_by=requested_by,
                       reason="INVALID_VALID_UNTIL")
            return ACLDecision(ok=False, reason="INVALID_VALID_UNTIL")

        g = Grant(grant_id=grant_id, role=role, scope=scope, issued_by=requested_by,
                   issued_at=issued_at, valid_until=valid_until)
        self.grants[grant_id] = g
        self._log("GRANT_ISSUED", grant_id=grant_id, role=role, scope=scope,
                   issued_by=requested_by, issued_at=issued_at, valid_until=valid_until)
        return ACLDecision(ok=True, reason="GRANTED", grant=g)

    def revoke(self, grant_id: str, requested_by: str, at: int) -> ACLDecision:
        """
        ASSUMPTION_V0: rejects if
          - requested_by != owner_role
          - grant_id does not exist
          - grant is already revoked (revocation is not idempotent-ok;
            a second revoke attempt is recorded as a distinct rejection
            rather than silently succeeding, so the ledger shows the
            caller's mistaken/duplicate attempt)
        """
        if requested_by != self.owner_role:
            self._log("REVOKE_DENIED", grant_id=grant_id, requested_by=requested_by,
                       reason="NOT_OWNER")
            return ACLDecision(ok=False, reason="NOT_OWNER")
        g = self.grants.get(grant_id)
        if g is None:
            self._log("REVOKE_DENIED", grant_id=grant_id, requested_by=requested_by,
                       reason="GRANT_NOT_FOUND")
            return ACLDecision(ok=False, reason="GRANT_NOT_FOUND")
        if g.revoked:
            self._log("REVOKE_DENIED", grant_id=grant_id, requested_by=requested_by,
                       reason="ALREADY_REVOKED")
            return ACLDecision(ok=False, reason="ALREADY_REVOKED")

        g.revoked = True
        g.revoked_at = at
        g.revoked_by = requested_by
        self._log("GRANT_REVOKED", grant_id=grant_id, requested_by=requested_by, at=at)
        return ACLDecision(ok=True, reason="REVOKED", grant=g)

    def check(self, role: str, scope: str, at: int) -> ACLDecision:
        """
        ASSUMPTION_V0: ok iff there exists a non-revoked grant for
        (role, scope) whose valid_until (if any) is >= at. Ties are
        broken by grant_id ascending, purely for determinism — v0 does
        not define what "the" matching grant means when several exist,
        since the spec never anticipated overlapping grants.
        """
        candidates = [
            g for g in self.grants.values()
            if g.role == role and g.scope == scope and not g.revoked
            and (g.valid_until is None or at <= g.valid_until)
        ]
        if not candidates:
            self._log("CHECK_DENIED", role=role, scope=scope, at=at,
                       reason="NO_MATCHING_GRANT")
            return ACLDecision(ok=False, reason="NO_MATCHING_GRANT")

        chosen = sorted(candidates, key=lambda g: g.grant_id)[0]
        self._log("CHECK_GRANTED", role=role, scope=scope, at=at,
                   grant_id=chosen.grant_id)
        return ACLDecision(ok=True, reason="ACTIVE_GRANT", grant=chosen)

    def is_active(self, grant_id: str, role: str, scope: str, at: int) -> bool:
        """
        Pinned liveness check for a SPECIFIC grant (not "any matching
        grant" like check()). Used by action-eligibility evaluation to
        confirm the exact grant that originally backed an AUTHORITY
        receipt is still active - fail-closed on revocation/expiry, and
        does not let an unrelated later grant for the same (role, scope)
        silently reactivate authority for something bound to this one.
        """
        g = self.grants.get(grant_id)
        if g is None:
            return False
        if g.role != role or g.scope != scope:
            return False
        if g.revoked:
            return False
        if g.valid_until is not None and at > g.valid_until:
            return False
        return True

    def snapshot(self) -> list:
        """JSON-comparable list of all grants (including revoked ones —
        a revocation IS a state change and must register as such to
        callers diffing before/after snapshots)."""
        return sorted((g.snapshot() for g in self.grants.values()),
                      key=lambda d: d["grant_id"])
