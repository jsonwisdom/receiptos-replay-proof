# Ask Jay MVP Product Specification

## Objective

Create a low-cost, machine-gated conversation product that converts verified payment into a limited Ask Jay session and records whether the work produces wallet revenue.

## Actors

- **Buyer** — submits payment and one focused question.
- **Payment Observer** — read-only Base listener that verifies an eligible transfer.
- **Session Gate** — issues one single-use session capability.
- **Ask Jay Interface** — collects the question and displays the response.
- **Jay** — supplies or approves the substantive analysis.
- **Talley Machine** — compares delivered work with confirmed wallet inflows.

## Payment acceptance rule

A payment is eligible only when all required fields are verified:

```text
NETWORK              = BASE
ASSET                = USDC
AMOUNT               >= 1.00 USDC
RECIPIENT             = resolved address for jaywisdom.base.eth
TRANSACTION_STATUS    = SUCCESS
CONFIRMATIONS         >= configured minimum
TRANSACTION_HASH      = previously unused
```

ENS/Basename resolution must be recorded with the resolved address and observation time. A name alone is not payment evidence.

## Session capability

After payment confirmation, issue a random, single-use capability containing:

```json
{
  "session_id": "uuid",
  "payment_tx_hash": "0x...",
  "payment_chain": "base",
  "payment_asset": "USDC",
  "payment_amount": "1.00",
  "issued_at": "RFC3339 timestamp",
  "expires_at": "RFC3339 timestamp",
  "duration_seconds": 600,
  "status": "READY"
}
```

The 10-minute clock starts when the buyer explicitly begins the session, not when payment is observed.

## Session lifecycle

```text
PAYMENT_PENDING
→ PAYMENT_CONFIRMED
→ READY
→ ACTIVE
→ COMPLETED

Terminal alternatives:
PAYMENT_REJECTED | EXPIRED | CANCELLED | INDETERMINATE
```

A session token cannot be reused. Every terminal state produces one receipt.

## Minimum question intake

The buyer supplies:

1. One question or system problem.
2. Relevant facts or source links.
3. Desired outcome.
4. Optional files or evidence.

## Output format

```text
1. Question understood
2. Claims and assumptions
3. Evidence boundary
4. Authority boundary
5. Failure modes
6. Direct answer
7. Next verifiable action
8. Limitations
```

## Receipt fields

```json
{
  "receipt_version": "ask-jay-session-v0.1",
  "session_id": "uuid",
  "payment_tx_hash": "0x...",
  "started_at": "RFC3339 timestamp",
  "ended_at": "RFC3339 timestamp",
  "question_digest": "sha256-hex",
  "response_digest": "sha256-hex",
  "subject_category": "enum",
  "delivery_status": "COMPLETED",
  "limitations_disclosed": true,
  "talley_recorded": true
}
```

Raw private conversation content must not be published by default. Public proof should expose digests and non-sensitive metadata only.

## Talley Machine comparison

For every completed session:

```text
CONFIRMED_REVENUE_DELTA
DELIVERED_SESSION_COUNT
REFUND_COUNT
FAILED_PAYMENT_COUNT
REVENUE_PER_COMPLETED_SESSION
UPSELL_REQUESTS
UPSELL_CONVERSIONS
```

GitHub commits, impressions, and follower counts are not revenue outcomes.

## Non-claims

Ask Jay is not:

- a formal audit or certification;
- legal, medical, or investment advice;
- proof that every conclusion is correct;
- authorization to execute against a buyer's systems;
- permission to publish private evidence.

## MVP acceptance gates

```text
G1  Resolve jaywisdom.base.eth and pin the expected recipient address.
G2  Detect a Base USDC transfer read-only.
G3  Reject wrong asset, amount, recipient, chain, status, or reused hash.
G4  Issue one single-use session capability.
G5  Start a 600-second session only on explicit activation.
G6  Produce a terminal session receipt.
G7  Update Talley from confirmed payment and completed delivery.
G8  Demonstrate all gates twice with identical fixture results.
```

## Execution posture

```text
CURRENT_STATE       = DESIGN_ONLY
CHAIN_WRITES        = PROHIBITED
WALLET_CUSTODY      = PROHIBITED
AUTOMATIC_REFUNDS   = PROHIBITED
PUBLIC_DEPLOYMENT   = NOT_AUTHORIZED
```
