# Bank8:Payments - Detailed Design Document

## 1. Scope & Context

Bank8:Payments owns: the payments domain schema `payments`
(schema-per-service - 55 domain tables + the `payments.outbox` /
`payments.audit_journal` producer tables in the same schema), the
instruction/payment REST API (90 utoipa-declared endpoints across ~45
families), the scheme flow implementations (B8, SEPA, TIPS, SWIFT AGI
over the typed ISO 20022 catalogue), card issuing + lifecycle + 3-D
Secure + card sessions, mandates, payees, on-us routing, the rule
engine and its versioned configuration library (parameters, rules,
logics, integrations, cores, templates, dashboards, config packs,
membership directories), file processing (ISO file specs, batches),
manual decisions/tasks, sandbox simulators, and the
`bank8:payments:*` event family (25 resource types). The **async
re-drive loop is embedded** (`worker` module - an in-process Bus SSE
consumer that turns `bank8:payments:instruction:*` events into Flow
workflow resume/retry; the former standalone `payments-worker` binary,
merged following the platform's stat-worker precedent).

It does NOT own: workflow execution (Sentin8:Flow), scheduling
(Sentin8:Cron), tenant hooks (Sentin8:Func), or balances/postings
(Bank8:Ledger - called via its public API).

```mermaid
graph TD
    subgraph platform["Sentin8 platform"]
        AUTH["Sentin8:Auth"]
        FLOW["Sentin8:Flow"]
        CRON["Sentin8:Cron"]
        FUNC["Sentin8:Func"]
        BUS["Sentin8:Bus"]
        STAT["Sentin8:Stat"]
        STOR["Sentin8:Storage"]
    end
    subgraph vertical["bank8 vertical"]
        PAY["Bank8:Payments<br/>(API + embedded re-drive worker)"]
        LEDGER["Bank8:Ledger"]
        PG[("bank8 database")]
    end
    subgraph clients
        BFF["Sentin8:BFF /proxy/payments/*"]
        APPS["ebank · eteller · admin"]
    end
    APPS --> BFF -->|"user tokens"| PAY
    PAY <-->|"verify / certificate identity (CERTFREE-4V)"| AUTH
    PAY -->|"create workflows + step profiles"| FLOW
    FLOW -->|"M2M / v1/internal/steps/execute"| PAY
    PAY -->|"re-drive via Flow<br/>(embedded worker)"| FLOW
    CRON -->|"M2M / internal schedules"| PAY
    PAY -->|"posting steps / public API"| LEDGER
    PAY -->|"payments.outbox relay"| BUS
    BUS -->|"family payments<br/>(worker SSE consume)"| PAY
    PAY -->|"files (ISO archives, confirmations)"| STOR
    PAY -->|"daily telemetry"| STAT
    PAY <-->|"schema payments: payments_*"| PG
```

## 2. Runtime Architecture

Shell-owned boot (pool, Shield engine, outbox relay on
`payments_outbox_changed`, journal pusher via `payments-audit`) plus
**one service-spawned task**: the embedded re-drive worker (`worker::spawn`
- a Bus SSE consumer on the `payments` family that turns
`bank8:payments:instruction:*` events into Flow resume/retry calls).
The family carries every payment resource; the worker acknowledges any
non-instruction event without work. It reads the instruction id from the
canonical `EventPayload` envelope (`resource_id`), and matches the Flow
workflow by a correlation equal to that instruction id (the workflow is
created with `correlation_id = instruction id`; the instruction's own
`correlation_id` column carries the caller's business correlation).

```mermaid
graph TD
    subgraph L["API layer"]
        RT["server.rs router (190 routes)"]
        MW["auth.rs verify + policy.rs require"]
    end
    subgraph D["Domain"]
        IN["instructions / state_machine"]
        FL["scheme flows (b8, sepa, tips, swift)"]
        CD["cards / 3DS / mdes / visa_dps"]
        AS["authorisation switch"]
        MD["mandates / payees"]
        RE["rules engine + versions"]
        FP["files / batches / CLU"]
        TS["tasks / manual decisions"]
    end
    subgraph WK["Embedded re-drive worker (worker/)"]
        SSE["sse_consume_loop<br/>family payments, group payments-worker"]
        PR["process_instruction<br/>terminal-skip + guarded UPDATE<br/>+ Flow resume/retry"]
    end
    subgraph S["Storage"]
        PG[("schema payments: payments_*")]
        OB[("payments.outbox")]
        AJ[("payments.audit_journal")]
    end
    subgraph X["External calls"]
        FLW["Flow client (cert-presenting payments-worker-flow)"]
        LED["Ledger client"]
        STO["Storage client"]
        BUSC["Bus client (cert-presenting payments-worker, consume)"]
    end
    RT --> MW --> D
    D --> PG
    D -- "same-tx" --> OB
    D -- "same-tx" --> AJ
    D --> FLW
    D --> LED
    AS -->|"decision (bounded)"| LND["Bank8:Lending<br/>POST /v1/authorisations"]
    AS -->|"hold (bounded)"| LED
    FP --> STO
    SSE --> PR --> PG
    PR --> FLW
    SSE --> BUSC
```

**Request lifecycle - instruction creation (async execution family)**:

```mermaid
sequenceDiagram
    participant C as Client (BFF)
    participant P as Bank8:Payments
    participant SH as Shield (step 5)
    participant DB as PostgreSQL
    participant F as Sentin8:Flow
    participant L as Bank8:Ledger
    C->>P: POST /v1/instructions (bearer)
    P->>SH: EvalTarget bank8:payments:instructions:write
    SH-->>P: ALLOW
    P->>DB: BEGIN + tenant context + idempotency check
    P->>DB: INSERT instructions (pending)
    P->>DB: INSERT payments.outbox (event: instruction:created)
    P->>F: create workflow (logic_id, correlation = instruction id)
    alt workflow created
        P->>DB: instruction → processing · COMMIT
        P-->>C: accepted
    else Flow unavailable
        P-->>C: 5xx - nothing committed
    end
    Note over C,L: Flow drives steps, posting steps call Ledger public API
    F->>P: POST /v1/internal/steps/execute (M2M)
    P->>SH: step gate (payments enforced set)
    P->>L: POST /v1/postings (M2M/steps)
    L-->>P: posting id
    P->>DB: step_results + state transition (guarded)
```

**Sync schemes (B8 on-us, SEPA instant)** follow the same pipeline with
inline step execution and no Flow round-trip.

**The authorization switch** (`authorisation_switch`) joins a card
transaction to the credit decision and the reservation. It is the
inbound endpoint a network or an acquirer calls, and the only
component that composes three services on the hot path:

```mermaid
sequenceDiagram
    autonumber
    participant N as Network (or simulator)
    participant S as Authorization switch (payments)
    participant L as Bank8:Lending
    participant D as Bank8:Ledger
    N->>S: POST /v1/authorisations (card, amount, reference)
    S->>S: card state (active, not frozen)
    S->>L: POST /v1/authorisations (line, amount, reference)
    L-->>S: approve / partial / decline + certificate
    S->>D: POST /v1/holds (account, amount, reference)
    D-->>S: hold id
    S->>S: record + audit + events (one transaction)
    S-->>N: the answer, with response code and auth code
    Note over S,D: Every call is bounded by one deadline. A slow answer declines.
```

Rules the switch enforces (each is a test):

1. **A timeout declines.** One deadline covers the whole path; the
   lending call and the hold each receive the time that remains. A
   late approval is still a decline.
2. **No hold, no approval.** The approval answer is assembled only
   after the ledger confirms the hold. A refused hold records the
   authorization as declined, naming the decision it could not fund.
3. **A repeated reference returns the recorded decision.** The pair
   `(env_id, external_ref)` is unique; a re-send reads the row and
   answers without deciding or holding again.
4. **The reservation is the hold.** The ledger's own idempotency key
   is `(account, reason, external_ref)`, so a retry that reaches the
   ledger after the row was recorded finds the hold already placed.
5. **Every authorization names its decision and its certificate.** The
   row carries `decision_id` and `certificate_id` from lending's
   answer, so a dispute reads the limit that was enforced.
6. **The card's own state gates first.** Only an `active` card reaches
   the decision. A `suspended` (frozen) card declines before lending
   is asked and never places a hold.
7. **A declined decision places no hold.** Lending's decline ends the
   path: the row records the decline and the ledger is never called.
8. **The card rail does not partially approve.** The switch asks lending
   with partial approval switched off: a purchase is approved in full or
   declined. An amount above the available limit declines with
   insufficient funds (`51`) and reserves nothing, so one purchase can
   never spend a customer's whole line as a reservation they did not ask
   for. Partial approval stays a decision the engine offers to a caller
   that requests it.

The decision itself is never made here. The switch reads the card's
state, asks the credit engine for the decision under its own workload
identity, places the hold through the ledger's public API, records
the outcome and answers. A tenant with no credit line for the card's
customer sees every authorization decline with `no_credit_line`; a
credit engine that does not answer in time declines with
`decision_unavailable`. Neither is ever an approval on a guess.

**Capture and presentment.** An approved authorization is a
reservation, not a sale. The sale is settled when the acquirer presents
it, and `POST /v1/authorisations/{ref}/capture` turns the reservation
into the settled amount. The rule the story sets is that the drawn
amount equals the settled amount: the reservation after capture is
exactly what was settled, so the excess returns to the limit.

The ledger releases a hold in full and only in full, so the excess is
released by two ledger calls in order: release the authorization hold,
then place a capture hold for the settled amount under a reference of
its own (`card_capture` plus the capture reference). When the settled
amount equals the approved amount there is no excess and nothing to
replace, so the authorization hold is kept as it is. The capture
reference never collides with the authorization reference, so a retried
capture finds its hold already placed rather than stacking a second.

The two calls leave a window, and the record is what makes the window
safe. A capture moves the record through guarded states:

```mermaid
stateDiagram-v2
    [*] --> approved : the switch approved, hold placed
    approved --> capturing : presentment accepted, hold released
    capturing --> captured : capture hold placed for the settled amount
    approved --> captured : settled equals approved (nothing to replace)
    approved --> expired : no presentment within the window
    capturing --> captured : retry (the hold is placed idempotently)
    captured --> [*]
    expired --> [*]
```

Each transition is an `UPDATE ... WHERE capture_state = <expected
state>`, so two presentments of one authorization cannot both move it,
and every ledger call is idempotent on its own key, so a capture retried
after a crash converges on `captured` instead of releasing twice or
holding twice.

Rules capture enforces (each is a test):

1. **The settled amount is inside the approval.** A presentment of
   nothing, of a negative amount, or of more than was approved is
   refused and the hold stays exactly as it was.
2. **A repeated capture reference returns the recorded capture.** The
   pair `(env_id, capture_ref)` is unique.
3. **Only an approved authorization can be captured.** A declined
   authorization, an expired one, or one already captured answers with
   its recorded state.
4. **The excess is released, never more.** The capture hold equals the
   settled amount; nothing else on the account is touched.
5. **Expiry releases holds whose presentment never arrives.** An
   approved authorization older than the presentment window with no
   capture has its hold released and becomes `expired`, so the limit
   stops being consumed by a reservation that will never settle.
6. **A posted draw releases its hold.** The reservation reserves credit;
   once the credit engine reports the draw posted, the sale is a settled
   posting against the line's balance and the hold has nothing left to
   reserve. The capture (and the reconciliation sweep that completes an
   owed draw) releases it and records `hold_released_at`. A draw still
   owed keeps the hold: the reservation stands until the money has moved.
   A hold the ledger refuses as insufficient availability declines with
   `insufficient_funds` (51), never as an unplaced reservation.

The capture records the settled amount and when it settled. The DRAW -
the money movement through lending - is the credit engine's step
(`bank8-lending`), not this one: the switch settles the reservation
and names the decision, and lending turns the settled decision into a
posting. Nothing in payments moves money.

**The debit rail.** A card whose product kind
(`card_products.type`) is `debit` takes the debit path instead of the
credit path. The rules live in `authorisation_switch` as pure functions
(`is_debit_product`, `debit_verdict`) and the switch's `debit_purchase`
branch applies them:

1. **A debit debits the customer's own account and approves on the
   spot.** It never asks the credit engine, never places a hold against
   a line, and carries no `decision_id`, `certificate_id` or `hold_id`.
2. **The account must cover the amount.** The switch reads the ledger's
   own availability (`GET /v1/accounts/{id}/availability`) and approves
   only when `available >= amount`. An underfunded debit declines with
   `insufficient_funds` (`51`); there is no overdraft and no partial.
3. **The debit posts before the approval is assembled.** The switch
   posts one `WITHDRAWAL` from the customer's account to the acquirer's
   settlement account (`POST /v1/postings`). A debit that did not post
   records `debit_not_posted` (`91`), never an approval.
4. **A repeated reference posts once.** The posting's `batch_id` and
   `idempotency_key` are derived from the network reference.
5. **A debit card has no credit line.** `line_id` is optional on the
   request; the debit path ignores it.
6. **A debit card is issued against the customer's account.** The card
   carries `account_id` (`cards.account_id`, a value reference to the ledger
   account, never an FK). When the card is bound, a purchase debits THAT
   account; a request naming a different `account_id` is refused
   (`invalid_request`), never redirected to someone else's money. A card
   issued before the binding existed carries no `account_id` and keeps the
   per-request account.

The switch workload (`bank8-payments-switch`) holds the two ledger
scopes the debit path needs: `bank8:ledger:holds:read` (availability)
and `bank8:ledger:postings:write` (the debit posting), in addition to
`bank8:ledger:holds:write` for the credit hold.

**The just-in-time top-up.** A card product may declare a funding policy in
its `configuration` (`{"funding": {"order": "least_yield_first"}}`): when
the debit account cannot cover a purchase, the switch asks the ledger which
of the customer's own places can fund the shortfall and tops the account up
before it debits. The POLICY is data on the product, never the switch's
opinion: a product that declares none leaves a short account short (the
plain debit declines). The switch never chooses the rate order; the ledger
owns the ordering (`GET /v1/accounts/{id}/funding-places`). Rules:

1. **The product decides whether and in which direction.** `funding_policy`
   reads the policy from the product; the order is `least_yield_first` (take
   from where the money earns least) or `most_yield_first`; an unreadable
   policy is refused, never a guessed direction.
2. **The top-up and the debit are one ledger batch.** The legs move money
   from each source to the debit account (`TRANSFER_OUT`) and the debit
   moves the purchase on (`WITHDRAWAL`), in ONE `POST /v1/postings` request:
   the ledger applies the batch atomically, so both land or neither does.
   The batch keeps the network reference as its idempotency key.
3. **A partial cover is not a top-up.** `plan_top_up` accepts only legs that
   cover the shortfall IN FULL; if the places cannot cover it the purchase
   declines with `insufficient_funds`, never a debit against a still-short
   account.
4. **A top-up is never a credit decision.** It moves the customer's own
   money between their own accounts: no decision, no certificate, no hold.
5. **A ledger that cannot answer declines.** An unreachable funding read is
   `debit_not_posted`, never an approval on a guessed top-up.

The switch grant therefore carries `bank8:ledger:accounts:read` (the
account row security admits an m2m reader with it) and
`bank8:ledger:balances:read` (the rate and funding-place reads are gated on
it), beside the holds and postings scopes.

**Reconciliation: the unsynced hold and the owed draw.** The switch
answers the network inside a deadline, so two things are left for a
later pass rather than failing the answer. An approval whose hold the
credit engine was never told about (the hold exists, the approval
stands, the engine's decision still carries no `hold_id`) is recorded
with `hold_synced = false`. A capture whose draw the engine never made
(the reservation is settled, the draw is owed) is recorded with
`draw_state = 'owed'`. The reconciliation sweep finds both by that
recorded state and completes each through the credit engine's own
idempotent endpoints: `POST /v1/authorisations/{id}/hold` to record the
hold and `POST /v1/authorisations/{id}/capture` to draw the decision.
Rules:

1. **It is bounded.** Each pass reads at most 200 unsynced holds and
   200 owed draws; a backlog drains across fires.
2. **It completes, it never moves money itself.** Every item goes
   through the engine's hold or capture endpoint and never posts to the
   ledger, never takes the debit path.
3. **It re-sends safely.** Both endpoints are idempotent per decision,
   so a sweep that runs twice, or a retry that races the engine's own
   retry, converges rather than duplicating. A 409 from the hold
   endpoint saying the decision already carries a hold counts as synced.
4. **What fails stays for the next pass.** An item the engine did not
   confirm keeps its state and is counted as failed; nothing is guessed.
5. **It runs on the presentment-expiry schedule.** One fire of
   `authorisation_expiry_check` runs the expiry sweep and then the
   reconciliation sweep; both are idempotent.

**The debit rail simulator** (`debit_rail_simulator`). The same scheme
rail the credit card uses, played by a pure script over the ISO 8583
codec (`iso8583_wire`). A debit purchase is a `0100` carrying the debit
processing code (`002000`) in element 3, distinct from the credit
card's purchase code; the scenes are approve, decline for insufficient
funds, decline for a frozen card and a slow response. It is marked
`SIMULATED` and sits under the exposure guard like the ISO 8583
simulator.

**Device wallet provisioning.** `POST /v1/cards/{id}/wallet-tokens` offers
a card to a device wallet and records the token against the card (BRD-11).
The card must be the caller's own and active: a frozen, cancelled, unknown or
someone else's card is refused (not found for another customer's, as every
card read is). The token row lands in `payments.card_tokens` with the wallet,
the device kind and the token reference, the card's `card_token_id` points
at the token provisioned onto the device, and `token_provisioned` is emitted
on the same transaction.

The card number is never returned: the device stores the token, and the
token reference is the surrogate the network resolves to the card at
authorisation time. A live token service provider's `token_reference`
wins when the caller supplies one; otherwise the service's own tokenisation
simulator (`wallet_token_simulator`, SIM-3) derives the reference from the
card, the requestor and the token's position on the card, so a re-provision
or a second wallet is a new token with the same payment account reference.
The token's lifecycle is the simulator's forward-only one (`active`,
`suspended`, `deleted`), enforced by the card-token update route.

**The ISO 20022 card transaction simulator** (`card_transaction_simulator`,
SIM-2). The same card flows as the ISO 8583 simulator, carried as ISO 20022
card transaction messages in XML with a business application header: `caaa.001`
(acceptor authorisation request), `caaa.002` (the issuer's response),
`caaa.003` (acceptor completion advice) and `caaa.004` (its response). The
script is pure and deterministic and is marked `SIMULATED`.

Each document is a valid XML document in the `caaa` card transaction namespace
with the business application header before the body (message id, message
definition, creation date, sender and receiver), so a generated message
carries a valid header and validates structurally. An amount is formatted at
its currency's ISO 4217 minor unit (two decimals for most codes, zero for JPY,
three for KWD), and a currency code outside the ISO 4217 list the simulator
carries is refused rather than formatted at a guessed scale.

The scenes are the ISO 8583 simulator's own: approve and partial approval
(`000`), decline for insufficient availability (`051`), decline for a frozen
card (`062`), decline for a lost card (`041`) and a slow response (`091`),
each answering with the external card transaction response code.

`POST /v1/sandbox/cards/iso20022/simulate` builds the request and response
documents, validates both with the simulator's own structural check and
records what it scripted. It answers only where the sandbox feature gate is on
and behind `bank8:payments:sandbox:write`; the module sits under the exposure
guard.

**The outbound scheme simulator** (`scheme_simulator`, SIM-6). The simulator
plays the receiving scheme for a transfer the bank sends out: a domestic
transfer, a cross-border transfer and a real-time payment. It is pure and
deterministic and answers in the ISO 20022 messages the service already
implements - `pain.001` is the outgoing initiation, `pacs.008` what the
scheme receives and relays, `pacs.002` the payment status report carrying the
ISO 20022 transaction status (`ACSC`, `ACSP`, `PDNG`, `RJCT`), and `pacs.004`
the return when the scheme sends the money back.

Each document is the shape the service's own validators read (`Document.
FIToFIPmtStsRpt` with `GrpHdr.MsgId` and `TxInf`; `Document.CdtTrfTxInf` with
the UETR; `Document.PmtRtr` with its reason code), so a simulated
acknowledgement validates against the same rules a live scheme's would, and a
rejection may be accompanied by the return of the money.

`POST /v1/sandbox/schemes/simulate` builds the acknowledgement (and the return
when a rejected answer names a reason), validates it with the service's own
check and records what it scripted. It answers only where the sandbox feature
gate is on and behind `bank8:payments:sandbox:write`; the module is marked
`SIMULATED` and sits under the exposure guard.

**The device wallet token simulator** (`wallet_token_simulator`). The
simulator plays the two outside parties of EMV payment tokenisation: the
token requestor (the wallet on the device, asking for a token) and the
token service provider (the party that issues the token and the payment
account reference the token resolves to). It is pure and deterministic, and
it sits under the exposure guard like the ISO 8583 simulator.

The script follows the specification's message flow: a token request names
the card, the requestor's identifier and the device kind (`phone`, `watch`,
`tablet`, `wearable`); the issuer decides eligibility (an active card is
eligible, a frozen, cancelled or unknown card is not); an eligible card is
issued a token in the `active` state with a token reference and a payment
account reference (PAR). The token reference is derived from the card, the
requestor and the token's position on the card, so a re-provision after a
delete or a second wallet yields a different token. The PAR is derived from
the card alone: it is the stable id behind the PAN that every token for that
card shares, as the specification defines it. The token lifecycle is
`active <-> suspended` and `* -> deleted`, forward-only: a deleted token is
never reinstated, and a request for the state the token is already in is not
a transition.

The simulator holds no authority of its own. The sandbox handler owns the
card gate (the card must exist in the caller's environment and be active),
records the issued token in `payments.card_tokens` (the same row a real token
service provider's issuance produces) and answers the refusal for an
ineligible card rather than inventing a token. The route sits behind the
sandbox feature gate and `bank8:payments:sandbox:write`.

**The ISO 8583 authorization simulator.** The simulator plays the card
network: it is the outside party that asks the switch for a decision,
so the authorization path can be exercised without a real one. It lives
behind the sandbox feature gate, is marked as simulated, and never
reaches live traffic.

The service had no ISO 8583 codec before this simulator: `iso8583.rs`
maps an already-parsed message into ISO 20022 and reads no bytes. The
simulator therefore brings its own codec (`iso8583_wire`), a pure and
deterministic encoder and decoder for the 1987 edition in ASCII:

- a 4-character message type indicator (`0100` request, `0110`
  response, `0120` advice, `0130` its response, `0400` reversal, `0410`
  its response, `0220` presentment, `0230` its response);
- a primary bitmap of 8 bytes, carried as 16 hex characters, with one
  bit per field present among fields 2 to 64; a secondary bitmap is
  carried only when field 1 is set, and the simulator carries none;
- fixed-length fields verbatim, and variable-length fields with the
  standard's own length prefix (two digits for field 2, three for field
  4). The codec encodes exactly the fields it declares and refuses any
  other field rather than guessing its width.

Encoding and decoding are inverses: a message decoded and encoded
again reproduces its bytes exactly, which is the conformance the
simulator's golden fixtures assert. A malformed message - a short
bitmap, a length prefix that overruns its field, a truncated fixed
field - is refused rather than repaired.

A real network names a card by its primary account number. The switch
names a card by its id, and this service stores the account number only
encrypted, so the simulator does not turn one into the other. Its
messages carry the account number as the wire format requires, and its
sandbox request carries the card id with it, as an issuer's
account-number directory would supply. A request that names no card
is refused.

Scripted outcomes, each answering with a response code from the
published set: approve (`00`), partial approval (`00`, for the approved
amount), decline for insufficient availability (`51`), decline for a
frozen card (`62`), decline for a lost card (`41`), and a slow response
that must time out (`91`). The simulator builds the request, hands it
to the switch, and decodes the switch's answer into a response message
- so the round trip exercises the codec against the real path.

**Transfers to a payee.** `POST /v1/transfers` sends money from the caller's
own ledger account to a payee, choosing the scheme the transfer rides:
`sepa_ct`, `sepa_instant`, `domestic` or `cross_border` - the payment systems
this service already speaks (its configuration packs declare the SEPA
Credit Transfer and SEPA Instant/TIPS flows, the domestic B8 credit transfer
and SWIFT). A scheme the service does not implement is refused rather than
accepted and then dropped.

The currency is REQUIRED and never defaulted: the instruction names the
currency the amount is in, a three-letter code, and a euro transfer is not
sent on the domestic scheme. A transfer in a currency the caller did not name
could leave the payer's account in the wrong one.

The money movement is one ledger posting: the payer's account is debited and
the chosen scheme's clearing account - the ledger's seeded internal
`clearing` account for that denomination - is credited, in the transfer's own
currency. That is the only money this service moves; the scheme's own
settlement is the scheme's work. The payer's account is bound to the caller
by the ledger's owner-match read: a customer transfers only from an account
they own, and someone else's account is answered not-found like an unknown
one. A service (m2m) caller may name any account, as it acts for the bank.

The transfer is recorded first (`payments.transfers`, pending) and answered
`posted` only when the ledger accepted the posting; a refused or unreachable
ledger leaves it `failed` with the reason and answers 502. A repeated
idempotency key returns the recorded transfer and moves no second money. The
events `bank8:payments:transfer:{created,posted,failed}` ride the outbox.

A ledger posting now takes its denomination from the accounts it moves
between: omitted, it is the debit account's (the credit account's must
agree); given, it must agree with both - a posting in a currency an account
is not held in would open a second balance beside the real one.

**Schedules and the maintenance sweep.** The service declares its
maintenance schedules (`authorisation_expiry_check` among them) with a
`target_config` naming `/v1/internal/schedules/trigger`, but the
platform's Cron posts a fire to `{internalPath}/schedules/run` with
`schedule_type` in the body. The service serves that contract at
`POST /v1/internal/schedules/run`: it dispatches on `schedule_type` to
the service's own sweeps, and answers a type it does not know with a
clear refusal instead of running the wrong one. The
`authorisation_expiry_check` fire runs two bounded passes in one go:
the presentment-expiry sweep and the reconciliation sweep, both
idempotent, and answers both results.

The fire arrives with Sentin8:Cron's workload certificate and no bearer
token (the TLS handshake IS the identity), so the internal schedule route
authenticates through the bearer-first certificate fallback
(`auth::verify`) and the `sentin8:cron` workload is granted the
`bank8:payments:instructions:write` scope the route checks.

**Customer notices** (`notices`). The customer is told, in plain words,
about each decision and each capture, through the messages page they
already have: the notice is a Sentin8:Post message addressed to the
customer's auth user, so it lands in the same inbox the app reads
(`GET /proxy/post/v1/messages?mine=true`). Nothing here is a second
inbox.

The recipient is resolved from the card's holder (`cardholders`) to the
customer (`ledger.customers`, the service's one declared cross-schema
read), then addressed by auth user id or email. The read runs under the
service's own context (`m2m` with `holder:view-all`): the notice is
addressed by the platform, so it finds the holder whatever card or
network raised the decision.

The switch workload presents its certificate to Post
(`sentin8:post:write`, the same token-free identity every other outbound
call on this path uses), and the body carries the env. The notice rides
a bounded call with the switch's budget and is never fatal: the
decision or the capture is already recorded and settled before the notice
runs, so an outage, a refusal or a missing certificate leaves the
decision standing and the notice skipped, and the authorization record
remains the audit truth. A repeated reference (a recorded answer or a
recorded capture) sends no second notice.

The wording is plain: what happened to the purchase, what it means for
the customer and what they can do. No ISO codes, no reason tokens, no
account numbers. A decline names why in the customer's words and says
that nothing was charged; a capture for less than approved announces the
released difference.

The two notices here are the decision and the capture. A band change on a
credit line is the lending engine's event (it owns the bands), so its
notice is raised there, through the same Post inbox.

## 3. Data Model

55 domain tables in the service's own schema `payments` (all
env-scoped, FORCE-RLS via `payments.enable_rls()`), plus the
producer tables `payments.outbox` / `payments.audit_journal` in the
same schema. Complete inventory by family:

| Family | Tables |
|---|---|
| Instructions | `instructions` (state machine, idempotency_key, input/output JSONB, step_results), `instruction_batches`, `instruction_files`, `instruction_file_specifications` + `_versions` |
| Payments | `payments` (scheme result records) |
| Logics | `logics`, `logic_versions` (WASM migration path) |
| Routing | `payment_instruments`, `account_links`, `rule_instruments`, `on_us_routes` |
| Authorisations | `card_authorisations` (the authorization switch's record: outcome, decision, hold, `hold_synced`, `draw_state`, `draw_posting_id`, `settlement_account_id`, capture) |
| Cards | `cardholders` (holder-scoped), `cards` (LVT/ATC accumulators), `card_products`, `card_product_account_ranges`, `card_tokens`, `card_sessions`, `card_orders`, `card_order_batches`, `threeds_records`, `sandbox_simulations` |
| Mandates | `mandates` (amount_limit), `payees` |
| Rules | `rules`, `rule_versions`, `rule_sets`, `rule_set_versions`, `rule_set_rules` |
| Parameters | `parameters`, `parameter_values` |
| Integrations | `integrations`, `integration_versions`, `initiation_apps` |
| Cores | `cores`, `core_versions`, `account_ranges` |
| Config library | `templates`, `template_versions`, `template_presets`, `dashboards`, `dashboard_versions`, `payments_config_packs` |
| Directories | `membership_directories`, `membership_directory_versions` |
| Time | `business_day_definitions`, `calendars`, `scheduled_payments` |
| Workflow | `manual_decisions`, `tasks` |
| Files | `files` (ISO archives, confirmations - payload in Storage) |
| Audit | `audit_events` (OCSF-shaped) |
| Producer | `payments.outbox`, `payments.audit_journal` (same schema, FORCE-RLS) |

Core relationships:

```mermaid
erDiagram
    instructions ||--o{ payments : "produces"
    instructions }o--|| logics : "executes"
    logics ||--o{ logic_versions : "versions"
    instructions ||--o{ instruction_batches : "batched"
    instruction_batches }o--|| instruction_files : "carried by"
    instruction_files }o--|| instruction_file_specifications : "formatted by"
    payments }o--|| payment_instruments : "routed via"
    payment_instruments }o--|| account_links : "linked to"
    account_links }o--|| cardholders : "held by"
    cardholders ||--o{ cards : "owns"
    cards }o--|| card_products : "typed by"
    card_products ||--o{ card_product_account_ranges : "BIN ranges"
    cards ||--o{ card_tokens : "tokenized"
    cards ||--o{ threeds_records : "challenged"
    cards ||--o{ card_authorisations : "authorised by"
    cards ||--o{ card_sessions : "sessions"
    card_order_batches ||--o{ card_orders : "batched"
    mandates }o--|| payment_instruments : "draws on"
    rules ||--o{ rule_versions : "versions"
    rule_sets ||--o{ rule_set_versions : "versions"
    rule_set_versions ||--o{ rule_set_rules : "contains"
    parameters ||--o{ parameter_values : "values"
    integrations ||--o{ integration_versions : "versions"
    cores ||--o{ core_versions : "versions"
    cores ||--o{ account_ranges : "ranges"
    templates ||--o{ template_versions : "versions"
    dashboards ||--o{ dashboard_versions : "versions"
    manual_decisions }o--|| tasks : "decides"
    membership_directories ||--o{ membership_directory_versions : "versions"
    scheduled_payments ||--o{ payments : "occurrences"
    on_us_routes }o--|| cores : "target"
```

**Instruction state machine** (mirrored by the worker's predicate):

```mermaid
stateDiagram-v2
    [*] --> pending : create (idempotent)
    pending --> processing : execute / embedded-worker re-drive
    processing --> awaiting_decision : manual decision step
    awaiting_decision --> processing : approve/reject
    processing --> completed : all steps done
    processing --> failed : step error
    pending --> cancelled : cancel request
    processing --> cancelled : cancel request
    completed --> [*]
    failed --> processing : retry (guarded)
    cancelled --> [*]
```

## 4. API Surface

All 90 utoipa-declared endpoints by family with gates (Shield step-5
targets; `security()` annotations declare the scope per endpoint):

| Family | Endpoints | Gate |
|---|---|---|
| Instructions | `GET/POST /v1/instructions`, `POST /v1/instructions/initiate`, `GET …/{id}`, `POST …/{id}/process|retry|cancel|repair`, `POST /v1/instructions/bulk-retry`, `GET /v1/payment-statuses` | `bank8:payments:instructions:read` / `:write` |
| Payments | `GET /v1/payments`, `GET …/{id}` | `bank8:payments:payments:read` |
| Logics | `GET/POST /v1/logics`, `GET …/{id}`, `POST …/{id}/migrate-wasm` | `bank8:payments:logics:read` / `:write` |
| Routing | `/v1/payment-instruments`, `/v1/account-links` (CRUD), `/v1/on-us/routing` | `bank8:payments:cards:*` / instruments |
| Rules engine | `GET/POST /v1/rules`, `POST …/{id}/publish`, `POST /v1/rules/attach-to-instrument|detach-from-instrument`, `/v1/rule-versions` + `/{id}/retry`, `/v1/rule-set-versions` + `/{id}/retry`, `/v1/rule-sets` | `bank8:payments:rules:read` / `:write` |
| Parameters | `/v1/parameters`, `/v1/parameter-values` + `/{id}` | `bank8:payments:parameters:read` |
| Integrations | `/v1/integrations` + `/{id}`, `/v1/integration-versions` + `/{id}/retry`, `/v1/integrations/callback/{token}`, `/v1/integrations/payment-initiation-apps` | `bank8:payments:integrations:read` / `:write` |
| Cores | `/v1/cores` + `/{id}`, `/v1/cores/{id}/balance-endpoint`, `/v1/core-versions`, account-ranges | `bank8:payments:cores:read` / `:write` |
| Cards | `GET/POST /v1/cards`, `GET /v1/cards/{id}`, `…/profile`, `/v1/cards/cardholders/{id}` + `/cards`, `/v1/cards/products/{id}` + `/account-ranges|add-account-ranges|remove-account-ranges`, `/v1/cards/issuance/issue|{id}/replace|get-details|get-pin|update-pin|reset-lvt|reset-pin-attempts`, `/v1/cards/sessions/initiate`, `/v1/cards/card-tokens/{id}`, `/v1/cards/3ds-records/{id}`, `/v1/cards/card-orders`, `/v1/cards/card-order-batches`, `POST /v1/cards/{id}/reveal`, `POST /v1/cards/{id}/digital-twin`, `POST /v1/cards/digital` | `bank8:payments:cards:read` / `:write`, `bank8:payments:issuance:read` / `:write`, `bank8:payments:cardholders:write` |
| Mandates | `GET/POST /v1/mandates` + `/{id}` | `bank8:payments:mandates:read` / `:write` |
| Payees | `/v1/payees`, `/v1/payees/{id}`, `/v1/payees/search` | mandates-family |
| Transfers | `POST /v1/transfers` (send to a payee with a scheme), `GET /v1/transfers`, `GET /v1/transfers/{id}` | `bank8:payments:transfers:read` / `:write` | `bank8:payments:transfer:{created,posted,failed}` |
| Files | `GET/POST /v1/files`, `GET …/{id}`, `POST …/{id}/submit`, `/v1/instruction-files`, `/v1beta/instruction-files/initiate` | `bank8:payments:files:read` / `:write` |
| Authorization switch | `POST /v1/authorisations` (the hot path), `GET /v1/authorisations/{ref}` (by network reference), `GET /v1/cards/{id}/authorisations` (a card's history), `POST /v1/authorisations/{ref}/capture` (presentment: settle an approved authorization at its settled amount) | `bank8:payments:authorisations:write` / `:read` |
| File specs | `/v1/instruction-file-specifications`, `/v1beta/instruction-file-specification-versions` + `/validate` | files-family |
| Tasks/decisions | `GET /v1/tasks` + `/{id}`, `POST …/{id}/claim|approve|reject`, `GET/POST /v1/manual-decisions` + `/{id}`, `POST …/{id}/submit` | decisions-family |
| Config library | `/v1/templates` + `/{id}/versions|publish`, `/v1/dashboards` + `/{id}/versions`, `/v1/config-packs`, `/v1/app/template-versions|template-presets|dashboard-versions` + `/validate`, `/v1/business-day-definitions`, `/v1/calendars`, `/v1/membership-directory-versions`, `/v1/membership-directory-records/search`, `/v1/records/search` | templates/dashboards/parameters scopes |
| Recurring | `/v1beta/scheduled-payments` + `/{id}` + `/fast-forward` | mandates-family |
| Sandbox | `/v1/sandbox/cards|credit-transfers|fedwire|swift-agi/simulate`, `/v1/sandbox/instructions/{id}/resume`, `/v1/sandbox/scheduled-payments/{id}/fast-forward` | sandbox surface |
| Self-describing | `GET /v1/allowed-endpoints`, `/v1/roles`, `/v1/users`, `/v1/audit`, `/v1/metrics`, `/v1/openmetrics/metrics|federate` | `bank8:payments:audit:read`, `:metrics:read`, `:openmetrics:read` |
| Health | `GET /v1/health` | none |

Internal (M2M proxy-back, the Flow contract):

| Endpoint | Caller | Contract |
|---|---|---|
| `POST /v1/internal/steps/execute` | Sentin8:Flow | domain step functions (MatchPaymentInstrument, Sentin8CorePostings, scheme calls, …) - step-5-gated, env from workflow |
| `GET/PATCH /v1/internal/instructions/{id}` | Flow / embedded worker | guarded state reads/updates |
| `GET /v1/internal/{payments,payment-instruments,account-links,parameters,rules,integrations}/{id}` | Flow steps | data access for step execution |
| `GET /v1/internal/cards/{id}` / `GET /v1/internal/cards/{id}/velocity` | a composed credit-decision workload | instrument lookup, and the authorization-decision inputs in one read: lifecycle state + LVT/ATC counters. Reads only - no authorization policy lives here; the decision is the caller's product |
| `POST /v1/internal/authorisations/expire` | Cron/scheme callbacks | authorisation expiry sweep |
| `POST /v1/internal/schedules/run` | Sentin8:Cron | the platform's proxy-back fire (`schedule_type` in the body): dispatches to the service's own maintenance sweeps; an unknown type is refused, never run as another |

Outbound calls this service makes as a workload (CERTFREE-4V: the
certificate presented in the TLS handshake is the identity; the
enroll-published grants in `registration.rs::M2M_GRANTS` authorize the
scope). Every call is bounded; the switch's deadline is one budget
shared across the whole authorization path:

| Call | Workload | Target | Contract |
|---|---|---|---|
| `POST /v1/authorisations` on Bank8:Lending | `bank8-payments-switch` | the credit decision | `bank8:lending:credit:decisions:write`; idempotent per `(line, external_ref)`; answers with the decision and the certificate it read |
| `POST /v1/holds` and `DELETE /v1/holds/{id}` on Bank8:Ledger | `bank8-payments-switch` | the reservation | `bank8:ledger:holds:write`; idempotent per `(account, reason, external_ref)`; the hold is what consumes the limit. A hold is released in full and only in full, which is why capture releases and re-places to settle at a lower amount |
| `POST /v1/postings` on Bank8:Ledger | `bank8-payments-ledger` | money movement | the posting steps' existing transport |

Admin/SDUI: `/v1/admin/ui/{page}` + `/v1/admin/{resource}` (policy-sets/
relations/attributes shared pages + payments data plane).

**The card book (BRD-14).** `GET /v1/admin/card-book` is the operator view of
the card book: every authorization with the decision it read, the certificate
that decision enforced, the hold that reserved it and the capture that settled
it (or its capture state when none did). It is served as the `card-book` SDUI
page (`GET /v1/admin/ui/card-book`) so the operator console renders it like
every other admin page, gated on `bank8:payments:payments:read`.

**The admin data plane reads the environment the operator is on.** The
`/v1/admin/{resource}` reads resolve their tenant through one helper: the
explicit `x-sentin8-target-env-id` carrier first (through `resolve_request_env`,
so crossing still needs an admin scope), then the TLS-injected
`X-Sentin8-Env-Id`, then the token env. A staff console signs its operator in
at the staff auth, so the token carries the staff env; the browser is on the
customer env, and the injected env header is the env whose rows the console
manages. Every read runs inside a transaction: `set_tenant_context` is
transaction-local, so a read on an autocommit connection sees no rows under
FORCE RLS.

**Event families** (family `payments`, DBX producer path): the
`ResourceType` catalogue drives `bank8:payments:{resource}:{operation}`
events for all 25 resource types - `instruction`, `payment`,
`instruction_logic`, `payment_instrument`, `account_link`, `card`,
`cardholder`, `card_order`, `three_ds_record`, `core`, `core_version`,
`file`, `instruction_file`, `integration`, `integration_version`,
`manual_decision`, `membership_directory`, `parameter`, `rule`,
`rule_set`, `rule_version`, `rule_set_version`, `template`,
`template_version`, `dashboard` - each with `created`/`updated`
operations plus the specific flows (`instruction:retried`, `:cancelled`,
`:repaired`, `instruction_logic:wasmmigrated`, `cards:encrypted`).

```mermaid
sequenceDiagram
    participant H as handler (domain tx)
    participant O as payments.outbox
    participant R as shell relay
    participant B as Sentin8:Bus
    participant W as embedded worker
    H->>O: emit_event_tx (same-tx, publisher token)
    O-->>R: NOTIFY payments_outbox_changed
    R->>B: POST /v1/produce (M2M, idempotency_key = row id)
    B-->>W: SSE push bank8:payments:instruction:*
    W->>W: terminal-state skip (idempotent)
    W-->>B: ACK
    Note over B,R: produce failure → attempts+1, ≤10, then manual replay
```

## 5. Cross-Cutting Concerns

- **Auth**: platform pipeline; step 5 Shield gate on every handler;
  the proxy-back endpoints verify the Flow/Func M2M bearer and
  cross-check the workflow env.
- **Tenant**: token claims + RLS context per connection; explicit
  `WHERE env_id` clauses everywhere. A peer service calling on a tenant's
  behalf names the tenant on the platform tenancy contract
  (`x-sentin8-target-env-id`); the handlers resolve it through
  `resolve_request_env` (the caller's own env when absent, a
  certificate-authenticated workload or an admin scope may cross, a
  malformed target is 400). The tenant is DATA on the request, never
  derived from a hostname. The admin data plane follows the ledger's rule:
the TLS-injected `X-Sentin8-Env-Id` names the environment a staff console
manages (unless the host maps to the SYSTEM env), so a staff-auth token reads
the browser's env rather than the staff env.
- **Idempotency**: instruction `(env_id, idempotency_key)` unique
  (duplicates return the original); outbox row id = produce key;
  state-machine guards make re-drive effectively-once.
- **Audit**: `audit_events` (OCSF-shaped) for domain audit +
  `payments.audit_journal` pushed to Sys by the shell pusher
  (`payments-audit` workload).
- **Feature gates**: availability (503) vs authorization (403) are
  separate - feature flags gate availability, Shield gates access.
- **Drain/TLS**: platform-standard (health gauge + in-process PQ-TLS).

## 6. Failure Modes & Recovery

```mermaid
flowchart TD
    I["POST /v1/instructions"] -->|"Flow create fails"| AB["no commit - 5xx<br/>client retries (idempotent)"]
    I -->|"commit ok"| ST["instruction pending/processing"]
    ST -->|"worker event lost (Bus outage)"| ROW["outbox row unrelayed"]
    ROW --> RELAY["relay retry ≤10 → produce"]
    ST -->|"step fails"| FAILED["state=failed + error_message"]
    FAILED -->|"retry"| PROC["re-drive via Flow (guarded)"]
    ST -->|"poison event"| DLQ["Bus DLQ after max_retries"]
    DLQ --> REPLAY["manual replay"]
    DEC["manual decision"] -->|"timeout"| INTERRUPT["interruption handling"]
```

- **Crash mid-transaction**: domain + outbox rows roll back together.
- **Flow outage at creation**: request fails, nothing committed.
- **Step failure**: state=failed with reason; retry re-drives via the
  embedded worker → Flow `retry_workflow`.
- **Malformed or non-instruction event**: acknowledged and skipped - a
  message that carries no `resource_id` is never nacked into a retry loop.
- **Worker task death**: messages stay pending in the consumer group;
  redelivery after process restart.

## 7. Concurrency & Performance Model

- **Background tasks**: shell owns the relay + journal pusher; the
  service spawns the embedded re-drive worker (one SSE consume loop on
  the `payments` family).
- Capped pool (≤3) shared by the API and the embedded worker - the
  worker adds no second pool (the merge removed the standalone binary's
  pool; the platform stat merge is the precedent).
- Hot paths: instruction state updates (single-row, indexed on id +
  state), routing lookups (payment instruments by
  `bank_identifier`/`instrument_identifier` indexes), rule evaluation
  (versioned rules loaded per instruction).
- LVT/ATC accumulators update via single-column guarded UPDATEs (no
  read-modify-write races).

## 8. Invariants, Insecure-Defaults Rejected, Unsafe Rationale

- Terminal instruction states are immutable; every transition is
  state-machine-guarded.
- Drafts never execute: only published rule/logic/integration versions
  are eligible for instruction routing.
- Money is never float; card session crypto uses the documented
  deterministic placeholder layer (production HSM integration is a
  deployment concern, not code).
- The API and the embedded worker share the terminal-state predicate via
  the same guarded-SQL contract (one crate now - the two can't drift).
- No `unsafe` code.
- **Every card lifecycle action is recorded, and it names its actor.** A
  state change writes the audit row AND its outbox event inside the same
  transaction as the `cards` update, so a crash cannot leave a transition
  without its history. The audit row carries `actor_user_id` and a detail
  payload `{from, to, actor}`, and the event (`card:activated`, `frozen`,
  `unfrozen`, `created`) lets the surfaces that watch a card (notices, the
  customer app, the operator view) react without polling. A history that
  says only "when" answers none of the questions a dispute asks.
- **A card's details are revealed to their owner only, and every reveal is
  journaled.** `cards` row security scopes by environment, not by
  cardholder, so the service layer binds a single card to its owner: a
  customer may read and reveal only a card whose cardholder belongs to
  them, and a card that belongs to someone else answers NOT FOUND, never
  FORBIDDEN. The reveal is a POST with a journal row committed in the same
  transaction as the read it describes, and the row holds the masked
  number only. The response is never cached. The journal's `details` column
  is `jsonb`: the row binds the JSON value, never its string form (a string
  binding fails the insert with a column type mismatch and the reveal
  answers 500).
- **A customer's card list is their own.** `cards` row security scopes by
  environment, so `GET /v1/cards` binds the list to the caller's own
  cardholders for a holder caller: a customer never receives another
  customer's cards, masked or not. Staff and M2M callers, who work the
  environment, see it whole. The service-layer filter mirrors the reveal's
  rule, so the same owner test governs every card read. The handler stamps
  the EXTENDED tenant context (carrying the auth user id): the holder's
  subquery on `cardholders` is itself holder-scoped, and the plain setter
  left that id NULL, so a customer with cards was shown an empty list.
- **A card's form factor is a column of its own.** `POST /v1/cards` derives
  `form_factor` (`physical` when `card_type` is `physical`, `digital`
  otherwise) rather than leaving it to the DB default; without it a physical
  card was stored as `digital`, so the cards page labelled it a digital card
  and its digital twin was refused as not-a-physical-card.
- **The card key is a secret reference, never a stored value.** The
  service holds the NAME of its card key and resolves the value from the
  platform secret store at the moment of use, authenticated by its own
  workload identity. No repository artifact and no plain environment
  setting carries the key. The first use in an environment creates it,
  under a transaction advisory lock so that a key is created once: a
  second creation would write a new version and leave every card already
  encrypted unreadable. An unavailable key is a refusal, never a fallback.
- **One physical card has one digital twin.** A twin copies the physical
  card's encrypted number without decrypting it, and a partial unique
  index admits at most one twin per physical card.
- **The authorization switch never approves without a hold, and never
  holds without a decision.** The approval answer is assembled only
  after the ledger confirms the reservation, and the ledger is called
  only after the credit engine approved. The record carries the
  decision id, the certificate id and the hold id, written in the same
  transaction as the audit row and the event, so a crash cannot leave an
  approval without its evidence or a hold without its record.
- **A slow authorization declines.** One deadline bounds the whole path
  and each downstream call receives only the time that remains. The
  timeout-decline is recorded with its reason, so the rate is a
  measurable number and not a story.
- **A repeated reference answers once.** `(env_id, external_ref)` is
  unique on the authorization record; a re-send reads the recorded
  answer and neither decides nor holds again.
- **The reservation after capture is exactly what was settled.** The
  ledger releases a hold in full, so capture releases the
  authorization hold and places a capture hold for the settled amount
  under its own reference. The record's capture state is guarded, so a
  capture retried after a crash converges on `captured` rather than
  releasing twice or holding twice, and a presentment for more than was
  approved is refused with the hold untouched.
- Rejected defaults: shadow-writing ledger balances; per-handler scope
  checks (step 5 is the only gate); unauthenticated internal endpoints;
  a lifecycle change with no audit row or with an unattributed actor; a
  card key held as a value; a reveal without a journal row; an approval assembled before the hold
  is confirmed; an unbounded call on the authorization path; a second
  decision for a repeated reference.

## 9. Testing Strategy

```mermaid
graph TD
    U["Unit - pure logic<br/>state machine, ISO payload parsing,<br/>rule engine, routing extraction,<br/>config defaults, SDK contracts"] --> I["Integration<br/>posting-type model, event naming,<br/>feature gates, policy suites<br/>(engine semantics + mirror parity)"]
    I --> E["E2E - e2e-ts via BFF proxy<br/>instruction lifecycle incl.<br/>worker re-drive"]
```

- **Unit** (425 tests): the money/path logic is pure-function tested -
  state machine transitions, ISO 20022 payload handling, rule
  evaluation, routing extraction.
- **Integration**: posting-type model, event-stream naming + publisher
  identity, the 15 feature gates, policy wiring suites.
- **The authorization switch**: the path's decisions are pure functions
  over an injected clock, so the rules are tested without a network -
  the card-state gate, the deadline arithmetic (a slow decision
  declines, a slow hold declines, an approval that arrives after the
  deadline is a decline), the repeated-reference short-circuit, and
  the answer assembly (no hold, no approval). A scripted decision
  source and a scripted ledger stand in for lending and the ledger, so
  the tests prove the switch's own behaviour and not the peers'.
- **The ISO 8583 simulator**: the codec is proven against an
  independent fixture - a published worked bitmap decodes to exactly
  the fields its source names - and by a byte-for-byte round trip, so
  a self-consistent mistake cannot pass. Every scripted scene is
  asserted to end in a response code the switch itself answers with.
  The scene script and the codec are unit-tested; the sandbox route
  that hands a message to the switch has not been exercised against a
  live switch, a signed-in caller and a real line.
- **Deliberately not tested**: live scheme-gateway calls (simulator
  adapters cover the paths), platform transport layers.

## 10. Open Questions

- **Production scheme certification (Visa DPS, MDES, SWIFT) is external by
  design** - closed as a code question. The adapter seams (versioned
  `integrations` published per scheme, simulator parity) are the
  certification inputs; the vertical's remaining deliverable is a
  certification runbook (register an integration version, point it at a
  scheme test bed, collect evidence) so tenants can drive it.
- ~~File processing~~ - **implemented** (design §10): `submit` marks the
  file `processing`, creates the batch shell, and triggers the per-file
  Flow debatch workflow (`logic_id: file-debatch`, `correlation_id =
  file_id`) whose step proxies back into
  `POST /v1/internal/files/debatch` to chunk the batch and mark the file
  `processed`; the step is idempotent on the terminal-file guard, so a
  workflow retry is a no-op.
- ~~`v1beta/scheduled-payments`~~ - **Cron wiring implemented** (design
  §10): `register_recurring_schedule` registers a real Cron schedule
  (`domain: payments`, `schedule_type: recurring-{instruction_id}`) whose
  fire proxies back into `POST /v1/internal/schedules/trigger` with the
  originating instruction's id; the Cron schedule id is persisted on the
  instruction for cancellation. The `v1beta` prefix stays until the
  recurring e2e spec lands (create → sandbox fast-forward → instruction +
  posting visible).

---

**Architecture & Design:** bank8:payments and its underlying concepts were designed by [Hamid Jahanzad](https://www.linkedin.com/in/hamidjahanzad/).
