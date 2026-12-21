// SPDX-FileCopyrightText: Copyright Logically Magic Inc. <hello@logicallymagic.com>
// SPDX-FileCopyrightText: Copyright Hamid Jahanzad <Hamid@Jahanzad.com>
// SPDX-FileCopyrightText: Copyright Contributors to the Bank8:Payments
// SPDX-License-Identifier: Apache-2.0

//! The authorization switch - the component that joins a card transaction
//! to the credit decision and the reservation (DESIGN.md "The authorization
//! switch").
//!
//! The switch is the inbound endpoint a network or an acquirer calls, and
//! it is the only place three services meet on the hot path: the card's own
//! state gates first, the credit decision is Bank8:Lending's, and the
//! reservation is a Bank8:Ledger hold. The switch itself decides nothing and
//! moves no money.
//!
//! The path's RULES are pure functions in this module, so every rule is a
//! test with no network behind it (DESIGN.md §9): the card-state gate, the
//! deadline arithmetic, and the assembly of the answer from what the peers
//! said. The live path in `handlers.rs` supplies the inputs.

use std::time::Duration;

use rust_decimal::Decimal;
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;
use uuid::Uuid;

// ── Response codes ─────────────────────────────────────────────────────────

/// The authorization path's deadline: the whole path, card read to answer.
/// A network waits this long and no longer; an answer that arrives after it
/// is a decline even if it would have been an approval.
pub const AUTH_DEADLINE: Duration = Duration::from_millis(800);

/// The maximum fraction of the deadline a single downstream call may
/// consume when it is the LAST call on the path: the answer must still be
/// assembled and persisted inside the budget.
const ANSWER_RESERVE: Duration = Duration::from_millis(150);

/// ISO 8583 response codes the switch answers with (the published code set,
/// the same vocabulary `cards::get_decline_recommendation` uses).
pub mod response_code {
    /// Approved.
    pub const APPROVED: &str = "00";
    /// Do not honor - the credit engine declined for its own reason.
    pub const DO_NOT_HONOR: &str = "05";
    /// Invalid transaction - the request itself is malformed.
    pub const INVALID_TRANSACTION: &str = "12";
    /// Insufficient funds - the available limit does not cover the amount.
    pub const INSUFFICIENT_FUNDS: &str = "51";
    /// Restricted card - frozen, locked out, or otherwise not usable.
    pub const RESTRICTED_CARD: &str = "62";
    /// Issuer or switch inoperative - a decision that did not arrive in time,
    /// or an unavailable dependency. The network may retry later.
    pub const ISSUER_INOPERATIVE: &str = "91";
    /// System malfunction - the switch could not complete the record.
    pub const SYSTEM_MALFUNCTION: &str = "96";
}

/// Why the switch declined. The vocabulary is the record's own, written
/// beside the response code so a customer notice can be plain words and a
/// dispute can read the cause.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum DeclineReason {
    /// The card is frozen (suspended) - the holder or the operator froze it.
    FrozenCard,
    /// The card is not in a state that may authorise (inactive, disabled,
    /// retired, not yet created).
    CardNotActive,
    /// The card, or the line it would spend against, does not exist here.
    UnknownCard,
    /// No credit line is configured for this card, so there is nothing to
    /// decide against.
    NoCreditLine,
    /// The credit engine declined on the collateral-driven limit.
    InsufficientFunds,
    /// The credit engine declined for a reason of its own (a frozen line, a
    /// band restriction, a policy the product enforces).
    DeclinedByCreditEngine,
    /// The credit engine did not answer in time. An approval that arrives
    /// late is still a decline.
    DecisionUnavailable,
    /// The credit engine approved, but the ledger refused or could not
    /// confirm the hold. No hold, no approval.
    HoldNotPlaced,
    /// The debit path could not post the debit to the customer's account:
    /// the ledger refused it, or did not confirm it in time. A debit that
    /// did not post is a decline, never an approval.
    DebitNotPosted,
    /// The request is malformed: a non-positive amount or a blank reference.
    InvalidRequest,
}

impl DeclineReason {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::FrozenCard => "frozen_card",
            Self::CardNotActive => "card_not_active",
            Self::UnknownCard => "unknown_card",
            Self::NoCreditLine => "no_credit_line",
            Self::InsufficientFunds => "insufficient_funds",
            Self::DeclinedByCreditEngine => "declined_by_credit_engine",
            Self::DecisionUnavailable => "decision_unavailable",
            Self::HoldNotPlaced => "hold_not_placed",
            Self::DebitNotPosted => "debit_not_posted",
            Self::InvalidRequest => "invalid_request",
        }
    }

    /// The response code the network receives for this reason.
    pub fn response_code(&self) -> &'static str {
        match self {
            Self::FrozenCard => response_code::RESTRICTED_CARD,
            Self::CardNotActive => response_code::RESTRICTED_CARD,
            Self::UnknownCard => response_code::INVALID_TRANSACTION,
            Self::NoCreditLine => response_code::INVALID_TRANSACTION,
            Self::InsufficientFunds => response_code::INSUFFICIENT_FUNDS,
            Self::DeclinedByCreditEngine => response_code::DO_NOT_HONOR,
            Self::DecisionUnavailable => response_code::ISSUER_INOPERATIVE,
            Self::HoldNotPlaced => response_code::ISSUER_INOPERATIVE,
            Self::DebitNotPosted => response_code::ISSUER_INOPERATIVE,
            Self::InvalidRequest => response_code::INVALID_TRANSACTION,
        }
    }
}

// ── The deadline ────────────────────────────────────────────────────────────

/// One deadline shared by the whole authorization path. Each downstream call
/// receives only the time that remains, so a slow first call cannot leave
/// the second unbounded (DESIGN.md rule 1).
#[derive(Debug, Clone, Copy)]
pub struct Deadline {
    started: std::time::Instant,
    budget: Duration,
}

impl Deadline {
    pub fn start(budget: Duration) -> Self {
        Self {
            started: std::time::Instant::now(),
            budget,
        }
    }

    /// The time left for a downstream call, less the reserve the answer
    /// itself needs. `None` when the path has run out of time.
    pub fn remaining(&self) -> Option<Duration> {
        let left = self.budget.saturating_sub(self.started.elapsed());
        // The last call on the path leaves room to persist and answer.
        left.checked_sub(ANSWER_RESERVE)
    }

    /// Whether the path is out of time.
    pub fn expired(&self) -> bool {
        self.budget.saturating_sub(self.started.elapsed()) < ANSWER_RESERVE
    }

    /// The time the path has taken so far.
    pub fn elapsed(&self) -> Duration {
        self.started.elapsed()
    }
}

// ── The debit path ─────────────────────────────────────────────────────────

/// The card product kind that makes a card a debit card. A card whose
/// product declares this kind spends the customer's own account and approves
/// on the spot; every other card takes the credit path.
///
/// The `card_products.type` column carries the product kind. A debit card
/// is `debit`; `credit` (or a product with no declared kind) is the credit
/// path, so an existing product keeps behaving exactly as before.
pub fn is_debit_product(product_type: Option<&str>) -> bool {
    matches!(
        product_type.map(str::trim),
        Some("debit" | "Debit" | "DEBIT")
    )
}

/// Rule of the debit path (DESIGN.md "The debit rail"): a debit
/// authorization debits the customer's own account and approves on the
/// spot. It never asks the credit engine and never places a hold against a
/// line - so a debit card with no line, and no credit decision, still
/// approves when the account holds the money.
///
/// The answer is decided here from the account's available balance alone:
/// `Ok` when the account covers the amount (the debit posts on the spot),
/// `Err(InsufficientFunds)` when it does not. The caller posts the debit and
/// only then returns the approval; a debit that could not post is a decline.
pub fn debit_verdict(amount: Decimal, available: Decimal) -> Result<Decimal, DeclineReason> {
    if amount <= Decimal::ZERO {
        return Err(DeclineReason::InvalidRequest);
    }
    if available < amount {
        return Err(DeclineReason::InsufficientFunds);
    }
    Ok(amount)
}

// ── The just-in-time top-up ───────────────────────────────────────────────

/// The funding policy a card product declares (DESIGN.md "The debit rail"):
/// when its debit account is short of a purchase, may the switch top the
/// account up from the customer's own places before it debits?
///
/// The POLICY IS DATA ON THE PRODUCT, never the switch's opinion: a product
/// that declares no funding policy leaves a short account short (it declines,
/// the way a plain debit card does). A product that declares one names the
/// ORDER the places are taken in - `least_yield_first` (take from where the
/// money earns least, so the best-yielding money stays invested) or
/// `most_yield_first` - and how old a rate may be before a place stops being
/// a source.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FundingPolicy {
    /// `least_yield_first` or `most_yield_first` - passed to the ledger
    /// untouched; the ledger owns the ordering.
    pub order: String,
    /// How old a confirmed rate may be, in hours, before the place is left
    /// out as unknown. `None` means the switch's default window.
    pub max_rate_age_hours: Option<i64>,
}

/// The order words the funding policy accepts. The ledger refuses anything
/// else; so does this, so a typo in a product's configuration is a refusal
/// and never a silent default.
pub const FUNDING_ORDERS: [&str; 2] = ["least_yield_first", "most_yield_first"];

/// Read the funding policy a card product declares out of its
/// `configuration` JSON.
///
/// The shape is `{"funding": {"order": "...", "max_rate_age_hours": N}}`.
/// `None` when the product declares none (a short balance declines). An
/// unknown order word is a refusal - the product is misconfigured and the
/// switch must not guess a direction.
pub fn funding_policy(
    configuration: Option<&serde_json::Value>,
) -> Result<Option<FundingPolicy>, String> {
    let Some(funding) = configuration.and_then(|c| c.get("funding")) else {
        return Ok(None);
    };
    if funding.is_null() {
        return Ok(None);
    }
    let order = funding
        .get("order")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .unwrap_or("");
    if !FUNDING_ORDERS.contains(&order) {
        return Err(format!(
            "unknown funding order '{order}'; expected one of {}",
            FUNDING_ORDERS.join(", ")
        ));
    }
    let max_rate_age_hours = funding.get("max_rate_age_hours").and_then(|v| v.as_i64());
    if let Some(h) = max_rate_age_hours {
        if h <= 0 {
            return Err(format!("max_rate_age_hours must be positive, got {h}"));
        }
    }
    Ok(Some(FundingPolicy {
        order: order.to_string(),
        max_rate_age_hours,
    }))
}

/// The shortfall a debit purchase needs before it can post.
///
/// Zero when the account covers the purchase: no top-up is owed. A positive
/// amount is what the customer's own places must supply. A non-positive
/// purchase is malformed, not a shortfall.
pub fn shortfall(amount: Decimal, available: Decimal) -> Result<Decimal, DeclineReason> {
    if amount <= Decimal::ZERO {
        return Err(DeclineReason::InvalidRequest);
    }
    Ok((amount - available).max(Decimal::ZERO))
}

/// One leg of a planned top-up: how much to move out of one place.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TopUpLeg {
    pub account_id: Uuid,
    pub amount: Decimal,
}

/// What the top-up turned the shortfall into.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TopUpPlan {
    /// The account already covers the purchase: nothing to move.
    NotNeeded,
    /// Move these legs from the customer's own places, in this order, then
    /// debit. The total must cover the shortfall for the purchase to stand.
    Funded {
        legs: Vec<TopUpLeg>,
        shortfall: Decimal,
    },
}

/// Plan the top-up from the legs the ledger answered for a shortfall.
///
/// The ledger has already ranked the places and planned the legs (it owns
/// the rate ordering); this function is the switch's rule on that answer:
/// the plan is usable only when the legs are non-empty and they cover the
/// shortfall IN FULL. A partial cover is not a top-up - the account would
/// still be short and the debit could not post, so the answer is "do not
/// debit", never "debit what we found".
pub fn plan_top_up(shortfall: Decimal, legs: Vec<TopUpLeg>) -> Result<TopUpPlan, DeclineReason> {
    if shortfall <= Decimal::ZERO {
        return Ok(TopUpPlan::NotNeeded);
    }
    let total: Decimal = legs.iter().map(|l| l.amount).sum();
    if legs.is_empty() || total < shortfall {
        return Err(DeclineReason::InsufficientFunds);
    }
    Ok(TopUpPlan::Funded { legs, shortfall })
}

// ── What the peers say ─────────────────────────────────────────────────────

/// The credit engine's answer to one authorization.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize, ToSchema)]
pub struct Decision {
    /// Lending's decision id.
    pub id: Uuid,
    pub outcome: String,
    /// The amount the engine approved; zero on a decline.
    pub approved_amount: Decimal,
    pub tranche: Option<String>,
    /// The engine's own decline reason.
    pub decline_reason: Option<String>,
    /// The certificate the decision enforced.
    pub certificate_id: Uuid,
}

/// What the switch learned about the card before asking anything.
#[derive(Debug, Clone)]
pub struct CardFacts {
    pub card_id: Uuid,
    pub cardholder_id: Uuid,
    /// `active`, `suspended`, `inactive`, `disabled`, `pending_creation`.
    pub status: String,
    /// The card product's kind (`card_products.type`), when the card carries
    /// a product. `debit` makes this a debit card - `is_debit_product` sends
    /// it down the debit path and no credit engine is asked.
    pub product_type: Option<String>,
    /// The card product's configuration (`card_products.configuration`). The
    /// debit path reads the funding policy a product declares out of it; a
    /// product that declares none leaves a short account short.
    pub configuration: Option<serde_json::Value>,
    /// The account the card was issued against (`cards.account_id`), when the
    /// issuer bound one. A debit card is bound to the customer's own account
    /// at issuance, so a debit purchase debits THAT account and refuses a
    /// purchase that names another; a card with no binding keeps the legacy
    /// per-request account.
    pub account_id: Option<Uuid>,
}

// ── The rules, as pure functions ───────────────────────────────────────────

/// Rule 6: only an `active` card reaches the decision. A `suspended` card
/// is a frozen one and declines before lending is asked.
pub fn card_gate(status: &str) -> Result<(), DeclineReason> {
    match status {
        "active" => Ok(()),
        "suspended" => Err(DeclineReason::FrozenCard),
        _ => Err(DeclineReason::CardNotActive),
    }
}

/// Rule 7's first half and rule 2: turn the credit engine's answer into the
/// path's next step. A decline ends the path (the ledger is never called);
/// an approval must still win its hold before it may be returned.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CreditVerdict {
    /// The engine approved `amount`, which the hold must now reserve.
    Approved { amount: Decimal, decision: Decision },
    /// The engine declined; the path ends with no hold.
    Declined(DeclineReason),
}

/// Interpret the credit engine's answer. The outcome vocabulary is
/// lending's (`approve`, `approve_partial`, `decline`).
pub fn interpret_decision(decision: &Decision) -> CreditVerdict {
    match decision.outcome.as_str() {
        "approve" | "approve_partial" => CreditVerdict::Approved {
            amount: decision.approved_amount,
            decision: decision.clone(),
        },
        "decline" => match decision.decline_reason.as_deref() {
            // Lending names the limit when the limit is the reason: the
            // stable token first, the legacy spellings after it.
            Some(reason)
                if reason.contains("insufficient_availability")
                    || reason.contains("insufficient_funds") =>
            {
                CreditVerdict::Declined(DeclineReason::InsufficientFunds)
            }
            _ => CreditVerdict::Declined(DeclineReason::DeclinedByCreditEngine),
        },
        // An answer the switch does not understand is never an approval.
        _ => CreditVerdict::Declined(DeclineReason::DecisionUnavailable),
    }
}

/// Rule 2: an approval is returned only after the ledger confirmed the hold.
/// A hold that was refused, or that did not arrive in time, turns the
/// approval into a decline; nothing is released because nothing was held.
pub fn confirm_hold(
    hold: Option<Result<Uuid, HoldError>>,
    deadline: &Deadline,
) -> Result<Uuid, DeclineReason> {
    match hold {
        Some(Ok(id)) => Ok(id),
        Some(Err(HoldError::InsufficientFunds)) => Err(DeclineReason::InsufficientFunds),
        Some(Err(HoldError::Refused(_))) | Some(Err(HoldError::Unreachable(_))) => {
            Err(DeclineReason::HoldNotPlaced)
        }
        // No answer before the deadline: a late hold would be a reservation
        // nobody records, so it is declined and never confirmed late.
        None if deadline.expired() => Err(DeclineReason::HoldNotPlaced),
        None => Err(DeclineReason::HoldNotPlaced),
    }
}

/// What the ledger said about a hold.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HoldError {
    /// The ledger's own availability check refused (balance less active
    /// holds does not cover the amount).
    InsufficientFunds,
    /// The ledger refused for any other reason (a mismatched denomination,
    /// a conflict on the idempotency key, an unknown account).
    Refused(String),
    /// The ledger could not be reached, or did not answer in time.
    Unreachable(String),
}

/// The assembled answer for one authorization.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct AuthorisationAnswer {
    /// The switch's record id.
    pub id: Uuid,
    /// The network's reference, echoed back.
    pub external_ref: String,
    pub card_id: Uuid,
    pub outcome: String,
    pub response_code: String,
    pub decline_reason: Option<String>,
    pub amount: Decimal,
    pub approved_amount: Decimal,
    pub denomination: String,
    pub decision_id: Option<Uuid>,
    pub certificate_id: Option<Uuid>,
    pub hold_id: Option<Uuid>,
    pub latency_ms: i32,
    /// Whether the credit engine has been told which hold reserved this
    /// approval. `Some(false)` marks a reference a later pass must sync;
    /// `None` means the answer was read back from the record, which does not
    /// carry the engine's state. An approval is settled before this is known,
    /// so neither value ever undoes one.
    #[serde(skip_serializing)]
    pub hold_synced: Option<bool>,
}

/// The answer for a decline the switch produced on its own (the card gate,
/// an invalid request, a missing line) - no decision was ever asked.
///
/// The id is the nil placeholder: this answer has no row yet. The record
/// written for it replaces the id, and only a record read back from the
/// database carries a real one.
pub fn local_decline(
    req: &AuthorisationRequest,
    reason: DeclineReason,
    latency_ms: i32,
) -> AuthorisationAnswer {
    AuthorisationAnswer {
        id: Uuid::nil(),
        external_ref: req.external_ref.clone(),
        card_id: req.card_id,
        outcome: "declined".into(),
        response_code: reason.response_code().into(),
        decline_reason: Some(reason.as_str().into()),
        amount: req.amount,
        approved_amount: Decimal::ZERO,
        denomination: req.denomination.clone(),
        decision_id: None,
        certificate_id: None,
        hold_id: None,
        latency_ms,
        // A decline placed no hold, so there is no reference to sync.
        hold_synced: Some(false),
    }
}

// ── The request ────────────────────────────────────────────────────────────

/// One authorization as a network asks for it.
///
/// The card is named by its id (the PCI-safe token every external system
/// uses for a card). The funding account and the credit line are issuer-side
/// configuration of the card's product: the ledger account the hold reserves
/// against, and the line the decision is asked for. The switch verifies
/// both belong to this tenant and never derives funding policy itself.
#[derive(Debug, Clone, Deserialize, Serialize, ToSchema)]
pub struct AuthorisationRequest {
    /// The network's reference for this transaction. The idempotency key: a
    /// re-send returns the recorded answer.
    pub external_ref: String,
    pub card_id: Uuid,
    /// The ledger account the hold reserves against (credit) or the
    /// customer's own account a debit is taken from (debit).
    pub account_id: Uuid,
    /// The credit line the decision is asked for. Absent for a debit card:
    /// a debit spends the customer's own account and has no line.
    #[serde(default)]
    pub line_id: Option<Uuid>,
    pub amount: Decimal,
    pub denomination: String,
    #[serde(default)]
    pub merchant: Option<String>,
    /// Where a debit purchase is paid to: the acquirer's settlement account.
    /// Ignored on the credit path, which settles through the draw on the
    /// capture. A debit card debits `account_id` and credits this account in
    /// one posting, and approves only once the posting is confirmed.
    #[serde(default)]
    pub settlement_account_id: Option<Uuid>,
}

impl AuthorisationRequest {
    /// Rule: the request must be well-formed before anything is read. A
    /// non-positive amount or a blank reference never reaches the card.
    pub fn validate(&self) -> Result<(), DeclineReason> {
        if self.amount <= Decimal::ZERO {
            return Err(DeclineReason::InvalidRequest);
        }
        if self.external_ref.trim().is_empty() {
            return Err(DeclineReason::InvalidRequest);
        }
        Ok(())
    }
}

// ── Capture and presentment ────────────────────────────────────────────────

/// Where an approved authorization stands on its way to settlement.
///
/// The record's `capture_state` column holds these names, and every
/// transition is a guarded UPDATE from the state named here, so two
/// presentments of one authorization cannot both move it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CaptureState {
    /// Approved and awaiting its presentment; the authorization hold is live.
    AwaitingPresentment,
    /// The authorization hold was released and the capture hold is not yet
    /// confirmed. The only state a crash can leave behind, and a retry
    /// converges from it.
    Releasing,
    /// Settled: the reservation is exactly the settled amount.
    Captured,
    /// No presentment arrived in time; the hold was released and nothing
    /// replaced it.
    Expired,
}

impl CaptureState {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::AwaitingPresentment => "awaiting_presentment",
            Self::Releasing => "releasing",
            Self::Captured => "captured",
            Self::Expired => "expired",
        }
    }
}

/// Why a presentment was refused. The hold is untouched in every case.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CaptureRefusal {
    /// The settled amount is not positive or exceeds what was approved.
    AmountOutsideApproval,
    /// The authorization is not awaiting a presentment: it was declined,
    /// it has already been captured, or it expired.
    NotAwaitingPresentment(CaptureState),
    /// No authorization carries this reference.
    UnknownAuthorization,
}

/// How a presentment settles an approved authorization. The ledger
/// releases a hold in full, so settling for less than was approved is
/// two ordered calls: release the authorization hold, then place a
/// capture hold for the settled amount.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CapturePlan {
    /// The settled amount equals the approved amount: there is no excess,
    /// so the authorization hold is kept and nothing is released.
    KeepHold,
    /// Release the authorization hold, which frees `excess`, and place a
    /// capture hold for the settled amount.
    ReleaseAndRehold { excess: Decimal },
}

/// Rule 1 and rule 3 of capture: the settled amount must sit inside the
/// approval, and only an authorization awaiting its presentment may be
/// captured. A refusal never changes the hold.
pub fn plan_capture(
    approved_amount: Decimal,
    settled_amount: Decimal,
    state: CaptureState,
) -> Result<CapturePlan, CaptureRefusal> {
    if state != CaptureState::AwaitingPresentment {
        return Err(CaptureRefusal::NotAwaitingPresentment(state));
    }
    if settled_amount <= Decimal::ZERO || settled_amount > approved_amount {
        return Err(CaptureRefusal::AmountOutsideApproval);
    }
    if settled_amount == approved_amount {
        return Ok(CapturePlan::KeepHold);
    }
    Ok(CapturePlan::ReleaseAndRehold {
        excess: approved_amount - settled_amount,
    })
}

/// The presentment window: an approved authorization with no capture older
/// than this expires and releases its hold. The same window as
/// `cards::AUTH_MAX_AGE`, in the standard library's `Duration` so it
/// compares against the path's own clock.
pub const PRESENTMENT_WINDOW: Duration = Duration::from_secs(7 * 24 * 60 * 60);

/// Rule 5 of capture: whether an approved authorization with no presentment
/// has run out of time and must release its hold.
pub fn presentment_overdue(age: Option<Duration>) -> bool {
    match age {
        Some(age) => age > PRESENTMENT_WINDOW,
        None => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn req(amount: &str) -> AuthorisationRequest {
        AuthorisationRequest {
            external_ref: "net-1".into(),
            card_id: Uuid::new_v4(),
            account_id: Uuid::new_v4(),
            line_id: Some(Uuid::new_v4()),
            amount: Decimal::from_str_exact(amount).unwrap(),
            denomination: "USD".into(),
            merchant: None,
            settlement_account_id: None,
        }
    }

    fn approved(amount: &str) -> Decision {
        Decision {
            id: Uuid::new_v4(),
            outcome: "approve".into(),
            approved_amount: Decimal::from_str_exact(amount).unwrap(),
            tranche: Some("securities".into()),
            decline_reason: None,
            certificate_id: Uuid::new_v4(),
        }
    }

    #[test]
    fn only_an_active_card_reaches_the_decision() {
        assert_eq!(card_gate("active"), Ok(()));
    }

    #[test]
    fn a_frozen_card_declines_before_anyone_is_asked() {
        assert_eq!(card_gate("suspended"), Err(DeclineReason::FrozenCard));
    }

    #[test]
    fn every_other_state_declines_as_not_active() {
        for s in ["inactive", "disabled", "pending_creation", "unknown"] {
            assert_eq!(card_gate(s), Err(DeclineReason::CardNotActive), "{s}");
        }
    }

    #[test]
    fn a_full_approval_carries_the_amount_to_hold() {
        let d = approved("25.00");
        match interpret_decision(&d) {
            CreditVerdict::Approved { amount, decision } => {
                assert_eq!(amount, Decimal::from(25));
                assert_eq!(decision.certificate_id, d.certificate_id);
            }
            other => panic!("expected an approval, got {other:?}"),
        }
    }

    #[test]
    fn a_partial_approval_holds_only_what_was_approved() {
        let mut d = approved("10.00");
        d.outcome = "approve_partial".into();
        match interpret_decision(&d) {
            CreditVerdict::Approved { amount, .. } => assert_eq!(amount, Decimal::from(10)),
            other => panic!("expected a partial approval, got {other:?}"),
        }
    }

    #[test]
    fn a_decline_from_the_limit_is_insufficient_funds() {
        let mut d = approved("0");
        d.outcome = "decline".into();
        d.approved_amount = Decimal::ZERO;
        d.decline_reason = Some("insufficient_availability".into());
        assert_eq!(
            interpret_decision(&d),
            CreditVerdict::Declined(DeclineReason::InsufficientFunds)
        );
        // The engine's token carries the sentence after it; the switch
        // still maps it to insufficient funds.
        d.decline_reason =
            Some("insufficient_availability: amount 999999 exceeds available 1958".into());
        assert_eq!(
            interpret_decision(&d),
            CreditVerdict::Declined(DeclineReason::InsufficientFunds)
        );
    }

    #[test]
    fn a_decline_for_another_reason_is_the_engines_own() {
        let mut d = approved("0");
        d.outcome = "decline".into();
        d.approved_amount = Decimal::ZERO;
        d.decline_reason = Some("line_frozen".into());
        assert_eq!(
            interpret_decision(&d),
            CreditVerdict::Declined(DeclineReason::DeclinedByCreditEngine)
        );
    }

    #[test]
    fn an_answer_the_switch_does_not_understand_is_never_an_approval() {
        let mut d = approved("25.00");
        d.outcome = "approved_by_someone".into();
        assert_eq!(
            interpret_decision(&d),
            CreditVerdict::Declined(DeclineReason::DecisionUnavailable)
        );
    }

    #[test]
    fn no_hold_no_approval() {
        let d = Deadline::start(AUTH_DEADLINE);
        let hold = Some(Err(HoldError::Refused("denomination mismatch".into())));
        assert_eq!(confirm_hold(hold, &d), Err(DeclineReason::HoldNotPlaced));
    }

    #[test]
    fn an_unreachable_ledger_is_a_hold_not_placed() {
        let d = Deadline::start(AUTH_DEADLINE);
        let hold = Some(Err(HoldError::Unreachable("connection refused".into())));
        assert_eq!(confirm_hold(hold, &d), Err(DeclineReason::HoldNotPlaced));
    }

    #[test]
    fn a_ledger_refusal_for_availability_is_insufficient_funds() {
        let d = Deadline::start(AUTH_DEADLINE);
        let hold = Some(Err(HoldError::InsufficientFunds));
        assert_eq!(
            confirm_hold(hold, &d),
            Err(DeclineReason::InsufficientFunds)
        );
    }

    #[test]
    fn a_confirmed_hold_is_returned() {
        let d = Deadline::start(AUTH_DEADLINE);
        let id = Uuid::new_v4();
        assert_eq!(confirm_hold(Some(Ok(id)), &d), Ok(id));
    }

    #[test]
    fn a_hold_that_never_answers_declines() {
        let d = Deadline::start(AUTH_DEADLINE);
        assert_eq!(confirm_hold(None, &d), Err(DeclineReason::HoldNotPlaced));
    }

    #[test]
    fn the_deadline_is_shared_and_runs_out() {
        let d = Deadline::start(Duration::from_millis(500));
        // Early on there is time left, less the answer reserve.
        let first = d.remaining().unwrap();
        assert!(first <= Duration::from_millis(350));
        assert!(first > Duration::from_millis(300));
    }

    #[test]
    fn the_deadline_expires_from_the_first_millisecond() {
        let d = Deadline::start(Duration::from_millis(100));
        // A budget smaller than the answer reserve is already expired.
        assert!(d.expired());
        assert!(d.remaining().is_none());
    }

    #[test]
    fn a_local_decline_names_no_decision() {
        let r = req("25.00");
        let a = local_decline(&r, DeclineReason::FrozenCard, 3);
        assert!(a.id.is_nil(), "a produced answer has no row yet");
        assert_eq!(a.outcome, "declined");
        assert_eq!(a.response_code, response_code::RESTRICTED_CARD);
        assert!(a.decision_id.is_none());
        assert!(a.hold_id.is_none());
        assert_eq!(a.approved_amount, Decimal::ZERO);
    }

    #[test]
    fn a_non_positive_amount_is_an_invalid_request() {
        assert_eq!(req("0").validate(), Err(DeclineReason::InvalidRequest));
        assert_eq!(req("-5").validate(), Err(DeclineReason::InvalidRequest));
        assert_eq!(req("25.00").validate(), Ok(()));
    }

    #[test]
    fn a_blank_reference_is_an_invalid_request() {
        let mut r = req("25.00");
        r.external_ref = "  ".into();
        assert_eq!(r.validate(), Err(DeclineReason::InvalidRequest));
    }

    #[test]
    fn every_reason_carries_a_response_code() {
        let reasons = [
            DeclineReason::FrozenCard,
            DeclineReason::CardNotActive,
            DeclineReason::UnknownCard,
            DeclineReason::NoCreditLine,
            DeclineReason::InsufficientFunds,
            DeclineReason::DeclinedByCreditEngine,
            DeclineReason::DecisionUnavailable,
            DeclineReason::HoldNotPlaced,
            DeclineReason::InvalidRequest,
        ];
        let mut seen = std::collections::HashSet::new();
        for r in reasons {
            let code = r.response_code();
            assert_eq!(code.len(), 2, "{} -> {}", r.as_str(), code);
            seen.insert(code.to_string());
        }
        // Nine reasons, and the codes are drawn from the published set.
        assert!(seen.contains("62"));
        assert!(seen.contains("91"));
    }

    // ── Capture and presentment ─────────────────────────────────────────

    fn d(v: i64) -> Decimal {
        Decimal::from(v)
    }

    #[test]
    fn a_presentment_for_the_full_amount_keeps_the_hold() {
        assert_eq!(
            plan_capture(d(25), d(25), CaptureState::AwaitingPresentment),
            Ok(CapturePlan::KeepHold)
        );
    }

    #[test]
    fn a_presentment_for_less_releases_exactly_the_excess() {
        assert_eq!(
            plan_capture(d(25), d(18), CaptureState::AwaitingPresentment),
            Ok(CapturePlan::ReleaseAndRehold { excess: d(7) })
        );
    }

    #[test]
    fn a_presentment_for_more_than_was_approved_is_refused() {
        assert_eq!(
            plan_capture(d(25), d(26), CaptureState::AwaitingPresentment),
            Err(CaptureRefusal::AmountOutsideApproval)
        );
    }

    #[test]
    fn a_presentment_of_nothing_is_refused() {
        assert_eq!(
            plan_capture(d(25), d(0), CaptureState::AwaitingPresentment),
            Err(CaptureRefusal::AmountOutsideApproval)
        );
        assert_eq!(
            plan_capture(d(25), d(-1), CaptureState::AwaitingPresentment),
            Err(CaptureRefusal::AmountOutsideApproval)
        );
    }

    #[test]
    fn only_an_authorization_awaiting_its_presentment_is_captured() {
        for s in [
            CaptureState::Releasing,
            CaptureState::Captured,
            CaptureState::Expired,
        ] {
            assert_eq!(
                plan_capture(d(25), d(10), s),
                Err(CaptureRefusal::NotAwaitingPresentment(s)),
                "{s:?}"
            );
        }
    }

    #[test]
    fn every_capture_state_has_its_own_name() {
        let names = [
            CaptureState::AwaitingPresentment.as_str(),
            CaptureState::Releasing.as_str(),
            CaptureState::Captured.as_str(),
            CaptureState::Expired.as_str(),
        ];
        let distinct: std::collections::HashSet<_> = names.iter().collect();
        assert_eq!(distinct.len(), 4);
        // No dots in a state name (the event vocabulary rule).
        assert!(names.iter().all(|n| !n.contains('.')));
    }

    #[test]
    fn an_unpresented_authorization_expires_after_the_window() {
        assert!(presentment_overdue(Some(
            PRESENTMENT_WINDOW + Duration::from_secs(1)
        )));
        // Exactly on the window is still inside it.
        assert!(!presentment_overdue(Some(PRESENTMENT_WINDOW)));
        assert!(!presentment_overdue(Some(Duration::ZERO)));
    }

    #[test]
    fn only_a_debit_product_takes_the_debit_path() {
        assert!(is_debit_product(Some("debit")));
        assert!(is_debit_product(Some("Debit")));
        assert!(is_debit_product(Some(" DEBIT ")));
        for credit in [
            Some("credit"),
            Some("Credit"),
            None,
            Some(""),
            Some("prepaid"),
        ] {
            assert!(
                !is_debit_product(credit),
                "a {credit:?} product must stay on the credit path"
            );
        }
    }

    #[test]
    fn a_debit_is_approved_only_when_the_account_covers_it() {
        assert_eq!(debit_verdict(d(25), d(100)), Ok(d(25)));
        // The whole balance is available: the debit spends it down to zero.
        assert_eq!(debit_verdict(d(100), d(100)), Ok(d(100)));
        assert_eq!(
            debit_verdict(d(25), d(24)),
            Err(DeclineReason::InsufficientFunds),
            "no overdraft on a debit card"
        );
        assert_eq!(
            debit_verdict(d(25), d(0)),
            Err(DeclineReason::InsufficientFunds)
        );
    }

    #[test]
    fn a_non_positive_debit_amount_is_malformed() {
        assert_eq!(
            debit_verdict(d(0), d(100)),
            Err(DeclineReason::InvalidRequest)
        );
        assert_eq!(
            debit_verdict(d(-5), d(100)),
            Err(DeclineReason::InvalidRequest)
        );
    }

    #[test]
    fn the_debit_path_never_asks_the_credit_engine() {
        // The debit rules produce only a verdict, never a Decision: the
        // vocabulary has no debit verdict that could hold a loan.
        let v = debit_verdict(d(25), d(100)).unwrap();
        assert_eq!(v, d(25), "the debited amount is the purchase, no partial");
    }

    // ── The just-in-time top-up rules ────────────────────────────────────

    fn leg(id: u128, amount: &str) -> TopUpLeg {
        TopUpLeg {
            account_id: Uuid::from_u128(id),
            amount: Decimal::from_str_exact(amount).unwrap(),
        }
    }

    fn cfg(v: serde_json::Value) -> serde_json::Value {
        v
    }

    fn policy_of(v: &serde_json::Value) -> Result<Option<FundingPolicy>, String> {
        funding_policy(Some(v))
    }

    #[test]
    fn a_product_with_no_funding_policy_is_not_topped_up() {
        assert_eq!(funding_policy(None), Ok(None));
        assert_eq!(policy_of(&cfg(serde_json::json!({}))), Ok(None));
        // An explicit null is no policy either.
        assert_eq!(
            policy_of(&cfg(serde_json::json!({"funding": null}))),
            Ok(None)
        );
    }

    #[test]
    fn a_product_declares_the_funding_order() {
        let least = policy_of(&cfg(serde_json::json!({
            "funding": {"order": "least_yield_first"}
        })))
        .unwrap()
        .unwrap();
        assert_eq!(least.order, "least_yield_first");
        assert_eq!(least.max_rate_age_hours, None);

        let most = policy_of(&cfg(serde_json::json!({
            "funding": {"order": "most_yield_first", "max_rate_age_hours": 48}
        })))
        .unwrap()
        .unwrap();
        assert_eq!(most.order, "most_yield_first");
        assert_eq!(most.max_rate_age_hours, Some(48));
    }

    #[test]
    fn a_funding_policy_with_an_unknown_order_is_refused() {
        // A typo must be a refusal, never a silent default direction.
        assert!(policy_of(&cfg(serde_json::json!({
            "funding": {"order": "cheapest"}
        })))
        .is_err());
        assert!(policy_of(&cfg(serde_json::json!({
            "funding": {"order": ""}
        })))
        .is_err());
        assert!(policy_of(&cfg(serde_json::json!({
            "funding": {"order": "least_yield_first", "max_rate_age_hours": 0}
        })))
        .is_err());
    }

    #[test]
    fn the_shortfall_is_what_the_account_cannot_cover() {
        assert_eq!(shortfall(d(5), d(100)), Ok(d(0)));
        assert_eq!(shortfall(d(5), d(5)), Ok(d(0)));
        assert_eq!(shortfall(d(5), d(0)), Ok(d(5)));
        assert_eq!(
            shortfall(d(5), d(3)),
            Ok(d(2)),
            "the shortfall is exactly the difference"
        );
        assert_eq!(shortfall(d(0), d(100)), Err(DeclineReason::InvalidRequest));
    }

    #[test]
    fn a_top_up_is_planned_only_when_the_places_cover_the_whole_shortfall() {
        let plan = plan_top_up(d(0), vec![]).unwrap();
        assert_eq!(plan, TopUpPlan::NotNeeded);

        let covered = plan_top_up(d(5), vec![leg(2, "5")]).unwrap();
        assert_eq!(
            covered,
            TopUpPlan::Funded {
                legs: vec![leg(2, "5")],
                shortfall: d(5)
            }
        );

        // Two places together cover it: the legs are kept in the order the
        // ledger answered.
        let split = plan_top_up(d(5), vec![leg(2, "3"), leg(3, "2")]).unwrap();
        assert_eq!(
            split,
            TopUpPlan::Funded {
                legs: vec![leg(2, "3"), leg(3, "2")],
                shortfall: d(5)
            }
        );
    }

    #[test]
    fn a_partial_cover_is_not_a_top_up() {
        // The places cannot cover the shortfall: insufficient funds, never a
        // debit against an account that would still be short.
        assert_eq!(
            plan_top_up(d(5), vec![leg(2, "3")]),
            Err(DeclineReason::InsufficientFunds)
        );
        assert_eq!(
            plan_top_up(d(5), vec![]),
            Err(DeclineReason::InsufficientFunds)
        );
        // More than the shortfall is fine: the ledger planned the exact legs.
        let over = plan_top_up(d(5), vec![leg(2, "7")]).unwrap();
        assert!(matches!(over, TopUpPlan::Funded { .. }));
    }

    #[test]
    fn a_top_up_is_never_a_credit_decision() {
        // The top-up answer is a plan, not a Decision: it cannot carry a
        // line, a certificate or a hold.
        let plan = plan_top_up(d(5), vec![leg(2, "5")]).unwrap();
        assert!(matches!(plan, TopUpPlan::Funded { .. }));
        let _ = Uuid::nil();
    }
}
