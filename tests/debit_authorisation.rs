// SPDX-FileCopyrightText: Copyright Logically Magic Inc. <hello@logicallymagic.com>
// SPDX-FileCopyrightText: Copyright Hamid Jahanzad <Hamid@Jahanzad.com>
// SPDX-FileCopyrightText: Copyright Contributors to the Bank8:Payments
// SPDX-License-Identifier: Apache-2.0

//! The debit authorization path: what makes a debit card a debit card
//! rather than a credit card (DESIGN.md "The debit rail").
//!
//! The rules are pure functions in `authorisation_switch`, proven here with
//! no network behind them. The handler assertions read the source of the
//! switch's debit branch: they pin the two properties the design states, so
//! an edit that turns a debit purchase into a credit decision fails a test.

use bank8_payments_server::authorisation_switch as switch;
use rust_decimal::Decimal;

fn d(v: i64) -> Decimal {
    Decimal::from(v)
}

fn handler_src() -> String {
    std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src/handlers/authorisations.rs"),
    )
    .expect("authorisations.rs")
}

/// The `debit_purchase` function's body, as source text.
fn debit_branch_src() -> String {
    let text = handler_src();
    let start = text
        .find("async fn debit_purchase(")
        .expect("the debit_purchase function");
    let rest = &text[start..];
    let end = rest
        .find("\n/// Read the ledger's availability")
        .expect("the end of debit_purchase");
    rest[..end].to_string()
}

#[test]
fn a_debit_card_is_the_debit_product_kind_only() {
    // A card whose product declares `debit` is a debit card.
    assert!(switch::is_debit_product(Some("debit")));
    assert!(switch::is_debit_product(Some("DEBIT")));
    // A credit card, and a card with no product, stay on the credit path.
    assert!(!switch::is_debit_product(Some("credit")));
    assert!(!switch::is_debit_product(Some("prepaid")));
    assert!(!switch::is_debit_product(None));
}

#[test]
fn a_debit_purchase_is_approved_on_the_spots_availability() {
    // The account covers the amount: approved for the full purchase.
    assert_eq!(switch::debit_verdict(d(25), d(100)), Ok(d(25)));
    // The whole balance may be spent; no partial on a debit card.
    assert_eq!(switch::debit_verdict(d(100), d(100)), Ok(d(100)));
    // Underfunded: declined on the spot, never an overdraft.
    assert_eq!(
        switch::debit_verdict(d(25), d(24)),
        Err(switch::DeclineReason::InsufficientFunds)
    );
    // Zero balance: nothing to debit.
    assert_eq!(
        switch::debit_verdict(d(1), d(0)),
        Err(switch::DeclineReason::InsufficientFunds)
    );
}

#[test]
fn an_underfunded_debit_declines_with_insufficient_funds_code() {
    let reason = switch::debit_verdict(d(25), d(24)).unwrap_err();
    assert_eq!(reason.as_str(), "insufficient_funds");
    assert_eq!(
        reason.response_code(),
        switch::response_code::INSUFFICIENT_FUNDS
    );
}

#[test]
fn a_non_positive_debit_amount_is_refused() {
    assert_eq!(
        switch::debit_verdict(d(0), d(100)),
        Err(switch::DeclineReason::InvalidRequest)
    );
    assert_eq!(
        switch::debit_verdict(d(-5), d(100)),
        Err(switch::DeclineReason::InvalidRequest)
    );
}

#[test]
fn a_debit_never_asks_the_credit_engine() {
    // The debit branch must not call the credit decision or place a hold
    // against a line: a debit card spends the customer's own account.
    let body = debit_branch_src();
    assert!(
        !body.contains("ask_decision"),
        "the debit path must not ask the credit engine"
    );
    assert!(
        !body.contains("ask_hold"),
        "the debit path must not place a hold against a line"
    );
    assert!(
        !body.contains("interpret_decision"),
        "the debit path carries no credit verdict"
    );
}

#[test]
fn a_debit_posts_the_purchase_before_it_approves() {
    // The approval is returned only after the posting is confirmed: a debit
    // that did not post is a decline (`DebitNotPosted`), never an approval.
    let body = debit_branch_src();
    let post_at = body.find("post_debit(").expect("the posting call");
    let approve_at = body
        .find("outcome: \"approved\"")
        .expect("the approval assembly");
    assert!(
        post_at < approve_at,
        "the debit must post before the approval is assembled"
    );
    assert!(
        body.contains("DebitNotPosted"),
        "a debit that did not post must decline, not approve"
    );
}

#[test]
fn a_debit_checks_the_account_holds_the_money_before_it_posts() {
    // The account's availability is read before the posting so an
    // underfunded purchase is declined without attempting the debit.
    let body = debit_branch_src();
    let avail_at = body
        .find("ask_availability(")
        .expect("the availability read");
    let post_at = body.find("post_debit(").expect("the posting call");
    assert!(
        avail_at < post_at,
        "availability is read before the debit posts"
    );
}

#[test]
fn a_repeated_debit_reference_posts_once() {
    // The posting's batch id and idempotency key are derived from the
    // network reference, so a re-sent reference finds the posting already
    // made rather than debiting the customer twice.
    let text = handler_src();
    let start = text.find("async fn post_debit(").expect("post_debit");
    let rest = &text[start..];
    let end = rest.find("\n// ── Reads").expect("the end of post_debit");
    let body = &rest[..end];
    assert!(
        body.contains("payments-debit-{reference}"),
        "the batch id must be derived from the network reference"
    );
    assert!(
        body.contains("card-debit:{reference}"),
        "the idempotency key must be derived from the network reference"
    );
}

#[test]
fn the_debit_path_records_no_line_and_no_hold() {
    // A debit approval carries no credit decision, no certificate and no
    // hold: the record names none of them.
    let body = debit_branch_src();
    assert!(
        !body.contains("decision_id: Some("),
        "a debit decision is never a credit decision"
    );
    assert!(body.contains("hold_id: None"), "a debit holds no line");
    assert!(
        body.contains("decision_id: None"),
        "a debit names no credit decision"
    );
}

#[test]
fn the_switch_grants_the_debit_path_its_ledger_scopes() {
    let text = std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src/registration.rs"),
    )
    .expect("registration.rs");
    assert!(
        text.contains("bank8:ledger:holds:read"),
        "the debit path reads the account availability"
    );
    assert!(
        text.contains("bank8:ledger:postings:write"),
        "the debit path posts the debit on the spot"
    );
    // The just-in-time top-up reads where a shortfall may come from. The
    // account RLS admits an m2m reader on accounts:read; the rate and
    // funding-place reads are gated on balances:read.
    assert!(
        text.contains("bank8:ledger:accounts:read"),
        "the top-up resolves the customer's own accounts through the ledger"
    );
    assert!(
        text.contains("bank8:ledger:balances:read"),
        "the top-up reads the effective rate and funding places"
    );
}
