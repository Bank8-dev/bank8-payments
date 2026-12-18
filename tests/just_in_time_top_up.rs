// SPDX-FileCopyrightText: Copyright Logically Magic Inc. <hello@logicallymagic.com>
// SPDX-FileCopyrightText: Copyright Hamid Jahanzad <Hamid@Jahanzad.com>
// SPDX-FileCopyrightText: Copyright Contributors to the Bank8:Payments
// SPDX-License-Identifier: Apache-2.0

//! The just-in-time top-up on the debit rail (DESIGN.md "The debit rail").
//!
//! A card product may declare a funding policy: when its debit account is
//! short of a purchase, the switch asks the ledger which of the customer's
//! own places can fund the shortfall, in the order the product names, and
//! posts the top-up legs and the debit in one ledger batch. The PRODUCT
//! decides whether a top-up happens and in which direction; the LEDGER owns
//! the ordering and the rate rules; the switch owns neither.
//!
//! The pure rules live in `authorisation_switch` and are tested there. These
//! tests pin the wiring by reading the handler source: the funding policy
//! comes from the card product's configuration, a product without one stays
//! a plain debit, the top-up legs and the debit are one batch, and a failed
//! top-up declines rather than debiting a short account.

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

fn switch_src() -> String {
    std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src/authorisation_switch.rs"),
    )
    .expect("authorisation_switch.rs")
}

/// The `debit_purchase_with_top_up` body, as source text.
fn top_up_branch_src() -> String {
    let text = handler_src();
    let start = text
        .find("async fn debit_purchase_with_top_up(")
        .expect("the top-up debit branch");
    let rest = &text[start..];
    let end = rest
        .find("\n/// Ask the ledger where a shortfall may come from")
        .expect("the end of the top-up branch");
    rest[..end].to_string()
}

/// The `ask_funding_legs` + `post_debit_with_top_up` source, as text.
fn top_up_posting_src() -> String {
    let text = handler_src();
    let start = text
        .find("async fn ask_funding_legs(")
        .expect("the funding-places read helper");
    let rest = &text[start..];
    let end = rest
        .find("\n/// Read the ledger's availability for the customer's own account.")
        .expect("the end of the top-up helpers");
    rest[..end].to_string()
}

#[test]
fn the_funding_policy_is_the_products_configuration() {
    // The policy is data on the card product, never the switch's opinion.
    let text = handler_src();
    assert!(
        text.contains("cp.configuration AS configuration"),
        "load_card must read the card product's configuration"
    );
    let branch = {
        let start = text
            .find("if switch::is_debit_product(card.product_type.as_deref()) {")
            .expect("the debit branch");
        let rest = &text[start..];
        let end = rest.find("\n    let Some(http)").unwrap_or(rest.len());
        rest[..end].to_string()
    };
    assert!(
        branch.contains("switch::funding_policy(card.configuration.as_ref())"),
        "the debit branch reads the funding policy from the product"
    );
    assert!(
        branch.contains("Ok(None) =>"),
        "a product with no funding policy takes the plain debit path"
    );
    assert!(
        branch.contains("debit_purchase(state, env_id, req, &card, deadline, &decline)"),
        "a product with no funding policy stays a plain debit"
    );
    assert!(
        branch.contains("Err(reason) =>"),
        "an unreadable policy is refused, never silently one of the two"
    );
}

#[test]
fn a_short_account_is_topped_up_only_when_the_product_declares_it() {
    // The two paths are distinct: plain `debit_purchase` declines a short
    // account (debit_verdict), while the top-up path plans a top-up first.
    let text = handler_src();
    assert!(
        text.contains("debit_purchase_with_top_up("),
        "the top-up path is wired into the debit branch"
    );
    let plain = {
        let start = text.find("async fn debit_purchase(").expect("plain debit");
        let rest = &text[start..];
        let end = rest
            .find("\n    // The debit posted:")
            .unwrap_or(rest.len());
        rest[..end].to_string()
    };
    assert!(
        plain.contains("switch::debit_verdict("),
        "the plain debit still declines an account that does not cover the purchase"
    );
    assert!(
        !plain.contains("funding-places"),
        "the plain debit never reads funding places"
    );
}

#[test]
fn the_top_up_reads_the_ledgers_places_in_the_products_order() {
    let body = top_up_branch_src();
    assert!(
        body.contains("ask_funding_legs("),
        "the top-up asks the ledger which places can fund the shortfall"
    );
    assert!(
        body.contains("switch::shortfall("),
        "the top-up needs a positive shortfall to plan"
    );
    assert!(
        body.contains("switch::plan_top_up("),
        "the plan is decided by the pure rule"
    );
    let posting = top_up_posting_src();
    assert!(
        posting.contains("/v1/accounts/{}/funding-places?order={}&shortfall={}"),
        "the order and the shortfall ride the funding-places request"
    );
    assert!(
        posting.contains("policy.order"),
        "the order is the product's, passed to the ledger untouched"
    );
    assert!(
        posting.contains("&max_rate_age_hours="),
        "the product's rate window rides the request when declared"
    );
}

#[test]
fn the_top_up_and_the_debit_are_one_batch() {
    // Atomicity: the legs (source -> the debit account) and the debit (the
    // debit account -> the settlement account) go in ONE posting request, so
    // the top-up and the purchase either both land or neither does.
    let posting = top_up_posting_src();
    assert!(
        posting.contains("/v1/postings"),
        "the top-up posts through the ledger's posting API"
    );
    assert!(
        posting.contains("\"instruction_type\": \"TRANSFER_OUT\""),
        "each top-up leg moves money from a source to the debit account"
    );
    assert!(
        posting.contains("\"instruction_type\": \"WITHDRAWAL\""),
        "the debit is the same batch's withdrawal"
    );
    assert!(
        posting.matches("\"amount\":").count() >= 2,
        "the legs and the debit are instructions in the same batch"
    );
    assert!(
        posting.contains("\"instructions\": instructions"),
        "one instruction array carries the legs and the debit"
    );
    assert!(
        posting.contains("card-debit:{reference}"),
        "the batch's idempotency key stays derived from the network reference"
    );
}

#[test]
fn a_short_account_with_no_cover_declines_and_never_debits() {
    // A partial cover is not a top-up: the switch declines rather than
    // debiting an account that would still be short.
    assert_eq!(
        switch::plan_top_up(d(5), vec![]),
        Err(switch::DeclineReason::InsufficientFunds)
    );
    assert_eq!(
        switch::plan_top_up(
            d(5),
            vec![switch::TopUpLeg {
                account_id: uuid::Uuid::from_u128(2),
                amount: d(3)
            }]
        ),
        Err(switch::DeclineReason::InsufficientFunds)
    );
    let body = top_up_branch_src();
    assert!(
        body.contains("let plan = match switch::plan_top_up(shortfall, legs)"),
        "the top-up plan is decided by the pure rule"
    );
    assert!(
        body.contains("Err(reason) => {") && body.contains("answer: decline(reason)"),
        "a failed plan declines the purchase with the plan's own reason"
    );
    let posting_at = body
        .find("post_debit_with_top_up(")
        .expect("the posting call");
    let plan_at = body.find("switch::plan_top_up(").expect("the plan");
    assert!(
        plan_at < posting_at,
        "the plan is decided before the posting is attempted"
    );
}

#[test]
fn the_top_up_never_asks_the_credit_engine() {
    // A top-up is the customer's own money moving between their own
    // accounts, never a credit decision and never a hold against a line.
    let body = top_up_branch_src();
    assert!(!body.contains("ask_decision"), "no credit decision");
    assert!(!body.contains("ask_hold"), "no hold against a line");
    assert!(!body.contains("interpret_decision"), "no credit verdict");
    let posting = top_up_posting_src();
    assert!(
        posting.contains("\"instruction_type\": \"TRANSFER_OUT\""),
        "the legs are transfers between the customer's own accounts"
    );
}

#[test]
fn a_product_card_carries_its_configuration_on_create() {
    let text = std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src/handlers.rs"),
    )
    .expect("handlers.rs");
    assert!(
        text.contains("pub configuration: serde_json::Value,"),
        "the card product response carries its configuration"
    );
    assert!(
        text.contains("pub configuration: Option<serde_json::Value>,"),
        "a card product create request may declare a funding policy"
    );
    assert!(
        text.contains("account_range_id, configuration)"),
        "the configuration is persisted on create"
    );
}

#[test]
fn the_switch_rule_validates_the_order_word() {
    // The order word is checked against the two the ledger knows: a typo is
    // a refusal, not a silent default.
    let text = switch_src();
    assert!(
        text.contains("FUNDING_ORDERS"),
        "the two accepted order words are declared once"
    );
    assert!(
        text.contains("\"least_yield_first\"") && text.contains("\"most_yield_first\""),
        "the accepted order words match the ledger's"
    );
    let _ = &text;
    assert_eq!(
        switch::funding_policy(Some(&serde_json::json!({"funding": {"order": "nope"}}))),
        Err(
            "unknown funding order 'nope'; expected one of least_yield_first, most_yield_first"
                .to_string()
        )
    );
}
