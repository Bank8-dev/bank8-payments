// SPDX-FileCopyrightText: Copyright Logically Magic Inc. <hello@logicallymagic.com>
// SPDX-FileCopyrightText: Copyright Hamid Jahanzad <Hamid@Jahanzad.com>
// SPDX-FileCopyrightText: Copyright Contributors to the Bank8:Payments
// SPDX-License-Identifier: Apache-2.0

//! Customer notices (BRD-13, DESIGN.md "Customer notices").
//!
//! The customer is told, in plain words, about each decision and each
//! capture, through the messages page they already have: a Sentin8:Post
//! message addressed to the customer's auth user. Nothing here is a second
//! inbox - the notice lands in the same `post.inbox` the app reads
//! (`GET /proxy/post/v1/messages?mine=true`).
//!
//! The notice is bounded like every other call on the authorization path and
//! is NEVER fatal to the decision: the authorization is settled before this
//! runs, so a Post outage leaves the decision standing and the notice is
//! skipped (the authorization record remains the audit truth). It runs through
//! the `bank8-payments-switch` workload certificate against Sentin8:Post
//! (`sentin8:post:write`), the same token-free identity every other outbound
//! call on this path uses.
//!
//! The wording is plain: what happened to the purchase, what it means for
//! the customer, and what they can do. No ISO codes, no internal reason words,
//! no account numbers.

use std::time::Duration;

use rust_decimal::Decimal;
use uuid::Uuid;

/// How long a notice may take before it is left for a later pass.
const NOTICE_BUDGET: Duration = Duration::from_millis(500);

/// The notice body for a decision (an authorization answer), in plain words.
///
/// `approved_amount` is what was approved; `amount` is what was asked. A
/// decline carries the reason in the customer's words, not the switch's code.
pub fn decision_notice(
    answer: &crate::authorisation_switch::AuthorisationAnswer,
) -> (String, String) {
    let amount = money(&answer.amount, &answer.denomination);
    if answer.outcome == "approved" {
        let approved = money(&answer.approved_amount, &answer.denomination);
        let subject = format!("A payment of {approved} was approved");
        let body = format!(
            "We approved a payment of {approved} on your card.\n\n\
             The amount above your card's limit is covered by the assets you \
             pledged, and it appears in your card activity. You can see exactly \
             which part of your line funded it and what it costs under My card \
             in the app."
        );
        (subject, body)
    } else {
        let subject = format!("A payment of {amount} was declined");
        let reason = match answer.decline_reason.as_deref() {
            Some("insufficient_funds") | Some("insufficient_availability") => {
                "The amount was more than the limit available to you at that moment."
            }
            Some("frozen_card") => {
                "The card is frozen, so new payments are declined. You can unfreeze \
                 it in the app when you are ready."
            }
            Some("card_not_active") | Some("unknown_card") => {
                "The card is not active, so the payment could not go through."
            }
            Some("declined_by_credit_engine") => {
                "The purchase did not meet the terms of your credit line."
            }
            Some("decision_unavailable") | Some("hold_not_placed") | Some("debit_not_posted") => {
                "We could not confirm the payment in time, so we declined it rather \
                 than approve it without certainty."
            }
            Some("invalid_request") => "The payment request was not valid.",
            _ => "The payment could not be approved.",
        };
        let body = format!(
            "We declined a payment of {amount} on your card.\n\n\
             {reason}\n\n\
             Nothing was charged and nothing was taken from your limit. You can \
             check your available limit and your card activity in the app."
        );
        (subject, body)
    }
}

/// The plain-money form of an amount: `$` for CAD, the code otherwise, two
/// decimals.
fn money(amount: &Decimal, denomination: &str) -> String {
    let symbol = match denomination.to_ascii_uppercase().as_str() {
        "CAD" => "$",
        other => return format!("{} {other}", round2(amount)),
    };
    format!("{symbol}{}", round2(amount))
}

fn round2(amount: &Decimal) -> String {
    let mut a = *amount;
    a.rescale(2);
    a.to_string()
}

/// The plain-words notice for a capture (a presentment that settled a
/// previously approved authorization). `settled` may be less than approved
/// when the acquirer settled a lower amount; the difference is released.
pub fn capture_notice(
    approved: &Decimal,
    settled: &Decimal,
    denomination: &str,
) -> (String, String) {
    let approved_s = money(approved, denomination);
    let settled_s = money(settled, denomination);
    let subject = format!("A payment of {settled_s} was completed");
    let body = if settled == approved {
        format!(
            "The payment of {settled_s} we approved has now completed.\n\n\
             It appears in your card activity, with the part of your line that \
             funded it."
        )
    } else {
        format!(
            "The payment we approved for {approved_s} completed for {settled_s}.\n\n\
             The difference of {} was released back to your available limit.",
            money(&(approved - settled), denomination)
        )
    };
    (subject, body)
}

/// Send one customer notice to Sentin8:Post's `POST /v1/send`, addressed to the
/// customer's auth user.
///
/// Bounded by [`NOTICE_BUDGET`]; returns whether the notice was accepted. Never
/// fails the caller: the decision is already settled.
pub async fn send_notice(
    http: &reqwest::Client,
    post_url: &str,
    env_id: Uuid,
    recipient_user_id: Option<Uuid>,
    recipient_email: Option<&str>,
    subject: &str,
    body: &str,
) -> bool {
    if post_url.trim().is_empty() {
        return false;
    }
    let payload = serde_json::json!({
        "message_type": "card_notice",
        "category": "transaction",
        "priority": "normal",
        "recipient_user_id": recipient_user_id,
        "recipient_email": recipient_email,
        "subject": subject,
        "body": body,
        "body_format": "text",
        "env_id": env_id,
        "metadata": { "source": "bank8:payments", "kind": "card_notice" },
    });
    let request = http
        .post(format!("{}/v1/send", post_url.trim_end_matches('/')))
        .json(&payload);
    match tokio::time::timeout(NOTICE_BUDGET, request.send()).await {
        Ok(Ok(resp)) => resp.status().is_success(),
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_approved_decision_reads_in_plain_money_words() {
        let mut a = crate::authorisation_switch::local_decline(
            &crate::authorisation_switch::AuthorisationRequest {
                external_ref: "r".into(),
                card_id: Uuid::nil(),
                account_id: Uuid::nil(),
                line_id: None,
                amount: Decimal::from(25),
                denomination: "CAD".into(),
                merchant: None,
                settlement_account_id: None,
            },
            crate::authorisation_switch::DeclineReason::InsufficientFunds,
            0,
        );
        a.outcome = "approved".into();
        a.approved_amount = Decimal::from(25);
        let (subject, body) = decision_notice(&a);
        assert!(subject.contains("$25.00"), "{subject}");
        assert!(body.contains("$25.00"));
        assert!(body.contains("approved"));
    }

    #[test]
    fn a_decline_names_why_in_words_not_a_code() {
        let a = crate::authorisation_switch::local_decline(
            &crate::authorisation_switch::AuthorisationRequest {
                external_ref: "r".into(),
                card_id: Uuid::nil(),
                account_id: Uuid::nil(),
                line_id: None,
                amount: Decimal::from(40),
                denomination: "CAD".into(),
                merchant: None,
                settlement_account_id: None,
            },
            crate::authorisation_switch::DeclineReason::InsufficientFunds,
            0,
        );
        let (subject, body) = decision_notice(&a);
        assert!(subject.contains("declined"), "{subject}");
        assert!(body.contains("more than the limit available"), "{body}");
        assert!(!body.contains("insufficient_funds"));
    }

    #[test]
    fn a_capture_for_less_announces_the_released_difference() {
        let (subject, body) = capture_notice(&Decimal::from(100), &Decimal::from(60), "CAD");
        assert!(subject.contains("$60.00"), "{subject}");
        assert!(body.contains("$40.00"), "{body}");
        assert!(body.contains("released"));
    }

    #[test]
    fn a_capture_for_the_full_amount_says_nothing_was_released() {
        let (_, body) = capture_notice(&Decimal::from(100), &Decimal::from(100), "CAD");
        assert!(!body.contains("released"));
    }

    #[test]
    fn a_non_cad_amount_uses_the_currency_code() {
        let (_, body) = capture_notice(&Decimal::from(10), &Decimal::from(10), "USD");
        assert!(body.contains("10.00 USD"), "{body}");
    }
}
