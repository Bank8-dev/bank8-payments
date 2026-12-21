// SPDX-FileCopyrightText: Copyright Logically Magic Inc. <hello@logicallymagic.com>
// SPDX-FileCopyrightText: Copyright Hamid Jahanzad <Hamid@Jahanzad.com>
// SPDX-FileCopyrightText: Copyright Contributors to the Bank8:Payments
// SPDX-License-Identifier: Apache-2.0

//! The authorization switch's HTTP handlers (DESIGN.md "The authorization
//! switch"). The path's rules live in `authorisation_switch` as pure
//! functions; this module is the request path: authenticate, gate, read the
//! card, ask the peers inside the deadline, then persist the record with
//! its audit row and its event in one transaction, and answer.
//!
//! The split is deliberate: `run` READS and decides and never writes; the
//! handler WRITES exactly once. No transaction is held open across a
//! network call, and no outcome can be written twice.

use std::time::Duration;

use axum::{
    extract::{Path, State},
    http::{HeaderMap, StatusCode},
    Json,
};
use rust_decimal::Decimal;
use serde::{Deserialize, Serialize};
use sqlx::Row;
use utoipa::ToSchema;
use uuid::Uuid;

use super::{
    auth, bearer_token_of, err_db, event_streaming, resolve_request_env, set_tenant_context,
    set_tenant_context_ext_for, AppState,
};
use crate::authorisation_switch::{
    self as switch, AuthorisationAnswer, AuthorisationRequest, CardFacts, CreditVerdict, Decision,
    DeclineReason, HoldError,
};

// ── The path's result ──────────────────────────────────────────────────────

/// What one pass through the switch produced, ready to be written.
enum Outcome {
    /// The card is known: the answer becomes an authorization row, with its
    /// audit row and its event, in one transaction.
    Recorded {
        answer: AuthorisationAnswer,
        card: CardFacts,
    },
    /// The card is not known here, or the request is malformed. There is no
    /// card to hang a row on, so the decline is answered and written to the
    /// audit trail alone: the count of such asks is still a number.
    Unrecorded { answer: AuthorisationAnswer },
}

// ── Peer calls ─────────────────────────────────────────────────────────────

/// Ask the credit engine for the decision. The engine decides; the switch
/// carries the question and the answer.
async fn ask_decision(
    http: &reqwest::Client,
    state: &AppState,
    env_id: Uuid,
    req: &AuthorisationRequest,
    budget: Duration,
) -> Option<Result<Decision, String>> {
    // The credit engine answers approve / partial / decline. The card rail
    // asks WITHOUT partial approval: a card purchase is approved in full or
    // declined - a partial approval would spend a whole available line on one
    // purchase and leave a customer holding a reservation they never asked
    // for. An amount over the available limit declines with insufficient
    // funds (51). A caller that wants a partial approval asks lending
    // directly with `allow_partial: true`.
    let body = serde_json::json!({
        "line_id": req.line_id,
        "external_ref": req.external_ref,
        "amount": req.amount,
        "merchant": req.merchant,
        "allow_partial": false,
    });
    let url = format!(
        "{}/v1/authorisations",
        state.config.lending_url.trim_end_matches('/')
    );
    let request = http.post(&url).json(&body);
    let request = crate::handlers::with_tenant(request, env_id);
    match tokio::time::timeout(budget, request.send()).await {
        Ok(Ok(resp)) => Some(parse_decision(resp).await),
        Ok(Err(e)) => Some(Err(format!("lending unreachable: {e}"))),
        Err(_elapsed) => None,
    }
}

/// Read the credit engine's answer. A non-success status is a refusal the
/// engine chose; it is never an approval the switch guesses its way past.
async fn parse_decision(resp: reqwest::Response) -> Result<Decision, String> {
    let status = resp.status();
    let text = resp.text().await.unwrap_or_default();
    if !status.is_success() {
        return Err(format!("lending refused the request: {status} {text}"));
    }
    serde_json::from_str::<Decision>(&text).map_err(|e| format!("lending answer unreadable: {e}"))
}

/// Ask the ledger for the hold. The hold's idempotency key is
/// `(account, reason, external_ref)`, so a retry that reaches the ledger
/// finds the hold already placed rather than stacking a second one.
async fn ask_hold(
    http: &reqwest::Client,
    state: &AppState,
    env_id: Uuid,
    req: &AuthorisationRequest,
    amount: Decimal,
    budget: Duration,
) -> Option<Result<Result<Uuid, HoldError>, String>> {
    let url = format!("{}/v1/holds", state.config.ledger_url.trim_end_matches('/'));
    let body = serde_json::json!({
        "account_id": req.account_id,
        "denomination": req.denomination,
        "amount": amount,
        "reason": "card_authorisation",
        "external_ref": req.external_ref,
        "expires_at": (chrono::Utc::now() + crate::cards::AUTH_MAX_AGE).to_rfc3339(),
    });
    let request = http.post(&url).json(&body);
    let request = crate::handlers::with_tenant(request, env_id);
    match tokio::time::timeout(budget, request.send()).await {
        Ok(Ok(resp)) => Some(parse_hold(resp).await),
        Ok(Err(e)) => Some(Err(format!("ledger unreachable: {e}"))),
        Err(_elapsed) => None,
    }
}

/// Read the ledger's answer. A 422 from the availability check is the
/// ledger's own insufficient-funds verdict; every other refusal is a hold
/// that was not placed.
async fn parse_hold(resp: reqwest::Response) -> Result<Result<Uuid, HoldError>, String> {
    let status = resp.status();
    let text = resp.text().await.unwrap_or_default();
    if status == StatusCode::UNPROCESSABLE_ENTITY {
        // The ledger's availability refusal names "available" (balance plus
        // facility less active holds); every other 422 is a different refusal.
        let unavailable = text.contains("available") || text.contains("exceeds");
        return Ok(Err(if unavailable {
            HoldError::InsufficientFunds
        } else {
            HoldError::Refused(text)
        }));
    }
    if !status.is_success() {
        return Ok(Err(HoldError::Refused(format!("{status} {text}"))));
    }
    let parsed: serde_json::Value =
        serde_json::from_str(&text).map_err(|e| format!("ledger answer unreadable: {e}"))?;
    match parsed
        .get("id")
        .and_then(|v| v.as_str())
        .and_then(|s| Uuid::parse_str(s).ok())
    {
        Some(id) => Ok(Ok(id)),
        None => Ok(Err(HoldError::Refused(
            "ledger answer carried no hold id".into(),
        ))),
    }
}

// ── The debit path ─────────────────────────────────────────────────────────

/// The debit path for a debit card: debit the
/// customer's own account and approve on the spot. It never asks the credit
/// engine and never places a hold against a line.
///
/// The two rules live in `authorisation_switch` (`debit_verdict`): the
/// account must cover the amount, and the debit is the full purchase (no
/// partial). The checks here are the I/O around that rule: read the
/// account's availability from the ledger, post the debit on the spot, and
/// approve only once the posting is confirmed. A debit that did not post is
/// a decline, never an approval.
async fn debit_purchase(
    state: &AppState,
    env_id: Uuid,
    req: &AuthorisationRequest,
    card: &CardFacts,
    deadline: &switch::Deadline,
    decline: &impl Fn(DeclineReason) -> AuthorisationAnswer,
) -> Result<Outcome, (StatusCode, String)> {
    // A debit needs somewhere to pay the merchant: the acquirer's settlement
    // account. Without one the purchase cannot settle, so it declines before
    // the ledger is asked.
    let Some(settlement_account) = req.settlement_account_id else {
        return Ok(Outcome::Recorded {
            answer: decline(DeclineReason::InvalidRequest),
            card: card.clone(),
        });
    };
    let Some(http) = state.config.switch_http.clone() else {
        return Ok(Outcome::Recorded {
            answer: decline(DeclineReason::DebitNotPosted),
            card: card.clone(),
        });
    };

    // Rule: the account must hold the money before the debit posts. Read the
    // ledger's own availability (balance less active holds), never a local
    // figure. A ledger that cannot answer declines: a debit approved on a
    // guess is money that does not exist.
    let available = match deadline.remaining() {
        Some(budget) => {
            match ask_availability(&http, state, env_id, req.account_id, req, budget).await {
                Some(Ok(b)) => b,
                // The ledger's own insufficient-funds verdict, or any refusal,
                // declines the debit.
                Some(Err(_)) | None => {
                    return Ok(Outcome::Recorded {
                        answer: decline(DeclineReason::DebitNotPosted),
                        card: card.clone(),
                    })
                }
            }
        }
        None => {
            return Ok(Outcome::Recorded {
                answer: decline(DeclineReason::DebitNotPosted),
                card: card.clone(),
            })
        }
    };
    if let Err(reason) = switch::debit_verdict(req.amount, available) {
        return Ok(Outcome::Recorded {
            answer: decline(reason),
            card: card.clone(),
        });
    }

    // Post the debit: the customer's own account is debited, the merchant's
    // settlement account is credited, in one posting. The batch id and
    // idempotency key are derived from the network reference, so a retried
    // ask finds the posting already made rather than debiting twice.
    let posted = match deadline.remaining() {
        Some(budget) => post_debit(&http, state, env_id, req, settlement_account, budget).await,
        None => false,
    };
    if !posted {
        return Ok(Outcome::Recorded {
            answer: decline(DeclineReason::DebitNotPosted),
            card: card.clone(),
        });
    }

    // The debit posted: approved, with no credit decision and no hold.
    Ok(Outcome::Recorded {
        answer: approved_answer(req),
        card: card.clone(),
    })
}

/// The approval answer for a debit that posted (no decision, no hold).
fn approved_answer(req: &AuthorisationRequest) -> AuthorisationAnswer {
    AuthorisationAnswer {
        id: Uuid::nil(),
        external_ref: req.external_ref.trim().to_string(),
        card_id: req.card_id,
        outcome: "approved".into(),
        response_code: switch::response_code::APPROVED.into(),
        decline_reason: None,
        amount: req.amount,
        approved_amount: req.amount,
        denomination: req.denomination.clone(),
        decision_id: None,
        certificate_id: None,
        hold_id: None,
        latency_ms: 0,
        hold_synced: Some(false),
    }
}

/// The debit path WITH a just-in-time top-up (DESIGN.md "The debit rail").
///
/// A card product may declare a funding policy: when its debit account is
/// short of a purchase, the switch asks the ledger which of the customer's
/// own places can fund the shortfall, in the order the product names, and
/// posts the top-up legs and the debit in ONE ledger batch. The product
/// decides whether a top-up happens at all, and in which direction; the
/// ledger owns the ordering and the rate rules; the switch owns neither.
///
/// If the places cannot cover the shortfall the purchase declines with
/// `insufficient_funds`: a partial top-up is not a top-up, and an account
/// still short cannot be debited.
async fn debit_purchase_with_top_up(
    state: &AppState,
    env_id: Uuid,
    req: &AuthorisationRequest,
    card: &CardFacts,
    policy: &switch::FundingPolicy,
    settlement_account: Uuid,
    deadline: &switch::Deadline,
    decline: &impl Fn(DeclineReason) -> AuthorisationAnswer,
) -> Result<Outcome, (StatusCode, String)> {
    let Some(http) = state.config.switch_http.clone() else {
        return Ok(Outcome::Recorded {
            answer: decline(DeclineReason::DebitNotPosted),
            card: card.clone(),
        });
    };
    let available = match deadline.remaining() {
        Some(budget) => {
            match ask_availability(&http, state, env_id, req.account_id, req, budget).await {
                Some(Ok(b)) => b,
                Some(Err(_)) | None => {
                    return Ok(Outcome::Recorded {
                        answer: decline(DeclineReason::DebitNotPosted),
                        card: card.clone(),
                    })
                }
            }
        }
        None => {
            return Ok(Outcome::Recorded {
                answer: decline(DeclineReason::DebitNotPosted),
                card: card.clone(),
            })
        }
    };
    let shortfall = match switch::shortfall(req.amount, available) {
        Ok(s) => s,
        Err(reason) => {
            return Ok(Outcome::Recorded {
                answer: decline(reason),
                card: card.clone(),
            })
        }
    };
    // The account covers the purchase: no top-up, the plain debit.
    if shortfall <= Decimal::ZERO {
        let posted = match deadline.remaining() {
            Some(budget) => post_debit(&http, state, env_id, req, settlement_account, budget).await,
            None => false,
        };
        if !posted {
            return Ok(Outcome::Recorded {
                answer: decline(DeclineReason::DebitNotPosted),
                card: card.clone(),
            });
        }
        return Ok(Outcome::Recorded {
            answer: approved_answer(req),
            card: card.clone(),
        });
    }

    // Ask the ledger where the shortfall may come from, in the product's
    // order. A ledger that cannot answer declines: a top-up approved on a
    // guess is money that does not exist.
    let fetched = match deadline.remaining() {
        Some(budget) => {
            ask_funding_legs(&http, state, env_id, req, policy, shortfall, budget).await
        }
        None => None,
    };
    let legs = match fetched {
        Some(Ok(l)) => l,
        Some(Err(_)) | None => {
            return Ok(Outcome::Recorded {
                answer: decline(DeclineReason::DebitNotPosted),
                card: card.clone(),
            })
        }
    };
    let plan = match switch::plan_top_up(shortfall, legs) {
        Ok(p) => p,
        Err(reason) => {
            return Ok(Outcome::Recorded {
                answer: decline(reason),
                card: card.clone(),
            })
        }
    };
    let switch::TopUpPlan::Funded { legs, .. } = plan else {
        // No shortfall after all: post the plain debit.
        let posted = match deadline.remaining() {
            Some(budget) => post_debit(&http, state, env_id, req, settlement_account, budget).await,
            None => false,
        };
        if !posted {
            return Ok(Outcome::Recorded {
                answer: decline(DeclineReason::DebitNotPosted),
                card: card.clone(),
            });
        }
        return Ok(Outcome::Recorded {
            answer: approved_answer(req),
            card: card.clone(),
        });
    };

    // One batch: the top-up legs (source -> the debit account) and the debit
    // (the debit account -> the merchant's settlement account). The ledger
    // validates each leg against its source's own rules and applies the whole
    // batch atomically, so the top-up and the debit either both land or
    // neither does.
    let posted = match deadline.remaining() {
        Some(budget) => {
            post_debit_with_top_up(&http, state, env_id, req, settlement_account, &legs, budget)
                .await
        }
        None => false,
    };
    if !posted {
        return Ok(Outcome::Recorded {
            answer: decline(DeclineReason::DebitNotPosted),
            card: card.clone(),
        });
    }

    Ok(Outcome::Recorded {
        answer: approved_answer(req),
        card: card.clone(),
    })
}

/// Ask the ledger where a shortfall may come from, in the product's order.
///
/// `GET /v1/accounts/{id}/funding-places?order=...&shortfall=...` answers the
/// customer's own places ranked by the order the product names, plus the legs
/// that cover the shortfall. The ledger owns the rate rules; the switch never
/// re-orders.
async fn ask_funding_legs(
    http: &reqwest::Client,
    state: &AppState,
    env_id: Uuid,
    req: &AuthorisationRequest,
    policy: &switch::FundingPolicy,
    shortfall: Decimal,
    budget: Duration,
) -> Option<Result<Vec<switch::TopUpLeg>, String>> {
    let mut url = format!(
        "{}/v1/accounts/{}/funding-places?order={}&shortfall={}",
        state.config.ledger_url.trim_end_matches('/'),
        req.account_id,
        policy.order,
        shortfall
    );
    if let Some(hours) = policy.max_rate_age_hours {
        url.push_str(&format!("&max_rate_age_hours={hours}"));
    }
    let request = http.get(&url);
    let request = crate::handlers::with_tenant(request, env_id);
    match tokio::time::timeout(budget, request.send()).await {
        Ok(Ok(resp)) if resp.status().is_success() => {
            let v: serde_json::Value = resp.json().await.unwrap_or_default();
            let legs: Vec<switch::TopUpLeg> = v
                .get("legs")
                .and_then(|l| l.as_array())
                .map(|arr| {
                    arr.iter()
                        .filter_map(|l| {
                            let account_id = l
                                .get("account_id")
                                .and_then(|a| a.as_str())
                                .and_then(|s| Uuid::parse_str(s).ok())?;
                            let amount = l.get("amount").and_then(|a| {
                                a.as_str()
                                    .and_then(|s| s.parse::<Decimal>().ok())
                                    .or_else(|| a.as_f64().and_then(|f| Decimal::try_from(f).ok()))
                            })?;
                            Some(switch::TopUpLeg { account_id, amount })
                        })
                        .collect()
                })
                .unwrap_or_default();
            Some(Ok(legs))
        }
        Ok(Ok(resp)) => Some(Err(format!(
            "ledger refused the funding places read: {}",
            resp.status()
        ))),
        Ok(Err(e)) => Some(Err(format!("ledger unreachable: {e}"))),
        Err(_elapsed) => None,
    }
}

/// Post the top-up legs and the debit in one ledger batch.
///
/// The legs move money from each source to the debit account; the debit moves
/// the purchase from the debit account to the acquirer's settlement account.
/// The ledger applies the batch atomically, so the top-up and the debit either
/// both land or neither does.
async fn post_debit_with_top_up(
    http: &reqwest::Client,
    state: &AppState,
    env_id: Uuid,
    req: &AuthorisationRequest,
    settlement_account: Uuid,
    legs: &[switch::TopUpLeg],
    budget: Duration,
) -> bool {
    let url = format!(
        "{}/v1/postings",
        state.config.ledger_url.trim_end_matches('/')
    );
    let reference = req.external_ref.trim();
    let mut instructions: Vec<serde_json::Value> = legs
        .iter()
        .map(|leg| {
            serde_json::json!({
                "instruction_type": "TRANSFER_OUT",
                "debit_account": leg.account_id,
                "credit_account": req.account_id,
                "amount": leg.amount.to_string(),
                "denomination": req.denomination,
                "description": "just-in-time funding top-up",
            })
        })
        .collect();
    instructions.push(serde_json::json!({
        "instruction_type": "WITHDRAWAL",
        "debit_account": req.account_id,
        "credit_account": settlement_account,
        "amount": req.amount.to_string(),
        "denomination": req.denomination,
        "description": req.merchant.as_deref().unwrap_or("card purchase"),
    }));
    let body = serde_json::json!({
        "batch_id": format!("payments-debit-{reference}"),
        "idempotency_key": format!("card-debit:{reference}"),
        "dry_run": false,
        "instructions": instructions,
    });
    let request = http.post(&url).json(&body);
    let request = crate::handlers::with_tenant(request, env_id);
    match tokio::time::timeout(budget, request.send()).await {
        Ok(Ok(resp)) => resp.status().is_success() || resp.status() == StatusCode::CONFLICT,
        Ok(Err(_)) | Err(_) => false,
    }
}

/// Read the ledger's availability for the customer's own account.
async fn ask_availability(
    http: &reqwest::Client,
    state: &AppState,
    env_id: Uuid,
    account_id: Uuid,
    req: &AuthorisationRequest,
    budget: Duration,
) -> Option<Result<Decimal, String>> {
    let url = format!(
        "{}/v1/accounts/{}/availability?denomination={}",
        state.config.ledger_url.trim_end_matches('/'),
        account_id,
        req.denomination
    );
    let request = http.get(&url);
    let request = crate::handlers::with_tenant(request, env_id);
    match tokio::time::timeout(budget, request.send()).await {
        Ok(Ok(resp)) if resp.status().is_success() => {
            let v: serde_json::Value = resp.json().await.unwrap_or_default();
            let available = v.get("available").and_then(|s| {
                s.as_str()
                    .and_then(|s| s.parse::<Decimal>().ok())
                    .or_else(|| s.as_f64().and_then(|f| Decimal::try_from(f).ok()))
            });
            match available {
                Some(a) => Some(Ok(a)),
                None => Some(Err("ledger answer carried no availability".into())),
            }
        }
        Ok(Ok(resp)) => Some(Err(format!(
            "ledger refused availability: {}",
            resp.status()
        ))),
        Ok(Err(e)) => Some(Err(format!("ledger unreachable: {e}"))),
        Err(_elapsed) => None,
    }
}

/// Post the debit on the spot: debit the customer's account, credit the
/// acquirer's settlement account. Returns whether the ledger confirmed the
/// posting.
async fn post_debit(
    http: &reqwest::Client,
    state: &AppState,
    env_id: Uuid,
    req: &AuthorisationRequest,
    settlement_account: Uuid,
    budget: Duration,
) -> bool {
    let url = format!(
        "{}/v1/postings",
        state.config.ledger_url.trim_end_matches('/')
    );
    let reference = req.external_ref.trim();
    let body = serde_json::json!({
        "batch_id": format!("payments-debit-{reference}"),
        "idempotency_key": format!("card-debit:{reference}"),
        "dry_run": false,
        "instructions": [{
            "instruction_type": "WITHDRAWAL",
            "debit_account": req.account_id,
            "credit_account": settlement_account,
            "amount": req.amount.to_string(),
            "denomination": req.denomination,
            "description": req.merchant.as_deref().unwrap_or("card purchase"),
        }],
    });
    let request = http.post(&url).json(&body);
    let request = crate::handlers::with_tenant(request, env_id);
    match tokio::time::timeout(budget, request.send()).await {
        Ok(Ok(resp)) => resp.status().is_success() || resp.status() == StatusCode::CONFLICT,
        Ok(Err(_)) | Err(_) => false,
    }
}

// ── Reads ──────────────────────────────────────────────────────────────────

const ANSWER_COLUMNS: &str = "id, external_ref, card_id, outcome, response_code, decline_reason, \
     amount, approved_amount, denomination, decision_id, certificate_id, hold_id, latency_ms";

fn row_to_answer(r: &sqlx::postgres::PgRow) -> AuthorisationAnswer {
    AuthorisationAnswer {
        id: r.get("id"),
        external_ref: r.get("external_ref"),
        card_id: r.get("card_id"),
        outcome: r.get("outcome"),
        response_code: r.get("response_code"),
        decline_reason: r.get("decline_reason"),
        amount: r.get("amount"),
        approved_amount: r.get("approved_amount"),
        denomination: r.get("denomination"),
        decision_id: r.get("decision_id"),
        certificate_id: r.get("certificate_id"),
        hold_id: r.get("hold_id"),
        latency_ms: r.get("latency_ms"),
        // The record does not carry the engine's sync state.
        hold_synced: None,
    }
}

/// Read the recorded answer for a reference. The record IS the answer: a
/// re-sent reference never decides or holds again.
async fn recorded_answer(
    conn: &mut sqlx::PgConnection,
    env_id: Uuid,
    external_ref: &str,
) -> Result<Option<AuthorisationAnswer>, (StatusCode, String)> {
    let row = sqlx::query(&format!(
        "SELECT {ANSWER_COLUMNS} FROM card_authorisations WHERE env_id = $1 AND external_ref = $2"
    ))
    .bind(env_id)
    .bind(external_ref)
    .fetch_optional(conn)
    .await
    .map_err(err_db)?;
    Ok(row.as_ref().map(row_to_answer))
}

/// Send the customer the notice of a decision or a capture (BRD-13).
///
/// The notice lands in the customer's existing messages page: a Sentin8:Post
/// message addressed to the customer's auth user, resolved through the
/// cardholder -> ledger customer link (the declared cross-schema grant). The
/// wording is plain; the notice is bounded and NEVER fatal - the decision is
/// already recorded and settled, so a refusal or a Post outage is logged and
/// skipped, never an error the network sees.
///
/// `cardholder_id` is the card's holder; `subject`/`body` are the plain words
/// from `crate::notices`.
async fn send_customer_notice(
    state: &AppState,
    env_id: Uuid,
    cardholder_id: Uuid,
    subject: &str,
    body: &str,
) {
    let Some(http) = state.config.switch_http.clone() else {
        return;
    };
    if state.config.sentin8_post_url.trim().is_empty() {
        return;
    }
    // Resolve the customer's auth user through the cardholder's customer id.
    // The read runs under the service's own context, not the caller's: the
    // notice is addressed by the platform, so it must find the holder whatever
    // card (or network) raised the decision. `holder:view-all` with `m2m` is
    // the cardholders SELECT policy's service-read branch.
    let recipient = {
        let mut tx = match state.pool.begin().await {
            Ok(tx) => tx,
            Err(e) => {
                tracing::debug!(error = %e, "notice: pool begin failed - skipped");
                return;
            }
        };
        let _ = sqlx::query(
            "SELECT sentin8_set_tenant_context($1, '', 'm2m', 'sentin8:holder:view-all')",
        )
        .bind(env_id)
        .execute(&mut *tx)
        .await;
        let row: Option<(Option<Uuid>, Option<String>)> = sqlx::query_as(
            "SELECT cu.sentin8_auth_user_id, cu.email
               FROM cardholders h
               JOIN ledger.customers cu ON cu.id = h.customer_id
              WHERE h.id = $1 AND h.env_id = $2
              LIMIT 1",
        )
        .bind(cardholder_id)
        .bind(env_id)
        .fetch_optional(&mut *tx)
        .await
        .unwrap_or(None);
        let _ = tx.commit().await;
        row
    };
    let (recipient_user_id, recipient_email) = match recipient {
        Some((user_id, email)) => (user_id, email),
        None => (None, None),
    };
    if recipient_user_id.is_none() && recipient_email.as_deref().unwrap_or("").is_empty() {
        // No addressable customer yet (a customer that never signed up): no
        // message can reach them. The decision record stands.
        tracing::debug!(cardholder_id = %cardholder_id, "notice: customer has no reachable recipient - skipped");
        return;
    }
    let ok = crate::notices::send_notice(
        &http,
        &state.config.sentin8_post_url,
        env_id,
        recipient_user_id,
        recipient_email.as_deref(),
        subject,
        body,
    )
    .await;
    if !ok {
        tracing::warn!(cardholder_id = %cardholder_id, "notice: Post did not accept the customer notice - decision stands");
    }
}

/// Read one card and its owner. The cardholders table is holder-scoped by
/// row security, so the read runs under the caller's full tenant context;
/// a card the caller may not see reads as absent.
async fn load_card(
    conn: &mut sqlx::PgConnection,
    card_id: Uuid,
) -> Result<Option<CardFacts>, (StatusCode, String)> {
    let row = sqlx::query(
        r#"SELECT c.id, c.cardholder_id, c.status, cp.type AS product_type,
                  cp.configuration AS configuration, c.account_id AS account_id
             FROM cards c
             LEFT JOIN card_products cp ON cp.id = c.card_product_id
            WHERE c.id = $1"#,
    )
    .bind(card_id)
    .fetch_optional(conn)
    .await
    .map_err(err_db)?;
    Ok(row.as_ref().map(|r| CardFacts {
        card_id: r.get("id"),
        cardholder_id: r.get("cardholder_id"),
        status: r.get("status"),
        product_type: r.get("product_type"),
        configuration: r.get("configuration"),
        account_id: r.try_get::<Option<Uuid>, _>("account_id").ok().flatten(),
    }))
}

// ── The hot path ───────────────────────────────────────────────────────────

/// Run the switch for one request: READ and decide, never write. The rules
/// are `authorisation_switch`'s; this function supplies the inputs in order
/// and releases the database before any network call.
async fn run(
    state: &AppState,
    a: &auth::AuthContext,
    req: &AuthorisationRequest,
    deadline: &switch::Deadline,
    env_id: Uuid,
) -> Result<Outcome, (StatusCode, String)> {
    let latency = || deadline.elapsed().as_millis() as i32;
    let decline = |reason| switch::local_decline(req, reason, latency());

    // A malformed request never reaches the card.
    if let Err(reason) = req.validate() {
        return Ok(Outcome::Unrecorded {
            answer: decline(reason),
        });
    }

    let external_ref = req.external_ref.trim().to_string();
    let mut tx = state.pool.begin().await.map_err(err_db)?;
    set_tenant_context_ext_for(&mut tx, env_id, a).await;

    // A repeated reference returns the recorded answer: no second decision,
    // no second hold.
    if let Some(recorded) = recorded_answer(&mut tx, env_id, &external_ref).await? {
        let recorded_card = recorded.card_id;
        tx.commit().await.map_err(err_db)?;
        return Ok(Outcome::Recorded {
            answer: recorded,
            // The card of a recorded answer is the row's own card; the
            // handler recognises an already-recorded answer by its id and
            // writes nothing.
            card: CardFacts {
                card_id: recorded_card,
                cardholder_id: Uuid::nil(),
                status: String::new(),
                product_type: None,
                configuration: None,
                account_id: None,
            },
        });
    }

    // The card gates first. An unknown card declines before anyone is
    // asked; there is no card to hang a row on, so it is unrecorded.
    let card = match load_card(&mut tx, req.card_id).await? {
        Some(c) => c,
        None => {
            tx.commit().await.map_err(err_db)?;
            return Ok(Outcome::Unrecorded {
                answer: decline(DeclineReason::UnknownCard),
            });
        }
    };
    if let Err(reason) = switch::card_gate(&card.status) {
        tx.commit().await.map_err(err_db)?;
        return Ok(Outcome::Recorded {
            answer: decline(reason),
            card,
        });
    }
    // The transaction is released before the network calls: a connection is
    // a scarce resource and the calls are bounded by the deadline, not by
    // the database.
    tx.commit().await.map_err(err_db)?;

    // A debit card takes the debit path (DESIGN.md "The debit rail"): it
    // debits the customer's own account and approves on the spot. It never
    // asks the credit engine and never places a hold against a line.
    if switch::is_debit_product(card.product_type.as_deref()) {
        // A debit card issued against an account is bound to THAT account
        // (cards.account_id): the purchase debits the card's own account and
        // a request naming a different account is refused, never redirected to
        // someone else's money. A card issued before the binding existed keeps
        // the per-request account.
        if let Some(bound) = card.account_id {
            if bound != req.account_id {
                tracing::warn!(
                    card_id = %card.card_id,
                    bound = %bound,
                    requested = %req.account_id,
                    "debit purchase names an account other than the card's own"
                );
                return Ok(Outcome::Recorded {
                    answer: decline(DeclineReason::InvalidRequest),
                    card,
                });
            }
        }
        // A product that declares a funding policy tops a short account up
        // from the customer's own places before it debits; a product that
        // declares none leaves a short account short (the plain debit path).
        // An unreadable policy is a refusal, never a silent guess.
        match switch::funding_policy(card.configuration.as_ref()) {
            Ok(Some(policy)) => {
                let settlement = match req.settlement_account_id {
                    Some(a) => a,
                    None => {
                        return Ok(Outcome::Recorded {
                            answer: decline(DeclineReason::InvalidRequest),
                            card,
                        })
                    }
                };
                return debit_purchase_with_top_up(
                    state, env_id, req, &card, &policy, settlement, deadline, &decline,
                )
                .await;
            }
            Ok(None) => return debit_purchase(state, env_id, req, &card, deadline, &decline).await,
            Err(reason) => {
                // A funding policy the switch cannot read is a product
                // misconfiguration: refuse the purchase, never guess a
                // direction (a guessed order would move the wrong money).
                tracing::warn!(
                    card_id = %card.card_id,
                    error = %reason,
                    "debit card product declares an unreadable funding policy"
                );
                return Ok(Outcome::Recorded {
                    answer: decline(DeclineReason::InvalidRequest),
                    card,
                });
            }
        }
    }

    let Some(http) = state.config.switch_http.clone() else {
        return Ok(Outcome::Recorded {
            answer: decline(DeclineReason::DecisionUnavailable),
            card,
        });
    };

    // Ask the credit engine, inside the time that remains.
    let decision = match deadline.remaining() {
        Some(budget) => match ask_decision(&http, state, env_id, req, budget).await {
            Some(Ok(d)) => d,
            _ => return declined_locally(decline(DeclineReason::DecisionUnavailable), card),
        },
        None => return declined_locally(decline(DeclineReason::DecisionUnavailable), card),
    };
    let (approved_amount, decision_id, certificate_id) = match switch::interpret_decision(&decision)
    {
        CreditVerdict::Approved {
            amount,
            ref decision,
        } => (amount, Some(decision.id), Some(decision.certificate_id)),
        CreditVerdict::Declined(reason) => {
            let mut answer = decline(reason);
            answer.decision_id = Some(decision.id);
            answer.certificate_id = Some(decision.certificate_id);
            return Ok(Outcome::Recorded { answer, card });
        }
    };

    // No hold, no approval: ask the ledger, inside the time that remains.
    let hold = match deadline.remaining() {
        Some(budget) => ask_hold(&http, state, env_id, req, approved_amount, budget).await,
        None => None,
    };
    let hold = match hold {
        Some(Ok(v)) => Some(v),
        Some(Err(_)) => Some(Err(HoldError::Unreachable("ledger unreachable".into()))),
        None => None,
    };
    let hold_id = match switch::confirm_hold(hold, deadline) {
        Ok(id) => id,
        Err(reason) => {
            let mut answer = decline(reason);
            answer.decision_id = Some(decision.id);
            answer.certificate_id = Some(decision.certificate_id);
            return Ok(Outcome::Recorded { answer, card });
        }
    };

    // Tell the credit engine which hold reserved its approval. This is
    // record-keeping AFTER the answer is settled: the hold is real and the
    // reservation exists, so a slow or unavailable engine here must not
    // turn a funded approval into a decline, and must not hold the
    // network's answer. The reference is simply left to be synced again.
    let hold_synced = sync_hold_to_lending(&http, state, env_id, decision.id, hold_id).await;

    // The answer is assembled only now that the hold is confirmed.
    Ok(Outcome::Recorded {
        answer: AuthorisationAnswer {
            // The nil placeholder: this approval has no row until `record`
            // writes it, which is the only moment it becomes an approval
            // anyone can see.
            id: Uuid::nil(),
            external_ref,
            card_id: req.card_id,
            outcome: "approved".into(),
            response_code: switch::response_code::APPROVED.into(),
            decline_reason: None,
            amount: req.amount,
            approved_amount,
            denomination: req.denomination.clone(),
            decision_id,
            certificate_id,
            hold_id: Some(hold_id),
            latency_ms: latency(),
            hold_synced: Some(hold_synced),
        },
        card,
    })
}

/// Tell the credit engine the hold that reserved one of its approvals.
///
/// Bounded, and never fatal to the authorization: the answer is already
/// settled when this runs, so the worst case is a reference that a later
/// pass syncs. Returns whether the engine records the hold.
///
/// The engine's endpoint is idempotent per decision: a re-send for a
/// decision that already carries a hold answers 409 with that fact, which
/// means the hold IS recorded. Only a genuine refusal, or an unreachable
/// engine, leaves the reference for the reconciliation sweep.
async fn sync_hold_to_lending(
    http: &reqwest::Client,
    state: &AppState,
    env_id: Uuid,
    decision_id: Uuid,
    hold_id: Uuid,
) -> bool {
    let url = format!(
        "{}/v1/authorisations/{}/hold",
        state.config.lending_url.trim_end_matches('/'),
        decision_id
    );
    let request = http
        .post(&url)
        .json(&serde_json::json!({ "hold_id": hold_id.to_string() }));
    let request = crate::handlers::with_tenant(request, env_id);
    let resp = match tokio::time::timeout(HOLD_SYNC_BUDGET, request.send()).await {
        Ok(Ok(resp)) => resp,
        _ => return false,
    };
    if resp.status().is_success() {
        return true;
    }
    if resp.status() == reqwest::StatusCode::CONFLICT {
        // A decision that already carries a hold is synced. The other
        // conflict ("it reserved nothing") is not, and stays owed.
        let body = tokio::time::timeout(HOLD_SYNC_BUDGET, resp.text())
            .await
            .ok()
            .and_then(|r| r.ok())
            .unwrap_or_default();
        return body.contains("already carries a hold");
    }
    false
}

/// How long the hold sync may take before it is left for a later pass.
const HOLD_SYNC_BUDGET: Duration = Duration::from_millis(400);

fn declined_locally(
    answer: AuthorisationAnswer,
    card: CardFacts,
) -> Result<Outcome, (StatusCode, String)> {
    Ok(Outcome::Recorded { answer, card })
}

// ── Writes ─────────────────────────────────────────────────────────────────

/// The audit row for one authorization. Written for every answer, recorded
/// or not, so the count of asks is complete.
#[allow(clippy::too_many_arguments)]
async fn audit_row(
    tx: &mut sqlx::PgConnection,
    env_id: Uuid,
    actor: &str,
    subject_id: Option<Uuid>,
    req: &AuthorisationRequest,
    answer: &AuthorisationAnswer,
) -> Result<(), (StatusCode, String)> {
    sqlx::query(
        r#"INSERT INTO audit_events
             (env_id, actor_user_id, action, target_resource_type, target_resource_id,
              correlation_id, timestamp)
           VALUES ($1, $2, 'card.authorisation', 'card_authorisation', $3, $4, now())"#,
    )
    .bind(env_id)
    .bind(actor)
    .bind(
        subject_id
            .map(|u| u.to_string())
            .unwrap_or_else(|| req.external_ref.trim().to_string()),
    )
    .bind(
        serde_json::json!({
            "external_ref": req.external_ref.trim(),
            "card_id": req.card_id,
            "outcome": answer.outcome,
            "response_code": answer.response_code,
            "decline_reason": answer.decline_reason,
            "amount": req.amount.to_string(),
            "approved_amount": answer.approved_amount.to_string(),
            "decision_id": answer.decision_id,
            "certificate_id": answer.certificate_id,
            "hold_id": answer.hold_id,
        })
        .to_string(),
    )
    .execute(tx)
    .await
    .map_err(err_db)?;
    Ok(())
}

/// Record a known card's authorization: one row, its audit row and its
/// event, in the caller's transaction. Returns the answer as recorded.
#[allow(clippy::too_many_arguments)]
async fn record(
    tx: &mut sqlx::PgConnection,
    env_id: Uuid,
    actor: &str,
    publisher: event_streaming::PublisherIdentity,
    req: &AuthorisationRequest,
    card: &CardFacts,
    answer: &AuthorisationAnswer,
) -> Result<AuthorisationAnswer, (StatusCode, String)> {
    let row = sqlx::query(&format!(
        r#"INSERT INTO card_authorisations
             (env_id, external_ref, card_id, cardholder_id, line_id, outcome, response_code,
              decline_reason, amount, approved_amount, denomination, merchant,
              decision_id, certificate_id, hold_id, latency_ms, account_id, hold_synced)
           VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18)
           RETURNING {ANSWER_COLUMNS}"#
    ))
    .bind(env_id)
    .bind(req.external_ref.trim())
    .bind(req.card_id)
    .bind(card.cardholder_id)
    .bind(req.line_id)
    .bind(&answer.outcome)
    .bind(&answer.response_code)
    .bind(answer.decline_reason.as_deref())
    .bind(req.amount)
    .bind(answer.approved_amount)
    .bind(&req.denomination)
    .bind(req.merchant.as_deref())
    .bind(answer.decision_id)
    .bind(answer.certificate_id)
    .bind(answer.hold_id)
    .bind(answer.latency_ms)
    // The funding account, so a capture on a later request can re-place the
    // hold without the original authorization request.
    .bind(req.account_id)
    // An approval whose hold the engine has not recorded waits for the
    // reconciliation sweep. A decline, and an approval the engine already
    // carries, has nothing to reconcile.
    .bind(
        !(answer.outcome == "approved"
            && answer.decision_id.is_some()
            && answer.hold_synced == Some(false)),
    )
    .fetch_one(&mut *tx)
    .await;

    let row = match row {
        Ok(r) => r,
        // Two asks for one reference at once: the unique key admits one
        // row, and the loser answers with the winner's record.
        Err(e) if is_unique_violation(&e) => {
            return match recorded_answer(tx, env_id, req.external_ref.trim()).await? {
                Some(winner) => Ok(winner),
                None => Err((
                    StatusCode::CONFLICT,
                    "the reference is being answered".into(),
                )),
            }
        }
        Err(e) => return Err(err_db(e)),
    };
    let recorded = row_to_answer(&row);

    audit_row(tx, env_id, actor, Some(recorded.id), req, &recorded).await?;

    event_streaming::emit_event_tx(
        &mut *tx,
        env_id,
        event_streaming::ResourceType::CardAuthorisation,
        &recorded.id.to_string(),
        if recorded.outcome == "approved" {
            "approved"
        } else {
            "declined"
        },
        None,
        Some(serde_json::to_value(&recorded).unwrap_or(serde_json::Value::Null)),
        publisher,
    )
    .await
    .map_err(|e| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("event insert failed: {e}"),
        )
    })?;

    // An approval consumed one transaction counter on the card.
    if recorded.outcome == "approved" {
        sqlx::query(
            "UPDATE cards SET atc_counter = atc_counter + 1, updated_at = now() WHERE id = $1",
        )
        .bind(req.card_id)
        .execute(&mut *tx)
        .await
        .map_err(err_db)?;
    }
    Ok(recorded)
}

fn is_unique_violation(e: &sqlx::Error) -> bool {
    matches!(e, sqlx::Error::Database(ref db) if db.is_unique_violation())
}

// ── Handlers ──────────────────────────────────────────────────────────────

/// `POST /v1/authorisations` - the hot path. A network asks; the switch
/// answers: approved with its hold, or declined with its reason.
#[utoipa::path(
    post,
    path = "/v1/authorisations",
    request_body = AuthorisationRequest,
    responses(
        (status = 200, description = "The answer", body = AuthorisationAnswer),
        (status = 401, description = "Not authenticated"),
        (status = 403, description = "Missing bank8:payments:authorisations:write"),
    ),
    security(("bank8:payments:authorisations:write" = [])),
    tag = "authorisations",
)]
pub async fn authorise(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<AuthorisationRequest>,
) -> Result<Json<AuthorisationAnswer>, (StatusCode, String)> {
    let deadline = switch::Deadline::start(switch::AUTH_DEADLINE);
    let a = auth::verify(&state.workload_registry, &state.config, &headers).await?;
    crate::policy::require(
        &state.policy,
        &a,
        &headers,
        sentin8::shield::EvalTarget::new("bank8:payments:authorisations:write"),
    )
    .await?;
    // The tenant the request is for: the platform's per-request tenancy
    // carrier (`x-sentin8-target-env-id`) when a peer or an operator acting
    // for a tenant names one, else the caller's own env.
    let env_id = resolve_request_env(&a, &headers)?;

    let outcome = run(&state, &a, &req, &deadline, env_id).await?;

    // Write once, after the network calls: the record, its audit row and
    // its event on one transaction.
    let mut tx = state.pool.begin().await.map_err(err_db)?;
    set_tenant_context_ext_for(&mut tx, env_id, &a).await;
    // Track the card's holder and whether this pass produced the answer (a
    // repeated reference is not a new decision and sends no second notice).
    let mut notice_holder: Option<Uuid> = None;
    let mut freshly_decided = false;
    let answer = match outcome {
        // A repeated reference: the answer is the record itself.
        Outcome::Recorded { answer, card: _ } if is_recorded(&answer) => answer,
        Outcome::Recorded { answer, card } => {
            notice_holder = Some(card.cardholder_id);
            freshly_decided = true;
            let publisher = event_streaming::PublisherIdentity::from_parts(
                bearer_token_of(&headers),
                Some(a.subject().to_string()),
            );
            record(
                &mut tx,
                env_id,
                &a.subject(),
                publisher,
                &req,
                &card,
                &answer,
            )
            .await?
        }
        Outcome::Unrecorded { answer } => {
            audit_row(&mut tx, env_id, &a.subject(), None, &req, &answer).await?;
            answer
        }
    };
    tx.commit().await.map_err(err_db)?;

    // BRD-13: tell the customer, in plain words, what the decision was and
    // why. Bounded and never fatal - the decision is recorded and stands; a
    // Post outage only skips the notice.
    if freshly_decided {
        if let Some(holder) = notice_holder {
            let (subject, body) = crate::notices::decision_notice(&answer);
            send_customer_notice(&state, env_id, holder, &subject, &body).await;
        }
    }

    Ok(Json(answer))
}

/// Whether an answer is a record read during `run` (a repeated reference)
/// rather than one produced on this pass. A produced answer carries the nil
/// placeholder id the record replaces; a read one carries its row's id.
fn is_recorded(answer: &AuthorisationAnswer) -> bool {
    !answer.id.is_nil()
}

/// `GET /v1/authorisations/{ref}` - the recorded answer for a network
/// reference, for a network that asks again or an operator resolving a
/// dispute.
#[utoipa::path(
    get,
    path = "/v1/authorisations/{ref}",
    params(("ref" = String, Path, description = "The network reference")),
    responses(
        (status = 200, description = "The recorded answer", body = AuthorisationAnswer),
        (status = 404, description = "No authorization carries this reference"),
    ),
    security(("bank8:payments:authorisations:read" = [])),
    tag = "authorisations",
)]
pub async fn get_authorisation(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(reference): Path<String>,
) -> Result<Json<AuthorisationAnswer>, (StatusCode, String)> {
    let a = auth::verify(&state.workload_registry, &state.config, &headers).await?;
    crate::policy::require(
        &state.policy,
        &a,
        &headers,
        sentin8::shield::EvalTarget::new("bank8:payments:authorisations:read"),
    )
    .await?;
    let env_id = resolve_request_env(&a, &headers)?;
    let mut tx = state.pool.begin().await.map_err(err_db)?;
    set_tenant_context_ext_for(&mut tx, env_id, &a).await;
    let answer = recorded_answer(&mut tx, env_id, reference.trim())
        .await?
        .ok_or((
            StatusCode::NOT_FOUND,
            "no authorization carries this reference".into(),
        ))?;
    tx.commit().await.map_err(err_db)?;
    Ok(Json(answer))
}

/// `GET /v1/cards/{id}/authorisations` - one card's authorizations, newest
/// first: the history a card's detail page and a dispute read.
#[utoipa::path(
    get,
    path = "/v1/cards/{id}/authorisations",
    params(("id" = Uuid, Path, description = "Card id")),
    responses(
        (status = 200, description = "The card's authorizations", body = [AuthorisationAnswer]),
        (status = 403, description = "Missing bank8:payments:authorisations:read"),
    ),
    security(("bank8:payments:authorisations:read" = [])),
    tag = "authorisations",
)]
pub async fn list_card_authorisations(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<Uuid>,
) -> Result<Json<Vec<AuthorisationAnswer>>, (StatusCode, String)> {
    let a = auth::verify(&state.workload_registry, &state.config, &headers).await?;
    crate::policy::require(
        &state.policy,
        &a,
        &headers,
        sentin8::shield::EvalTarget::new("bank8:payments:authorisations:read"),
    )
    .await?;
    let env_id = resolve_request_env(&a, &headers)?;
    let mut tx = state.pool.begin().await.map_err(err_db)?;
    set_tenant_context_ext_for(&mut tx, env_id, &a).await;
    let rows = sqlx::query(&format!(
        "SELECT {ANSWER_COLUMNS} FROM card_authorisations WHERE env_id = $1 AND card_id = $2 \
         ORDER BY created_at DESC LIMIT 200"
    ))
    .bind(env_id)
    .bind(id)
    .fetch_all(&mut *tx)
    .await
    .map_err(err_db)?;
    tx.commit().await.map_err(err_db)?;
    Ok(Json(rows.iter().map(row_to_answer).collect()))
}

// ── Capture and presentment ────────────────────────────────────────────────

/// One presentment as the acquirer sends it.
#[derive(Debug, Clone, Deserialize, Serialize, ToSchema)]
pub struct CaptureRequest {
    /// The acquirer's reference for this presentment. The idempotency key:
    /// a re-send returns the recorded capture.
    pub capture_ref: String,
    /// The amount that actually settled, which must sit inside the approval.
    pub settled_amount: Decimal,
    /// The acquirer's settlement account: where the drawn amount lands. A
    /// card draw funds the customer's purchase, so the money leaves the
    /// line's account for the party that is owed it.
    pub settlement_account_id: Uuid,
}

/// The answer to a presentment. `refusal` is set when the presentment was
/// not accepted, and says why; the hold is untouched in every such case.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct CaptureAnswer {
    /// The authorization record's id, when one was found.
    pub id: Option<Uuid>,
    /// The network reference of the authorization.
    pub external_ref: String,
    /// The record's capture state after this request.
    pub capture_state: String,
    /// The settled amount, set only once the capture settled.
    pub settled_amount: Option<Decimal>,
    /// The ledger hold that reserves the settled amount once captured.
    pub hold_id: Option<Uuid>,
    /// Where the draw behind a settled capture stands. The reservation is
    /// settled either way; this says whether the money moved.
    pub draw: Option<DrawState>,
    pub refusal: Option<String>,
}

impl CaptureAnswer {
    fn state(id: Option<Uuid>, external_ref: &str, state: &str) -> Self {
        Self {
            id,
            external_ref: external_ref.to_string(),
            capture_state: state.to_string(),
            settled_amount: None,
            hold_id: None,
            draw: None,
            refusal: None,
        }
    }

    fn refused(mut self, reason: &str) -> Self {
        self.refusal = Some(reason.to_string());
        self
    }
}

/// What the capture path needs from an approved authorization, all of it
/// from the record itself: a later request no longer has the original
/// authorization request at hand.
struct Capturable {
    id: Uuid,
    /// The credit engine's decision this authorization recorded, which the
    /// capture asks it to draw.
    decision_id: Option<Uuid>,
    approved_amount: Decimal,
    hold_id: Uuid,
    account_id: Uuid,
    denomination: String,
    capture_state: switch::CaptureState,
    /// The card's holder, for the customer notice of the capture.
    cardholder_id: Uuid,
}

fn capture_state_from(s: &str) -> switch::CaptureState {
    match s {
        "releasing" => switch::CaptureState::Releasing,
        "captured" => switch::CaptureState::Captured,
        "expired" => switch::CaptureState::Expired,
        _ => switch::CaptureState::AwaitingPresentment,
    }
}

async fn load_capturable(
    conn: &mut sqlx::PgConnection,
    env_id: Uuid,
    external_ref: &str,
) -> Result<Option<Capturable>, (StatusCode, String)> {
    let row = sqlx::query(
        "SELECT id, decision_id, approved_amount, hold_id, account_id, denomination, \
                capture_state, cardholder_id \
         FROM card_authorisations WHERE env_id = $1 AND external_ref = $2",
    )
    .bind(env_id)
    .bind(external_ref)
    .fetch_optional(conn)
    .await
    .map_err(err_db)?;
    Ok(row.as_ref().map(|r| Capturable {
        id: r.get("id"),
        decision_id: r.get::<Option<Uuid>, _>("decision_id"),
        approved_amount: r.get("approved_amount"),
        hold_id: r.get::<Option<Uuid>, _>("hold_id").unwrap_or_default(),
        account_id: r.get("account_id"),
        denomination: r.get("denomination"),
        capture_state: capture_state_from(r.get("capture_state")),
        cardholder_id: r.get("cardholder_id"),
    }))
}

/// Read the capture recorded for a capture reference. The record is the
/// answer: a re-sent capture never releases or holds again.
async fn recorded_capture(
    conn: &mut sqlx::PgConnection,
    env_id: Uuid,
    capture_ref: &str,
) -> Result<Option<CaptureAnswer>, (StatusCode, String)> {
    let row = sqlx::query(
        "SELECT id, external_ref, capture_state, captured_amount, hold_id \
         FROM card_authorisations WHERE env_id = $1 AND capture_ref = $2",
    )
    .bind(env_id)
    .bind(capture_ref)
    .fetch_optional(conn)
    .await
    .map_err(err_db)?;
    Ok(row.as_ref().map(|r| CaptureAnswer {
        id: Some(r.get("id")),
        external_ref: r.get("external_ref"),
        capture_state: r.get("capture_state"),
        settled_amount: Some(r.get::<Decimal, _>("captured_amount")),
        hold_id: r.get("hold_id"),
        // The record does not carry the draw's state; it lives on the
        // engine's decision.
        draw: None,
        refusal: None,
    }))
}

/// Ask the ledger to release a hold, recording why. A 409 is the retry case -
/// the hold was released on a pass that ended before the record moved on - so
/// it counts as released, not as a failure.
async fn release_hold(
    http: &reqwest::Client,
    state: &AppState,
    env_id: Uuid,
    hold_id: Uuid,
    reason: &str,
) -> Result<(), HoldError> {
    let url = format!(
        "{}/v1/holds/{}",
        state.config.ledger_url.trim_end_matches('/'),
        hold_id
    );
    let request = http
        .delete(&url)
        .json(&serde_json::json!({ "release_reason": reason }));
    let request = crate::handlers::with_tenant(request, env_id);
    let resp = request
        .send()
        .await
        .map_err(|e| HoldError::Unreachable(e.to_string()))?;
    match resp.status() {
        s if s.is_success() || s == StatusCode::CONFLICT => Ok(()),
        s => Err(HoldError::Refused(format!(
            "ledger refused the release: {s}"
        ))),
    }
}

/// Ask the ledger for the capture hold, idempotent on
/// `(account, card_capture, capture_ref)`.
async fn place_capture_hold(
    http: &reqwest::Client,
    state: &AppState,
    env_id: Uuid,
    capturable: &Capturable,
    capture_ref: &str,
    amount: Decimal,
) -> Result<Result<Uuid, HoldError>, HoldError> {
    let url = format!("{}/v1/holds", state.config.ledger_url.trim_end_matches('/'));
    let body = serde_json::json!({
        "account_id": capturable.account_id,
        "denomination": capturable.denomination,
        "amount": amount,
        "reason": "card_capture",
        "external_ref": capture_ref,
    });
    let request = http.post(&url).json(&body);
    let request = crate::handlers::with_tenant(request, env_id);
    let resp = request
        .send()
        .await
        .map_err(|e| HoldError::Unreachable(e.to_string()))?;
    parse_hold(resp).await.map_err(HoldError::Unreachable)
}

/// `POST /v1/authorisations/{ref}/capture` - presentment: settle an
/// approved authorization at its settled amount.
///
/// The record's capture state makes the two ledger calls safe to retry: the
/// row moves to `releasing` before the authorization hold is released and
/// to `captured` only after the capture hold is confirmed, so a capture
/// retried after a crash converges on `captured` instead of releasing or
/// holding twice.
#[utoipa::path(
    post,
    path = "/v1/authorisations/{ref}/capture",
    params(("ref" = String, Path, description = "The network reference of the authorization")),
    request_body = CaptureRequest,
    responses(
        (status = 200, description = "The capture", body = CaptureAnswer),
        (status = 401, description = "Not authenticated"),
        (status = 403, description = "Missing bank8:payments:authorisations:write"),
        (status = 404, description = "No authorization carries this reference"),
    ),
    security(("bank8:payments:authorisations:write" = [])),
    tag = "authorisations",
)]
pub async fn capture(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(reference): Path<String>,
    Json(req): Json<CaptureRequest>,
) -> Result<Json<CaptureAnswer>, (StatusCode, String)> {
    let a = auth::verify(&state.workload_registry, &state.config, &headers).await?;
    crate::policy::require(
        &state.policy,
        &a,
        &headers,
        sentin8::shield::EvalTarget::new("bank8:payments:authorisations:write"),
    )
    .await?;
    let env_id = resolve_request_env(&a, &headers)?;
    let capture_ref = req.capture_ref.trim().to_string();
    let reference = reference.trim().to_string();

    // A blank capture reference is no reference: it cannot be made
    // idempotent, so it is refused before anything is read.
    if capture_ref.is_empty() {
        return Ok(Json(
            CaptureAnswer::state(
                None,
                &reference,
                switch::CaptureState::AwaitingPresentment.as_str(),
            )
            .refused("blank_capture_ref"),
        ));
    }

    // Read, then release the database: no transaction is held across the
    // ledger calls.
    let read = {
        let mut tx = state.pool.begin().await.map_err(err_db)?;
        set_tenant_context_ext_for(&mut tx, env_id, &a).await;
        // A repeated capture reference returns the recorded capture.
        let recorded = recorded_capture(&mut tx, env_id, &capture_ref).await?;
        // Nothing is loaded when the capture is already recorded: the
        // recorded answer is the whole reply.
        let loaded = if recorded.is_some() {
            None
        } else {
            load_capturable(&mut tx, env_id, &reference).await?
        };
        tx.commit().await.map_err(err_db)?;
        (recorded, loaded)
    };
    // Rule 2: the recorded capture is the answer to a repeated reference.
    if let Some(recorded) = read.0 {
        return Ok(Json(recorded));
    }
    let Some(capturable) = read.1 else {
        return Err((
            StatusCode::NOT_FOUND,
            "no authorization carries this reference".into(),
        ));
    };

    // Rules 1 and 3: the settled amount must sit inside the approval, and
    // only an authorization awaiting its presentment may be captured. A
    // refusal never changes the hold.
    let plan = match switch::plan_capture(
        capturable.approved_amount,
        req.settled_amount,
        capturable.capture_state,
    ) {
        Ok(plan) => plan,
        Err(reason) => {
            let answer = CaptureAnswer::state(
                Some(capturable.id),
                &reference,
                capturable.capture_state.as_str(),
            );
            return Ok(Json(answer.refused(&capture_refusal(&reason))));
        }
    };

    // Step 1: claim the capture on the record. The guard is the state, so
    // two presentments cannot both claim it.
    let claimed = {
        let mut tx = state.pool.begin().await.map_err(err_db)?;
        set_tenant_context_ext_for(&mut tx, env_id, &a).await;
        let claimed = sqlx::query(
            r#"UPDATE card_authorisations
                  SET capture_ref = $3, captured_amount = $4, captured_at = now(),
                      capture_state = 'releasing', updated_at = now()
                WHERE id = $1 AND env_id = $2 AND capture_state = 'awaiting_presentment'
                RETURNING id"#,
        )
        .bind(capturable.id)
        .bind(env_id)
        .bind(&capture_ref)
        .bind(req.settled_amount)
        .fetch_optional(&mut *tx)
        .await;
        let claimed = match claimed {
            Ok(c) => c,
            // The capture reference belongs to another capture: answer
            // with that one.
            Err(e) if is_unique_violation(&e) => {
                let recorded = recorded_capture(&mut tx, env_id, &capture_ref).await?;
                tx.commit().await.map_err(err_db)?;
                return match recorded {
                    Some(recorded) => Ok(Json(recorded)),
                    None => Err((
                        StatusCode::CONFLICT,
                        "the capture reference is in use".into(),
                    )),
                };
            }
            Err(e) => return Err(err_db(e)),
        };
        tx.commit().await.map_err(err_db)?;
        claimed
    };
    if claimed.is_none() {
        // Another presentment claimed it between the read and the claim.
        return Ok(Json(
            CaptureAnswer::state(
                Some(capturable.id),
                &reference,
                capturable.capture_state.as_str(),
            )
            .refused("already_claimed"),
        ));
    }

    let Some(http) = state.config.switch_http.clone() else {
        // The claim stands (the state is `releasing`); a retried capture
        // with a live transport converges from there.
        return Ok(Json(
            CaptureAnswer::state(
                Some(capturable.id),
                &reference,
                switch::CaptureState::Releasing.as_str(),
            )
            .refused("ledger_unavailable"),
        ));
    };

    // Step 2: settle the reservation, by the plan. `KeepHold` releases
    // nothing; `ReleaseAndRehold` releases the authorization hold and
    // places the capture hold, each idempotent on its own key.
    let hold = match plan {
        switch::CapturePlan::KeepHold => Ok(capturable.hold_id),
        switch::CapturePlan::ReleaseAndRehold { .. } => {
            async {
                release_hold(&http, &state, env_id, capturable.hold_id, "card_capture").await?;
                place_capture_hold(
                    &http,
                    &state,
                    env_id,
                    &capturable,
                    &capture_ref,
                    req.settled_amount,
                )
                .await?
            }
            .await
        }
    };

    // Step 3: record the settled reservation, guarded on `releasing`. A
    // failure leaves the row in `releasing`, which a retry converges from.
    let settled = match hold {
        Ok(hold_id) => hold_id,
        Err(reason) => {
            // The reservation could not be settled. The row stays in
            // `releasing`, and the reason is the ledger's own.
            return Ok(Json(
                CaptureAnswer::state(
                    Some(capturable.id),
                    &reference,
                    switch::CaptureState::Releasing.as_str(),
                )
                .refused(&format!("hold_not_settled: {reason:?}")),
            ));
        }
    };
    {
        let mut tx = state.pool.begin().await.map_err(err_db)?;
        set_tenant_context_ext_for(&mut tx, env_id, &a).await;
        sqlx::query(
            r#"UPDATE card_authorisations
                  SET capture_state = 'captured', hold_id = $3, hold_released_at = now(),
                      updated_at = now()
                WHERE id = $1 AND env_id = $2 AND capture_state = 'releasing'"#,
        )
        .bind(capturable.id)
        .bind(env_id)
        .bind(settled)
        .execute(&mut *tx)
        .await
        .map_err(err_db)?;
        tx.commit().await.map_err(err_db)?;
    }

    // Step 4: the draw. The reservation is settled; the credit engine now
    // turns the approved decision into the money movement, from the line's
    // account to the acquirer's settlement account. The engine draws a decision at most once
    // (its own guarded rule), so calling it on every capture attempt is
    // safe: a retry finds the recorded draw instead of drawing twice.
    let Some(decision_id) = capturable.decision_id else {
        // The record carries no decision for the engine to draw. The
        // reservation is settled; the draw is owed and a later pass
        // settles it once the decision is known.
        let mut tx = state.pool.begin().await.map_err(err_db)?;
        set_tenant_context_ext_for(&mut tx, env_id, &a).await;
        sqlx::query(
            r#"UPDATE card_authorisations
                  SET draw_state = 'owed', settlement_account_id = $3, updated_at = now()
                WHERE id = $1 AND env_id = $2"#,
        )
        .bind(capturable.id)
        .bind(env_id)
        .bind(req.settlement_account_id)
        .execute(&mut *tx)
        .await
        .map_err(err_db)?;
        tx.commit().await.map_err(err_db)?;
        let (subject, body) = crate::notices::capture_notice(
            &capturable.approved_amount,
            &req.settled_amount,
            &capturable.denomination,
        );
        send_customer_notice(&state, env_id, capturable.cardholder_id, &subject, &body).await;
        return Ok(Json(CaptureAnswer {
            id: Some(capturable.id),
            external_ref: reference,
            capture_state: switch::CaptureState::Captured.as_str().to_string(),
            settled_amount: Some(req.settled_amount),
            hold_id: Some(settled),
            draw: Some(DrawState::Owed),
            refusal: None,
        }));
    };

    let draw = draw_on_lending(&http, &state, env_id, decision_id, &req).await;

    // Record the draw's state so an owed draw is found by the reconciliation
    // sweep and a posted one is never retried. The settlement account rides
    // the record so a later pass can retry without the presentment.
    let (draw_state, draw_posting_id) = match &draw {
        DrawState::Posted(posting_id) => ("posted", *posting_id),
        DrawState::Owed | DrawState::Unconfirmed => ("owed", None),
    };
    {
        let mut tx = state.pool.begin().await.map_err(err_db)?;
        set_tenant_context_ext_for(&mut tx, env_id, &a).await;
        sqlx::query(
            r#"UPDATE card_authorisations
                  SET draw_state = $3, draw_posting_id = $4, settlement_account_id = $5,
                      updated_at = now()
                WHERE id = $1 AND env_id = $2"#,
        )
        .bind(capturable.id)
        .bind(env_id)
        .bind(draw_state)
        .bind(draw_posting_id)
        .bind(req.settlement_account_id)
        .execute(&mut *tx)
        .await
        .map_err(err_db)?;
        tx.commit().await.map_err(err_db)?;
    }

    // The draw posted: the sale is now a settled posting against the line's
    // balance, so the hold that reserved it has nothing left to reserve. A
    // hold released here is final history; releasing one already gone is the
    // retry case and not an error. A draw still owed keeps the hold: the
    // reservation must stand until the money has actually moved.
    if matches!(draw, DrawState::Posted(_)) {
        let released = release_hold(&http, &state, env_id, settled, "draw_posted")
            .await
            .is_ok();
        if released {
            let mut tx = state.pool.begin().await.map_err(err_db)?;
            set_tenant_context_ext_for(&mut tx, env_id, &a).await;
            sqlx::query(
                r#"UPDATE card_authorisations
                      SET hold_released_at = now(), updated_at = now()
                    WHERE id = $1 AND env_id = $2 AND hold_id = $3"#,
            )
            .bind(capturable.id)
            .bind(env_id)
            .bind(settled)
            .execute(&mut *tx)
            .await
            .map_err(err_db)?;
            tx.commit().await.map_err(err_db)?;
        }
    }

    // BRD-13: tell the customer, in plain words, what was taken and for how
    // much. Bounded and never fatal - the capture is settled and stands.
    let (subject, body) = crate::notices::capture_notice(
        &capturable.approved_amount,
        &req.settled_amount,
        &capturable.denomination,
    );
    send_customer_notice(&state, env_id, capturable.cardholder_id, &subject, &body).await;

    Ok(Json(CaptureAnswer {
        id: Some(capturable.id),
        external_ref: reference,
        capture_state: switch::CaptureState::Captured.as_str().to_string(),
        settled_amount: Some(req.settled_amount),
        hold_id: Some(settled),
        draw: Some(draw),
        refusal: None,
    }))
}

/// Ask the credit engine to draw the approved decision this capture
/// settled.
///
/// Bounded, and reported rather than fatal: the reservation is already
/// settled when this runs, so a slow or unavailable engine leaves a capture
/// whose draw is still owed. The answer says so, and a retried capture
/// re-attempts the draw without settling the reservation a second time.
async fn draw_on_lending(
    http: &reqwest::Client,
    state: &AppState,
    env_id: Uuid,
    decision_id: Uuid,
    req: &CaptureRequest,
) -> DrawState {
    let url = format!(
        "{}/v1/authorisations/{}/capture",
        state.config.lending_url.trim_end_matches('/'),
        decision_id
    );
    // The line's account is the source (lending takes it from the line
    // itself); the acquirer's settlement account is where the purchase is
    // paid to.
    let body = serde_json::json!({
        "settled_amount": req.settled_amount,
        "destination_account_id": req.settlement_account_id,
        "capture_ref": req.capture_ref,
    });
    let request = http.post(&url).json(&body);
    let request = crate::handlers::with_tenant(request, env_id);
    match tokio::time::timeout(DRAW_BUDGET, request.send()).await {
        Ok(Ok(resp)) if resp.status().is_success() => {
            match resp.json::<serde_json::Value>().await {
                Ok(v) => DrawState::Posted(
                    v.get("draw_posting_id")
                        .and_then(|p| p.as_str())
                        .and_then(|s| Uuid::parse_str(s).ok()),
                ),
                Err(_) => DrawState::Unconfirmed,
            }
        }
        // The engine has already drawn this decision: the draw stands.
        Ok(Ok(resp)) if resp.status() == StatusCode::CONFLICT => DrawState::Posted(None),
        _ => DrawState::Owed,
    }
}

/// How long the draw may take before it is left owed for a later pass.
const DRAW_BUDGET: Duration = Duration::from_millis(600);

/// Where the draw behind a capture stands. The reservation is settled
/// either way; this says whether the money moved.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub enum DrawState {
    /// The engine drew the decision; the posting id is the ledger's when
    /// the engine reported one.
    Posted(Option<Uuid>),
    /// The engine did not answer in time or refused; the draw is still owed.
    Owed,
    /// The engine accepted but its answer could not be read; a retried
    /// capture reads the recorded draw.
    Unconfirmed,
}

/// The refusal reason for a refused presentment, in the record's words.
fn capture_refusal(reason: &switch::CaptureRefusal) -> String {
    match reason {
        switch::CaptureRefusal::AmountOutsideApproval => "amount_outside_approval".to_string(),
        switch::CaptureRefusal::NotAwaitingPresentment(state) => {
            format!("not_awaiting_presentment:{}", state.as_str())
        }
        switch::CaptureRefusal::UnknownAuthorization => "unknown_authorization".to_string(),
    }
}

// ── Expiry: the presentment window ─────────────────────────────────────────

/// The result of one expiry sweep.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct ExpirySweepResult {
    /// Authorizations examined by the sweep.
    pub examined: u64,
    /// Authorizations whose hold was released because no presentment
    /// arrived in time.
    pub expired: u64,
    /// Authorizations past the window whose hold could not be released;
    /// they stay as they are and the next sweep tries again.
    pub failed: u64,
}

/// Release the holds of approved authorizations whose presentment never
/// arrived (DESIGN.md rule 5 of capture).
///
/// An approved authorization with no capture older than the presentment
/// window stops consuming the limit: its hold is released and it becomes
/// `expired`. The record moves to `releasing` before the ledger is asked,
/// so a sweep that ends between the two converges on the next pass instead
/// of releasing a hold against a record that still claims it.
async fn expire_unpresented(
    state: &AppState,
    env_id: Uuid,
) -> Result<ExpirySweepResult, (StatusCode, String)> {
    let window = chrono::Utc::now() - switch::PRESENTMENT_WINDOW;
    let due = {
        let mut tx = state.pool.begin().await.map_err(err_db)?;
        set_tenant_context(&mut tx, env_id).await;
        let due = sqlx::query(
            r#"UPDATE card_authorisations
                  SET capture_state = 'releasing', updated_at = now()
                WHERE env_id = $1
                  AND capture_state = 'awaiting_presentment'
                  AND outcome = 'approved'
                  AND created_at < $2
                RETURNING id, hold_id, account_id, approved_amount, denomination"#,
        )
        .bind(env_id)
        .bind(window)
        .fetch_all(&mut *tx)
        .await
        .map_err(err_db)?;
        tx.commit().await.map_err(err_db)?;
        due
    };

    let mut result = ExpirySweepResult {
        examined: due.len() as u64,
        expired: 0,
        failed: 0,
    };
    let Some(http) = state.config.switch_http.clone() else {
        // No transport: every due authorization is left in `releasing`, and
        // the sweep reports them as not released rather than pretending.
        result.failed = result.examined;
        return Ok(result);
    };

    for row in &due {
        let hold_id: Option<Uuid> = row.get("hold_id");
        let released = match hold_id {
            Some(hold_id) => release_hold(&http, state, env_id, hold_id, "authorisation_expired")
                .await
                .is_ok(),
            // No hold to release: the reservation is already gone.
            None => true,
        };
        let mut tx = state.pool.begin().await.map_err(err_db)?;
        set_tenant_context(&mut tx, env_id).await;
        if released {
            sqlx::query(
                r#"UPDATE card_authorisations
                      SET capture_state = 'expired', hold_released_at = now(), updated_at = now()
                    WHERE id = $1 AND env_id = $2 AND capture_state = 'releasing'"#,
            )
            .bind(row.get::<Uuid, _>("id"))
            .bind(env_id)
            .execute(&mut *tx)
            .await
            .map_err(err_db)?;
            tx.commit().await.map_err(err_db)?;
            result.expired += 1;
        } else {
            // Put it back so the next sweep finds it again; the hold is
            // still live and still consuming the limit.
            sqlx::query(
                r#"UPDATE card_authorisations
                      SET capture_state = 'awaiting_presentment', updated_at = now()
                    WHERE id = $1 AND env_id = $2 AND capture_state = 'releasing'"#,
            )
            .bind(row.get::<Uuid, _>("id"))
            .bind(env_id)
            .execute(&mut *tx)
            .await
            .map_err(err_db)?;
            tx.commit().await.map_err(err_db)?;
            result.failed += 1;
        }
    }
    Ok(result)
}

// ── Reconciliation: the unsynced hold and the owed draw ─────────────────────

/// The result of one reconciliation sweep (BRD-15).
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct ReconcileSweepResult {
    /// Approved authorizations whose hold the engine had not recorded.
    pub holds_examined: u64,
    /// Holds the engine now records.
    pub holds_synced: u64,
    /// Holds that could not be synced; the next sweep tries again.
    pub holds_failed: u64,
    /// Captured authorizations whose draw was still owed.
    pub draws_examined: u64,
    /// Owed draws the engine has now drawn.
    pub draws_posted: u64,
    /// Owed draws that could not be drawn; the next sweep tries again.
    pub draws_failed: u64,
}

/// Reconcile what the switch left unfinished (DESIGN.md "Reconciliation").
///
/// The switch answers the network inside a deadline, so two things are
/// deliberately left for a later pass rather than failing the answer:
/// an approval whose hold the credit engine was never told about (its
/// hold exists, the approval stands, and the engine's decision still
/// carries no `hold_id`), and a captured reservation whose draw the engine
/// never made (the reservation is settled, the draw is owed).
///
/// This sweep finds both by the state the switch recorded and completes
/// each through the engine's own idempotent endpoints:
/// `POST /v1/authorisations/{id}/hold` to record the hold and
/// `POST /v1/authorisations/{id}/capture` to draw the decision. Both are
/// idempotent, so a sweep that runs twice, or a retry that races the
/// engine's own retry, converges instead of duplicating. The sweep never
/// moves money by any other path, and a call that fails is left for the
/// next pass rather than guessed at.
async fn reconcile_unsynced(
    state: &AppState,
    env_id: Uuid,
) -> Result<ReconcileSweepResult, (StatusCode, String)> {
    let mut result = ReconcileSweepResult {
        holds_examined: 0,
        holds_synced: 0,
        holds_failed: 0,
        draws_examined: 0,
        draws_posted: 0,
        draws_failed: 0,
    };
    let Some(http) = state.config.switch_http.clone() else {
        // Without the certificate-presenting transport nothing can be
        // completed; the rows stay as they are and the next pass retries.
        return Ok(result);
    };

    // Unsynced holds: an approval the engine was never told about. The
    // approval stands on its hold; only the reference on the engine's
    // decision is missing.
    let mut tx = state.pool.begin().await.map_err(err_db)?;
    set_tenant_context(&mut tx, env_id).await;
    let unsynced = sqlx::query(
        r#"SELECT id, decision_id, hold_id, external_ref
             FROM card_authorisations
            WHERE env_id = $1
              AND outcome = 'approved'
              AND hold_synced = false
              AND decision_id IS NOT NULL
              AND hold_id IS NOT NULL
            ORDER BY created_at
            LIMIT 200"#,
    )
    .bind(env_id)
    .fetch_all(&mut *tx)
    .await
    .map_err(err_db)?;
    tx.commit().await.map_err(err_db)?;
    result.holds_examined = unsynced.len() as u64;

    for row in &unsynced {
        let id: Uuid = row.get("id");
        let decision_id: Uuid = row.get("decision_id");
        let hold_id: Uuid = row.get("hold_id");
        let synced = sync_hold_to_lending(&http, state, env_id, decision_id, hold_id).await;
        if synced {
            let mut tx = state.pool.begin().await.map_err(err_db)?;
            set_tenant_context(&mut tx, env_id).await;
            sqlx::query(
                "UPDATE card_authorisations SET hold_synced = true, updated_at = now() \
                 WHERE id = $1 AND env_id = $2",
            )
            .bind(id)
            .bind(env_id)
            .execute(&mut *tx)
            .await
            .map_err(err_db)?;
            tx.commit().await.map_err(err_db)?;
            result.holds_synced += 1;
        } else {
            result.holds_failed += 1;
        }
    }

    // Owed draws: a captured reservation whose draw the engine never made.
    let mut tx = state.pool.begin().await.map_err(err_db)?;
    set_tenant_context(&mut tx, env_id).await;
    let owed = sqlx::query(
        r#"SELECT id, decision_id, hold_id, captured_amount, settlement_account_id, capture_ref
             FROM card_authorisations
            WHERE env_id = $1
              AND draw_state = 'owed'
              AND decision_id IS NOT NULL
              AND captured_amount > 0
              AND settlement_account_id IS NOT NULL
            ORDER BY created_at
            LIMIT 200"#,
    )
    .bind(env_id)
    .fetch_all(&mut *tx)
    .await
    .map_err(err_db)?;
    tx.commit().await.map_err(err_db)?;
    result.draws_examined = owed.len() as u64;

    for row in &owed {
        let id: Uuid = row.get("id");
        let decision_id: Uuid = row.get("decision_id");
        let settled_amount: Decimal = row.get("captured_amount");
        let settlement_account_id: Uuid = row.get("settlement_account_id");
        let capture_ref: Option<String> = row.get("capture_ref");
        // The engine's idempotent capture endpoint: a re-send of a draw it
        // already made returns the recorded draw rather than drawing twice.
        let req = CaptureRequest {
            capture_ref: capture_ref.unwrap_or_else(|| format!("reconcile-{id}")),
            settled_amount,
            settlement_account_id,
        };
        let draw = draw_on_lending(&http, state, env_id, decision_id, &req).await;
        let (draw_state, draw_posting_id) = match &draw {
            DrawState::Posted(posting_id) => ("posted", *posting_id),
            DrawState::Owed | DrawState::Unconfirmed => ("owed", None),
        };
        if draw_state == "posted" {
            // The draw posted: the sale is a settled posting against the
            // line's balance, so the hold that reserved it is released. A
            // 409 is the retry case and counts as released.
            let hold_id: Option<Uuid> = row.get("hold_id");
            let hold_released = match hold_id {
                Some(hold_id) => release_hold(&http, state, env_id, hold_id, "draw_posted")
                    .await
                    .is_ok(),
                None => true,
            };
            let mut tx = state.pool.begin().await.map_err(err_db)?;
            set_tenant_context(&mut tx, env_id).await;
            sqlx::query(
                "UPDATE card_authorisations \
                    SET draw_state = 'posted', draw_posting_id = $3, updated_at = now() \
                  WHERE id = $1 AND env_id = $2",
            )
            .bind(id)
            .bind(env_id)
            .bind(draw_posting_id)
            .execute(&mut *tx)
            .await
            .map_err(err_db)?;
            if hold_released {
                sqlx::query(
                    "UPDATE card_authorisations \
                        SET hold_released_at = now(), updated_at = now() \
                      WHERE id = $1 AND env_id = $2",
                )
                .bind(id)
                .bind(env_id)
                .execute(&mut *tx)
                .await
                .map_err(err_db)?;
            }
            tx.commit().await.map_err(err_db)?;
            result.draws_posted += 1;
        } else {
            result.draws_failed += 1;
        }
    }
    Ok(result)
}

/// The schedule types this service's own sweeps answer. The platform's
/// Cron names the sweep it is firing in `schedule_type`.
const SWEEP_AUTHORISATION_EXPIRY: &str = "authorisation_expiry_check";

/// `POST /v1/internal/schedules/run` - the platform Cron's proxy-back fire.
///
/// Cron posts `{schedule_type, env_id, ...}` here (DESIGN.md "Schedules and
/// the maintenance sweep"). The service dispatches on `schedule_type` to
/// its own sweeps; a type it does not know is refused, never run as
/// another.
#[derive(Debug, Clone, Deserialize, ToSchema)]
pub struct ScheduleRunRequest {
    #[serde(default)]
    pub schedule_type: Option<String>,
    /// The environment to sweep. Omitted means the caller's own.
    #[serde(default)]
    pub env_id: Option<Uuid>,
}

#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct ScheduleRunReply {
    pub schedule_type: String,
    pub result: serde_json::Value,
}

#[utoipa::path(
    post,
    path = "/v1/internal/schedules/run",
    request_body = ScheduleRunRequest,
    responses(
        (status = 200, description = "The sweep's result", body = ScheduleRunReply),
        (status = 400, description = "The schedule type is not one this service runs"),
        (status = 401, description = "Not authenticated"),
    ),
    security(),
    tag = "payments-internal",
)]
pub async fn internal_schedule_run(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<ScheduleRunRequest>,
) -> Result<Json<ScheduleRunReply>, (StatusCode, String)> {
    let a = auth::verify(&state.workload_registry, &state.config, &headers).await?;
    crate::policy::require(
        &state.policy,
        &a,
        &headers,
        sentin8::shield::EvalTarget::new("bank8:payments:instructions:write"),
    )
    .await?;
    let env_id = req.env_id.unwrap_or_else(|| a.env_id());

    let schedule_type = req.schedule_type.as_deref().unwrap_or_default();
    let result = match schedule_type {
        SWEEP_AUTHORISATION_EXPIRY => {
            // The expiry sweep and the reconciliation run on the same
            // schedule: the expiry releases the holds no presentment
            // claimed, then reconciliation completes what the hot path left
            // for a later pass (an unsynced hold, an owed draw). One fire,
            // two bounded passes, both idempotent.
            let expiry = expire_unpresented(&state, env_id).await?;
            let reconcile = reconcile_unsynced(&state, env_id).await?;
            serde_json::to_value(serde_json::json!({
                "expiry": expiry,
                "reconcile": reconcile,
            }))
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?
        }
        other => {
            return Err((
                StatusCode::BAD_REQUEST,
                format!("no sweep answers the schedule type '{other}'"),
            ))
        }
    };
    Ok(Json(ScheduleRunReply {
        schedule_type: schedule_type.to_string(),
        result,
    }))
}
