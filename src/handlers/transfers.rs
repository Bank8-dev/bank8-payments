// SPDX-FileCopyrightText: Copyright Logically Magic Inc. <hello@logicallymagic.com>
// SPDX-FileCopyrightText: Copyright Hamid Jahanzad <Hamid@Jahanzad.com>
// SPDX-FileCopyrightText: Copyright Contributors to the Bank8:Payments
// SPDX-License-Identifier: Apache-2.0

//! Outbound transfers to a payee (BRD-12, DESIGN.md "Transfers to a payee").
//!
//! A transfer leaves the payer's own ledger account and is credited to the
//! chosen scheme's clearing account, in the transfer's own currency. The
//! scheme is chosen by the caller (SEPA credit transfer, SEPA Instant, the
//! domestic transfer or a cross-border transfer) and is recorded with the
//! transfer; the money movement is one ledger posting (debit the payer,
//! credit the clearing account), which is the only money this service moves.
//!
//! The payer's account is bound to the caller by the ledger's own
//! owner-match read: a customer may transfer only from an account they own,
//! and someone else's account is answered not-found exactly like an unknown
//! one. A service caller (M2M) may name any account, as it acts for the bank.

use std::time::Duration;

use axum::{
    extract::{Path, Query, State},
    http::{HeaderMap, StatusCode},
    Json,
};
use rust_decimal::Decimal;
use serde::{Deserialize, Serialize};
use sqlx::Row;
use utoipa::ToSchema;
use uuid::Uuid;

use crate::auth;
use crate::event_streaming::{self, ResourceType};
use crate::handlers::{
    bearer_token_of, err_db, resolve_request_env, set_tenant_context_ext_for, AppState,
};
use crate::transfers;

/// How long the transfer may take to reach the ledger.
const LEDGER_BUDGET: Duration = Duration::from_secs(5);

/// `POST /v1/transfers` - send money from the caller's account to a payee,
/// choosing the scheme it rides.
#[derive(Debug, Deserialize, Serialize, ToSchema)]
pub struct CreateTransferRequest {
    /// The payee the money goes to.
    pub payee_id: Uuid,
    /// The payer's own ledger account the money leaves.
    pub from_account_id: Uuid,
    /// The amount, in the currency's major units, as a decimal string.
    pub amount: String,
    /// The currency the amount is in (a three-letter code). Never defaulted.
    pub currency: String,
    /// The scheme the transfer rides: `sepa_ct`, `sepa_instant`, `domestic` or
    /// `cross_border`.
    pub scheme: String,
    /// A note for the payee, when one is wanted.
    #[serde(default)]
    pub description: Option<String>,
    /// The caller's idempotency key. Repeated, it returns the original
    /// transfer rather than sending twice.
    #[serde(default)]
    pub idempotency_key: Option<String>,
}

/// A transfer as the API returns it.
#[derive(Debug, Serialize, ToSchema)]
pub struct TransferResponse {
    pub id: Uuid,
    pub payee_id: Uuid,
    pub from_account_id: Uuid,
    pub amount: Decimal,
    pub currency: String,
    pub scheme: String,
    /// `pending`, `posted` or `failed`.
    pub status: String,
    pub description: Option<String>,
    /// The ledger batch the money moved on, once posted.
    pub posting_id: Option<Uuid>,
    /// Why the transfer failed, when it did.
    pub error_message: Option<String>,
    pub created_at: chrono::DateTime<chrono::Utc>,
}

/// Query for listing transfers.
#[derive(Debug, Deserialize, ToSchema, utoipa::IntoParams)]
pub struct ListTransfersQuery {
    /// Only this payer account's transfers.
    #[serde(default)]
    pub from_account_id: Option<Uuid>,
    #[serde(default)]
    pub limit: Option<i64>,
}

const TRANSFER_COLUMNS: &str = "id, payee_id, from_account_id, amount, currency, \
    scheme, status, description, posting_id, error_message, created_at";

fn row_to_transfer(row: &sqlx::postgres::PgRow) -> TransferResponse {
    TransferResponse {
        id: row.get("id"),
        payee_id: row.get("payee_id"),
        from_account_id: row.get("from_account_id"),
        amount: row.get("amount"),
        currency: row.get("currency"),
        scheme: row.get("scheme"),
        status: row.get("status"),
        description: row.get("description"),
        posting_id: row.get("posting_id"),
        error_message: row.get("error_message"),
        created_at: row.get("created_at"),
    }
}

/// `POST /v1/transfers` - an outbound transfer to a payee with a scheme
/// choice (BRD-12).
///
/// The transfer is recorded first (pending), then the ledger posting moves the
/// money: the payer's account is debited and the chosen scheme's clearing
/// account credited, in the transfer's own currency. The transfer is answered
/// `posted` only when the ledger accepted the batch; a refused or unreachable
/// ledger leaves it `failed` with the reason, and the response says so. A
/// repeated idempotency key returns the recorded transfer and moves no second
/// money.
#[utoipa::path(
    post,
    path = "/v1/transfers",
    request_body = CreateTransferRequest,
    responses(
        (status = 200, description = "The transfer and its ledger posting", body = TransferResponse),
        (status = 401, description = "Not authenticated"),
        (status = 403, description = "Missing bank8:payments:transfers:write"),
        (status = 404, description = "Payee or payer account not found"),
        (status = 409, description = "The scheme's clearing account is not configured"),
        (status = 422, description = "Unknown scheme, bad amount or bad currency"),
        (status = 502, description = "The ledger refused or could not be reached"),
    ),
    security(("bank8:payments:transfers:write" = [])),
    tag = "transfers",
)]
pub async fn create_transfer(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<CreateTransferRequest>,
) -> Result<Json<TransferResponse>, (StatusCode, String)> {
    let a = auth::verify(&state.workload_registry, &state.config, &headers).await?;
    auth::require_feature(&state.config, crate::config::FeatureGate::Payments)?;
    crate::policy::require(
        &state.policy,
        &a,
        &headers,
        sentin8::shield::EvalTarget::new("bank8:payments:transfers:write"),
    )
    .await?;

    let plan = transfers::plan_transfer(&req.scheme, &req.amount, &req.currency)
        .map_err(|e| (StatusCode::UNPROCESSABLE_ENTITY, e))?;
    // The tenant this transfer is for: the caller's own env, or the tenant a
    // service caller names on the platform tenancy contract.
    let env_id = resolve_request_env(&a, &headers)?;
    let idempotency_key = req
        .idempotency_key
        .clone()
        .filter(|k| !k.trim().is_empty())
        .unwrap_or_else(|| Uuid::new_v4().to_string());

    let mut tx = state.pool.begin().await.map_err(err_db)?;
    set_tenant_context_ext_for(&mut tx, env_id, &a).await;

    // A repeated key returns the recorded transfer: no second money movement.
    let existing = sqlx::query(&format!(
        "SELECT {TRANSFER_COLUMNS} FROM transfers WHERE env_id = $1 AND idempotency_key = $2"
    ))
    .bind(env_id)
    .bind(&idempotency_key)
    .fetch_optional(&mut *tx)
    .await
    .map_err(err_db)?;
    if let Some(row) = existing {
        tx.commit().await.map_err(err_db)?;
        return Ok(Json(row_to_transfer(&row)));
    }

    // The payee must exist in this environment and be active.
    let payee_status: Option<String> =
        sqlx::query_scalar("SELECT status FROM payees WHERE id = $1 AND env_id = $2")
            .bind(req.payee_id)
            .bind(env_id)
            .fetch_optional(&mut *tx)
            .await
            .map_err(err_db)?;
    let Some(payee_status) = payee_status else {
        return Err((
            StatusCode::NOT_FOUND,
            format!("payee {} not found", req.payee_id),
        ));
    };
    if payee_status != "active" {
        return Err((
            StatusCode::CONFLICT,
            format!(
                "payee {} is '{payee_status}': only an active payee may be paid",
                req.payee_id
            ),
        ));
    }

    let row = sqlx::query(&format!(
        r#"INSERT INTO transfers
               (env_id, payee_id, from_account_id, amount, currency, scheme,
                description, idempotency_key, status)
           VALUES ($1, $2, $3, $4, $5, $6, $7, $8, 'pending')
           RETURNING {TRANSFER_COLUMNS}"#
    ))
    .bind(env_id)
    .bind(req.payee_id)
    .bind(req.from_account_id)
    .bind(plan.amount)
    .bind(&plan.denomination)
    .bind(plan.scheme.as_str())
    .bind(req.description.as_deref())
    .bind(&idempotency_key)
    .fetch_one(&mut *tx)
    .await
    .map_err(err_db)?;
    let transfer = row_to_transfer(&row);
    tx.commit().await.map_err(err_db)?;

    emit_transfer_event(&state, env_id, &transfer, "created", &headers, &a).await;

    // The money movement: one ledger posting, debit the payer and credit the
    // scheme's clearing account.
    let Some(http) = state.config.ledger_http.clone() else {
        return Err((
            StatusCode::BAD_GATEWAY,
            "ledger posting transport unavailable - the transfer is pending and nothing moved"
                .into(),
        ));
    };
    let ledger = state.config.ledger_url.trim_end_matches('/');

    // The payer's account must be the caller's own (a service caller may name
    // any). The ledger's owner-match answers without disclosing the owner.
    let caller_user: Option<Uuid> = if a.claims.token_tp == "m2m" {
        None
    } else {
        Some(a.claims.sentin8_auth_user_uuid().ok_or_else(|| {
            (
                StatusCode::UNPROCESSABLE_ENTITY,
                "the session names no user".into(),
            )
        })?)
    };
    if let Some(user_id) = caller_user {
        let url = format!("{ledger}/v1/accounts/{}/owner-match", req.from_account_id);
        let body = serde_json::json!({ "auth_user_id": user_id });
        let request = http.post(&url).json(&body);
        let request = crate::handlers::with_tenant(request, env_id);
        let outcome = tokio::time::timeout(LEDGER_BUDGET, request.send()).await;
        let matches = match outcome {
            Ok(Ok(resp)) if resp.status().is_success() => resp
                .json::<serde_json::Value>()
                .await
                .ok()
                .and_then(|v| v.get("matches").and_then(|m| m.as_bool()))
                .unwrap_or(false),
            Ok(Ok(resp)) if resp.status() == StatusCode::NOT_FOUND => false,
            Ok(Ok(resp)) => {
                return Err((
                    StatusCode::BAD_GATEWAY,
                    format!("the ledger refused the owner check: {}", resp.status()),
                ))
            }
            Ok(Err(e)) => {
                return Err((
                    StatusCode::BAD_GATEWAY,
                    format!("the ledger could not be reached for the owner check: {e}"),
                ))
            }
            Err(_) => {
                return Err((
                    StatusCode::GATEWAY_TIMEOUT,
                    "the ledger did not answer the owner check in time".into(),
                ))
            }
        };
        if !matches {
            // Not the caller's account - answered as not found, the same as an
            // unknown account.
            let _ = mark_failed(&state, env_id, transfer.id, "payer account not found").await;
            return Err((
                StatusCode::NOT_FOUND,
                format!("account {} not found", req.from_account_id),
            ));
        }
    }

    // The scheme's clearing account in the transfer's currency. The ledger
    // seeds one clearing account per denomination; the transfer rides it.
    let clearing = clearing_account(&http, &state, env_id, &plan.denomination).await?;

    let instruction = transfers::clearing_instruction(
        &plan,
        req.from_account_id,
        clearing,
        req.description.as_deref(),
    );
    let batch_id = transfers::batch_id_for(transfer.id);
    let url = format!("{ledger}/v1/postings");
    let body = serde_json::json!({
        "batch_id": batch_id,
        "idempotency_key": format!("transfer:{}", transfer.id),
        "dry_run": false,
        "instructions": [instruction],
    });
    let request = http.post(&url).json(&body);
    let request = crate::handlers::with_tenant(request, env_id);
    let posted = match tokio::time::timeout(LEDGER_BUDGET, request.send()).await {
        Ok(Ok(resp)) if resp.status().is_success() => {
            let posting_id = resp
                .json::<serde_json::Value>()
                .await
                .ok()
                .and_then(|v| v.get("id").and_then(|id| id.as_str()).map(str::to_string))
                .and_then(|s| Uuid::parse_str(&s).ok());
            Ok(posting_id)
        }
        Ok(Ok(resp)) if resp.status() == StatusCode::CONFLICT => Ok(None),
        Ok(Ok(resp)) => {
            let detail = resp.text().await.unwrap_or_default();
            Err(format!("ledger refused the posting: {detail}"))
        }
        Ok(Err(e)) => Err(format!("ledger unreachable: {e}")),
        Err(_) => Err("ledger did not answer the posting in time".into()),
    };

    let mut tx = state.pool.begin().await.map_err(err_db)?;
    set_tenant_context_ext_for(&mut tx, env_id, &a).await;
    let (status, error_message, posting_id) = match posted {
        Ok(posting_id) => ("posted", None, posting_id),
        Err(reason) => ("failed", Some(reason), None),
    };
    sqlx::query(
        r#"UPDATE transfers
              SET status = $3, error_message = $4, posting_id = $5,
                  clearing_account_id = $6, updated_at = now()
            WHERE id = $1 AND env_id = $2"#,
    )
    .bind(transfer.id)
    .bind(env_id)
    .bind(status)
    .bind(error_message.as_deref())
    .bind(posting_id)
    .bind(clearing)
    .execute(&mut *tx)
    .await
    .map_err(err_db)?;
    tx.commit().await.map_err(err_db)?;

    let mut answered = transfer;
    answered.status = status.to_string();
    answered.error_message = error_message.clone();
    answered.posting_id = posting_id;
    emit_transfer_event(
        &state,
        env_id,
        &answered,
        if status == "posted" {
            "posted"
        } else {
            "failed"
        },
        &headers,
        &a,
    )
    .await;

    if status == "failed" {
        return Err((
            StatusCode::BAD_GATEWAY,
            error_message.unwrap_or_else(|| "the ledger refused the transfer".into()),
        ));
    }
    Ok(Json(answered))
}

/// `GET /v1/transfers/{id}` - one recorded transfer.
#[utoipa::path(
    get,
    path = "/v1/transfers/{id}",
    params(("id" = Uuid, Path, description = "Transfer id")),
    responses(
        (status = 200, description = "The recorded transfer", body = TransferResponse),
        (status = 401, description = "Not authenticated"),
        (status = 403, description = "Missing bank8:payments:transfers:read"),
        (status = 404, description = "Transfer not found"),
    ),
    security(("bank8:payments:transfers:read" = [])),
    tag = "transfers",
)]
pub async fn get_transfer(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<Uuid>,
) -> Result<Json<TransferResponse>, (StatusCode, String)> {
    let a = auth::verify(&state.workload_registry, &state.config, &headers).await?;
    crate::policy::require(
        &state.policy,
        &a,
        &headers,
        sentin8::shield::EvalTarget::new("bank8:payments:transfers:read"),
    )
    .await?;
    // The tenant this read is for: the caller's own env, or the tenant a
    // service caller names on the platform tenancy contract.
    let env_id = resolve_request_env(&a, &headers)?;
    let mut conn = state.pool.begin().await.map_err(err_db)?;
    set_tenant_context_ext_for(&mut conn, env_id, &a).await;
    let row = sqlx::query(&format!(
        "SELECT {TRANSFER_COLUMNS} FROM transfers WHERE id = $1 AND env_id = $2"
    ))
    .bind(id)
    .bind(env_id)
    .fetch_optional(&mut *conn)
    .await
    .map_err(err_db)?
    .ok_or((StatusCode::NOT_FOUND, format!("transfer {id} not found")))?;
    Ok(Json(row_to_transfer(&row)))
}

/// `GET /v1/transfers` - the environment's transfers, newest first.
#[utoipa::path(
    get,
    path = "/v1/transfers",
    params(ListTransfersQuery),
    responses(
        (status = 200, description = "Recorded transfers", body = Vec<TransferResponse>),
        (status = 401, description = "Not authenticated"),
        (status = 403, description = "Missing bank8:payments:transfers:read"),
    ),
    security(("bank8:payments:transfers:read" = [])),
    tag = "transfers",
)]
pub async fn list_transfers(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<ListTransfersQuery>,
) -> Result<Json<Vec<TransferResponse>>, (StatusCode, String)> {
    let a = auth::verify(&state.workload_registry, &state.config, &headers).await?;
    crate::policy::require(
        &state.policy,
        &a,
        &headers,
        sentin8::shield::EvalTarget::new("bank8:payments:transfers:read"),
    )
    .await?;
    let limit = q.limit.unwrap_or(100).clamp(1, 500);
    // The tenant this read is for: the caller's own env, or the tenant a
    // service caller names on the platform tenancy contract.
    let env_id = resolve_request_env(&a, &headers)?;
    let mut conn = state.pool.begin().await.map_err(err_db)?;
    set_tenant_context_ext_for(&mut conn, env_id, &a).await;
    let rows = sqlx::query(&format!(
        r#"SELECT {TRANSFER_COLUMNS} FROM transfers
            WHERE env_id = $1
              AND ($2::uuid IS NULL OR from_account_id = $2)
            ORDER BY created_at DESC LIMIT $3"#
    ))
    .bind(env_id)
    .bind(q.from_account_id)
    .bind(limit)
    .fetch_all(&mut *conn)
    .await
    .map_err(err_db)?;
    Ok(Json(rows.iter().map(row_to_transfer).collect()))
}

/// The scheme's clearing account in one currency: the ledger's seeded
/// `clearing` internal account for that denomination.
async fn clearing_account(
    http: &reqwest::Client,
    state: &AppState,
    env_id: Uuid,
    denomination: &str,
) -> Result<Uuid, (StatusCode, String)> {
    let url = format!(
        "{}/v1/internal-accounts?product_type=clearing",
        state.config.ledger_url.trim_end_matches('/')
    );
    let request = http.get(&url);
    let request = crate::handlers::with_tenant(request, env_id);
    let resp = match tokio::time::timeout(LEDGER_BUDGET, request.send()).await {
        Ok(Ok(resp)) if resp.status().is_success() => resp,
        Ok(Ok(resp)) => {
            return Err((
                StatusCode::BAD_GATEWAY,
                format!(
                    "the ledger refused the clearing account read: {}",
                    resp.status()
                ),
            ))
        }
        Ok(Err(e)) => {
            return Err((
                StatusCode::BAD_GATEWAY,
                format!("the ledger could not be reached for the clearing account: {e}"),
            ))
        }
        Err(_) => {
            return Err((
                StatusCode::GATEWAY_TIMEOUT,
                "the ledger did not answer the clearing account read in time".into(),
            ))
        }
    };
    let accounts: Vec<serde_json::Value> = resp.json().await.unwrap_or_default();
    let found = accounts.iter().find(|a| {
        a.get("denomination").and_then(|d| d.as_str()) == Some(denomination)
            && a.get("status").and_then(|s| s.as_str()) == Some("active")
    });
    let id = found
        .and_then(|a| a.get("id"))
        .and_then(|v| v.as_str())
        .and_then(|s| Uuid::parse_str(s).ok());
    id.ok_or((
        StatusCode::CONFLICT,
        format!(
            "the scheme's clearing account in {denomination} is not configured in this environment"
        ),
    ))
}

/// Record the failure reason on a transfer that never reached the ledger.
async fn mark_failed(
    state: &AppState,
    env_id: Uuid,
    transfer_id: Uuid,
    reason: &str,
) -> Result<(), ()> {
    let Ok(mut tx) = state.pool.begin().await else {
        return Err(());
    };
    let _ = sqlx::query(
        "SELECT sentin8_set_tenant_context($1, NULL, NULL, NULL, false, false, false, NULL, 'payments')",
    )
    .bind(env_id)
    .execute(&mut *tx)
    .await;
    let _ = sqlx::query(
        "UPDATE transfers SET status = 'failed', error_message = $3, updated_at = now() WHERE id = $1 AND env_id = $2",
    )
    .bind(transfer_id)
    .bind(env_id)
    .bind(reason)
    .execute(&mut *tx)
    .await;
    let _ = tx.commit().await;
    Ok(())
}

/// Emit the transfer's event on the outbox.
async fn emit_transfer_event(
    state: &AppState,
    env_id: Uuid,
    transfer: &TransferResponse,
    operation: &str,
    headers: &HeaderMap,
    a: &crate::auth::AuthContext,
) {
    if let Ok(mut tx) = state.pool.begin().await {
        set_tenant_context_ext_for(&mut tx, env_id, a).await;
        let after = serde_json::to_value(transfer).ok();
        let _ = event_streaming::emit_event_tx(
            &mut *tx,
            env_id,
            ResourceType::Transfer,
            &transfer.id.to_string(),
            operation,
            None,
            after,
            event_streaming::PublisherIdentity::from_parts(
                bearer_token_of(headers),
                Some(a.subject().to_string()),
            ),
        )
        .await;
        let _ = tx.commit().await;
    }
}
