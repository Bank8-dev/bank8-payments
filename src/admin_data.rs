// SPDX-FileCopyrightText: Copyright Logically Magic Inc. <hello@logicallymagic.com>
// SPDX-FileCopyrightText: Copyright Hamid Jahanzad <Hamid@Jahanzad.com>
// SPDX-FileCopyrightText: Copyright Contributors to the Bank8:Payments
// SPDX-License-Identifier: Apache-2.0

//! Admin data endpoints (SDUI data-plane, design §5.8).
//! Every `data_endpoint` advertised in `registration.rs` gets a GET handler
//! here so Sentin8:Dash never 404s. The SDUI renderer only supports POST, so
//! form-submit pages additionally get a POST alias that forwards to the
//! matching public handler. All routes go through the standard authorization
//! pipeline and set tenant context before querying.

use axum::{
    extract::State,
    http::{HeaderMap, StatusCode},
    Json,
};
use sentin8::sdui::policy_pages::AdminDataRows;
use serde::Serialize;
use sqlx::Row;
use utoipa::ToSchema;
use uuid::Uuid;

use crate::handlers::{err_db, set_tenant_context, AppState};

/// Shared admin data-plane authorization: any payments read scope.
async fn require_admin_reader(
    state: &AppState,
    headers: &HeaderMap,
) -> Result<crate::auth::AuthContext, (StatusCode, String)> {
    // Step 5 - Shield decides (principles §5.2, policy design §4.3). The
    // admin data reads evaluate the read action; the scope-mirror set
    // permits it per-scope, and the read scopes above all mirror as
    // permits for `bank8:payments:payments:read`-style read actions.
    let a = crate::auth::verify(&state.workload_registry, &state.config, headers).await?;
    crate::policy::require(
        &state.policy,
        &a,
        headers,
        sentin8::shield::EvalTarget::new("bank8:payments:payments:read"),
    )
    .await?;
    Ok(a)
}

/// The tenant an admin read operates on.
///
/// Three sources, in order:
///
/// 1. The platform tenancy contract's explicit carrier
///    (`x-sentin8-target-env-id`): a caller on a tenant's behalf names the
///    tenant there. Resolved through [`crate::handlers::resolve_request_env`],
///    so crossing still requires an admin scope.
/// 2. The browser's env, TLS-injected as `X-Sentin8-Env-Id`: a staff console
///    signs its operator in at the staff auth (so the token carries the staff
///    env) but manages the environment the browser is on
///    (`bank8-admin.{env}.{org}` maps to that env). Mirrors the ledger's admin
///    pages; without it an operator signed into the demo console would read an
///    empty card book from the staff env instead of the decisions they came to
///    see.
/// 3. The token env.
///
/// A platform-plane host maps to the SYSTEM env, which names no tenant - so a
/// SYSTEM env header falls through to the token env rather than reading the
/// platform environment.
pub(crate) fn admin_env(
    a: &crate::auth::AuthContext,
    headers: &HeaderMap,
) -> Result<Uuid, (StatusCode, String)> {
    let explicit = headers
        .get(crate::handlers::TARGET_ENV_HEADER)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty());
    if explicit.is_some() {
        return crate::handlers::resolve_request_env(a, headers);
    }
    let browser_env = headers
        .get(sentin8::middleware::context::HEADER_ENV_ID)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| Uuid::parse_str(s).ok())
        .filter(|e| *e != sentin8::config::SYSTEM_ENV_ID);
    Ok(browser_env.unwrap_or_else(|| a.env_id()))
}
/// Admin overview counters (typed body).
#[derive(Debug, Serialize, ToSchema)]
pub struct AdminOverviewStats {
    /// Total payment instructions.
    pub instructions_total: i64,
    /// Total payments.
    pub payments_total: i64,
}

/// Enabled feature gates for this instance (typed body).
#[derive(Debug, Serialize, ToSchema)]
pub struct AdminSettingsResponse {
    /// The service identifier.
    pub service: String,
    /// Feature-by-feature enablement.
    pub features: AdminFeatures,
}

/// The feature flag set.
#[derive(Debug, Serialize, ToSchema)]
pub struct AdminFeatures {
    /// Synchronous instruction processing enabled.
    pub instructions_sync: bool,
    /// Asynchronous instruction processing enabled.
    pub instructions_async: bool,
    /// Card module enabled.
    pub cards: bool,
    /// Encrypted card sessions enabled.
    pub cards_encrypted: bool,
    /// File processing enabled.
    pub files: bool,
    /// Mandates enabled.
    pub mandates: bool,
    /// Recurring instructions enabled.
    pub recurring: bool,
    /// Manual decision tasks enabled.
    pub manual_decisions: bool,
    /// Task API enabled.
    pub tasks: bool,
    /// Templates enabled.
    pub templates: bool,
    /// Dashboards enabled.
    pub dashboards: bool,
    /// Membership directories enabled.
    pub membership_directories: bool,
    /// Calendars enabled.
    pub calendars: bool,
    /// Simulator enabled.
    pub sandbox: bool,
}

/// Simulator state (typed body).
#[derive(Debug, Serialize, ToSchema)]
pub struct AdminSimulatorState {
    /// Whether the card/insight simulator is enabled.
    pub simulator: AdminSimulatorToggle,
}

/// The simulator toggle.
#[derive(Debug, Serialize, ToSchema)]
pub struct AdminSimulatorToggle {
    /// Enabled state.
    pub enabled: bool,
}

#[utoipa::path(
    get,
    path = "/v1/admin/overview",
    responses(
        (status = 200, description = "OK", body = AdminOverviewStats),
        (status = 403, description = "Caller lacks the payments admin scope"),
    ),
    security(),
    tag = "payments-admin",
)]

/// `GET /v1/admin/overview` - counts for the overview dashboard.
pub async fn overview(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<AdminOverviewStats>, (StatusCode, String)> {
    let a = require_admin_reader(&state, &headers).await?;
    let env_id = admin_env(&a, &headers)?;
    let mut conn = state.pool.begin().await.map_err(err_db)?;
    set_tenant_context(&mut conn, env_id).await;
    let instructions_total: i64 = sqlx::query_scalar("SELECT COUNT(*)::BIGINT FROM instructions")
        .fetch_one(&mut *conn)
        .await
        .map_err(err_db)?;
    let payments_total: i64 = sqlx::query_scalar("SELECT COUNT(*)::BIGINT FROM payments")
        .fetch_one(&mut *conn)
        .await
        .map_err(err_db)?;
    conn.commit().await.map_err(err_db)?;
    Ok(Json(AdminOverviewStats {
        instructions_total,
        payments_total,
    }))
}
#[utoipa::path(
    get,
    path = "/v1/admin/instructions",
    responses(
        (status = 200, description = "OK", body = AdminDataRows),
        (status = 403, description = "Caller lacks the payments admin scope"),
    ),
    security(),
    tag = "payments-admin",
)]

/// `GET /v1/admin/instructions` - recent instructions (admin view).
pub async fn list_instructions_admin(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<AdminDataRows>, (StatusCode, String)> {
    let a = require_admin_reader(&state, &headers).await?;
    let env_id = admin_env(&a, &headers)?;
    let mut conn = state.pool.begin().await.map_err(err_db)?;
    set_tenant_context(&mut conn, env_id).await;
    let rows = sqlx::query(
        r#"SELECT id, state, correlation_id, created_at
             FROM instructions ORDER BY created_at DESC LIMIT 50"#,
    )
    .fetch_all(&mut *conn)
    .await
    .map_err(err_db)?;
    conn.commit().await.map_err(err_db)?;
    let items: Vec<serde_json::Value> = rows
        .iter()
        .map(|r| {
            serde_json::json!({
                "id": r.get::<Uuid, _>("id"),
                "state": r.get::<String, _>("state"),
                "correlation_id": r.get::<Option<String>, _>("correlation_id"),
                "created_at": r.get::<chrono::DateTime<chrono::Utc>, _>("created_at"),
            })
        })
        .collect();
    Ok(Json(AdminDataRows::Items { items }))
}
#[utoipa::path(
    get,
    path = "/v1/admin/payments",
    responses(
        (status = 200, description = "OK", body = AdminDataRows),
        (status = 403, description = "Caller lacks the payments admin scope"),
    ),
    security(),
    tag = "payments-admin",
)]

/// `GET /v1/admin/payments` - recent payments (admin view).
pub async fn list_payments_admin(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<AdminDataRows>, (StatusCode, String)> {
    let a = require_admin_reader(&state, &headers).await?;
    let env_id = admin_env(&a, &headers)?;
    let mut conn = state.pool.begin().await.map_err(err_db)?;
    set_tenant_context(&mut conn, env_id).await;
    let rows = sqlx::query(
        r#"SELECT id, payment_type, amount, currency, status, created_at
             FROM payments ORDER BY created_at DESC LIMIT 50"#,
    )
    .fetch_all(&mut *conn)
    .await
    .map_err(err_db)?;
    conn.commit().await.map_err(err_db)?;
    let items: Vec<serde_json::Value> = rows
        .iter()
        .map(|r| {
            serde_json::json!({
                "id": r.get::<Uuid, _>("id"),
                "payment_type": r.get::<String, _>("payment_type"),
                "amount": r.get::<rust_decimal::Decimal, _>("amount"),
                "currency": r.get::<String, _>("currency"),
                "status": r.get::<String, _>("status"),
                "created_at": r.get::<chrono::DateTime<chrono::Utc>, _>("created_at"),
            })
        })
        .collect();
    Ok(Json(AdminDataRows::Items { items }))
}

/// One card-book row (BRD-14): an authorization with its decision, certificate
/// and capture.
#[derive(Debug, Serialize, ToSchema)]
pub struct AdminCardBookRow {
    pub id: Uuid,
    pub external_ref: String,
    pub card_id: Uuid,
    pub outcome: String,
    pub response_code: String,
    pub decline_reason: Option<String>,
    pub amount: rust_decimal::Decimal,
    pub approved_amount: rust_decimal::Decimal,
    pub denomination: String,
    /// The credit engine's decision, when one was asked.
    pub decision_id: Option<Uuid>,
    /// The certificate the decision read - the audit spine for disputes.
    pub certificate_id: Option<Uuid>,
    /// The ledger hold that reserved the approval.
    pub hold_id: Option<Uuid>,
    /// The capture reference, once the acquirer presented the authorization.
    pub capture_ref: Option<String>,
    /// Capture state: awaiting_presentment | releasing | captured | expired.
    pub capture_state: String,
    pub captured_amount: rust_decimal::Decimal,
    pub latency_ms: i32,
    pub created_at: chrono::DateTime<chrono::Utc>,
}

#[utoipa::path(
    get,
    path = "/v1/admin/card-book",
    responses(
        (status = 200, description = "The card book: authorizations, decisions and captures", body = Vec<AdminCardBookRow>),
        (status = 401, description = "Not authenticated"),
        (status = 403, description = "Caller lacks the payments admin scope"),
    ),
    security(),
    tag = "payments-admin",
)]
/// `GET /v1/admin/card-book` - the operator view of the card book (BRD-14).
///
/// Each row is an authorization with the decision it read, the certificate
/// that decision enforced, the hold that reserved it and the capture that
/// settled it (or its state when none did). Bounded to the latest 200.
pub async fn list_card_book_admin(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<Vec<AdminCardBookRow>>, (StatusCode, String)> {
    let a = require_admin_reader(&state, &headers).await?;
    let env_id = admin_env(&a, &headers)?;
    let mut conn = state.pool.begin().await.map_err(err_db)?;
    set_tenant_context(&mut conn, env_id).await;
    let rows = sqlx::query(
        r#"SELECT id, external_ref, card_id, outcome, response_code, decline_reason,
                  amount, approved_amount, denomination, decision_id, certificate_id,
                  hold_id, capture_ref, capture_state, captured_amount, latency_ms,
                  created_at
             FROM card_authorisations
            WHERE env_id = $1
            ORDER BY created_at DESC LIMIT 200"#,
    )
    .bind(env_id)
    .fetch_all(&mut *conn)
    .await
    .map_err(err_db)?;
    conn.commit().await.map_err(err_db)?;
    let items: Vec<AdminCardBookRow> = rows
        .iter()
        .map(|r| AdminCardBookRow {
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
            capture_ref: r.get("capture_ref"),
            capture_state: r.get("capture_state"),
            captured_amount: r.get("captured_amount"),
            latency_ms: r.get("latency_ms"),
            created_at: r.get("created_at"),
        })
        .collect();
    Ok(Json(items))
}

/// Generic bounded-list helper for the remaining admin resources.
// Annotated variant (OAPEC §2): every served route is spec'd - the macro
// emits the utoipa::path attribute with the route's real path/resource.
macro_rules! admin_list_ann {
    ($fn_name:ident, $table:expr, $cols:expr, $path:expr, $resource:expr) => {
        #[utoipa::path(
            get,
            path = $path,
            responses(
                (status = 200, description = concat!("Admin ", $resource, " rows (latest 50)"), body = AdminDataRows),
                (status = 401, description = "Not authenticated"),
                (status = 403, description = "Caller lacks the payments admin scope"),
            ),
            security(),
            tag = "payments-admin",
        )]
        pub async fn $fn_name(
            State(state): State<AppState>,
            headers: HeaderMap,
        ) -> Result<Json<AdminDataRows>, (StatusCode, String)> {
            let a = require_admin_reader(&state, &headers).await?;
            let env_id = admin_env(&a, &headers)?;
            let mut conn = state.pool.begin().await.map_err(err_db)?;
            set_tenant_context(&mut conn, env_id).await;
            let sql = format!("SELECT {} FROM {} ORDER BY created_at DESC LIMIT 50", $cols, $table);
            let rows = sqlx::query(&sql).fetch_all(&mut *conn).await.map_err(err_db)?;
            conn.commit().await.map_err(err_db)?;
            let items: Vec<serde_json::Value> = rows.iter().map(|r| {
                let mut obj = serde_json::Map::new();
                for col in $cols.split(", ") {
                    let name = col.split_whitespace().last().unwrap_or(col);
                    let v: Option<serde_json::Value> = r
                        .try_get::<Option<serde_json::Value>, _>(name)
                        .or_else(|_| r.try_get::<Option<String>, _>(name).map(|s| s.map(serde_json::Value::String)))
                        .unwrap_or(None);
                    if let Some(v) = v {
                        obj.insert(name.to_string(), v);
                    }
                }
                serde_json::Value::Object(obj)
            }).collect();
            Ok(Json(AdminDataRows::Items { items }))
        }
    };
}

admin_list_ann!(
    list_rules_admin,
    "rules",
    "id, name, status",
    "/v1/admin/rules",
    "rules"
);
admin_list_ann!(
    list_cards_admin,
    "cards",
    "id, status, card_type",
    "/v1/admin/cards",
    "cards"
);
admin_list_ann!(
    list_files_admin,
    "files",
    "id, filename, status",
    "/v1/admin/files",
    "files"
);
admin_list_ann!(
    list_integrations_admin,
    "integrations",
    "id, name, status",
    "/v1/admin/integrations",
    "integrations"
);
admin_list_ann!(
    list_parameters_admin,
    "parameters",
    "id, name, status",
    "/v1/admin/parameters",
    "parameters"
);
admin_list_ann!(
    list_cores_admin,
    "cores",
    "id, name",
    "/v1/admin/cores",
    "cores"
);
admin_list_ann!(
    list_mandates_admin,
    "mandates",
    "id, status, currency",
    "/v1/admin/mandates",
    "mandates"
);
admin_list_ann!(
    list_directories_admin,
    "membership_directories",
    "id, name, status",
    "/v1/admin/directories",
    "directories"
);
admin_list_ann!(
    list_calendars_admin,
    "calendars",
    "id, name, timezone",
    "/v1/admin/calendars",
    "calendars"
);
admin_list_ann!(
    list_decisions_admin,
    "manual_decisions",
    "id, status, decision_type",
    "/v1/admin/decisions",
    "decisions"
);
#[utoipa::path(
    get,
    path = "/v1/admin/settings",
    responses(
        (status = 200, description = "OK", body = AdminSettingsResponse),
        (status = 403, description = "Caller lacks the payments admin scope"),
    ),
    security(),
    tag = "payments-admin",
)]

/// `GET /v1/admin/settings` - service settings view.
pub async fn get_settings_admin(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<AdminSettingsResponse>, (StatusCode, String)> {
    let _a = require_admin_reader(&state, &headers).await?;
    Ok(Json(AdminSettingsResponse {
        service: "bank8:payments".into(),
        features: AdminFeatures {
            instructions_sync: state.config.features.instructions_sync,
            instructions_async: state.config.features.instructions_async,
            cards: state.config.features.cards,
            cards_encrypted: state.config.features.cards_encrypted,
            files: state.config.features.files,
            mandates: state.config.features.mandates,
            recurring: state.config.features.recurring,
            manual_decisions: state.config.features.manual_decisions,
            tasks: state.config.features.tasks,
            templates: state.config.features.templates,
            dashboards: state.config.features.dashboards,
            membership_directories: state.config.features.membership_directories,
            calendars: state.config.features.calendars,
            sandbox: state.config.features.sandbox,
        },
    }))
}
#[utoipa::path(
    get,
    path = "/v1/admin/simulator",
    responses(
        (status = 200, description = "OK", body = AdminSimulatorState),
        (status = 403, description = "Caller lacks the payments admin scope"),
    ),
    security(),
    tag = "payments-admin",
)]

/// `GET /v1/admin/simulator` - simulator availability (sandbox gate).
pub async fn get_simulator_admin(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<AdminSimulatorState>, (StatusCode, String)> {
    let _a = require_admin_reader(&state, &headers).await?;
    let enabled = state.config.features.sandbox;
    Ok(Json(AdminSimulatorState {
        simulator: AdminSimulatorToggle { enabled },
    }))
}
