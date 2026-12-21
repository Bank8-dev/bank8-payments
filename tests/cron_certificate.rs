// SPDX-FileCopyrightText: Copyright Logically Magic Inc. <hello@logicallymagic.com>
// SPDX-FileCopyrightText: Copyright Hamid Jahanzad <Hamid@Jahanzad.com>
// SPDX-FileCopyrightText: Copyright Contributors to the Bank8:Payments
// SPDX-License-Identifier: Apache-2.0

//! The cron proxy-back credential (TST-8, DESIGN.md "Schedules and the
//! maintenance sweep").
//!
//! Sentin8:Cron fires the internal schedule route with its workload
//! certificate and NO bearer token (the TLS handshake IS the identity). A
//! bearer-only check answered 401 on every schedule fire, so the expiry sweep
//! and the reconciliation never ran on a live fleet.
//!
//! These tests pin the two properties that keep the fire alive, without a
//! database: the route authenticates with the bearer-first certificate
//! fallback, and the cron workload is granted the scope the route checks.

use std::path::Path;

fn src(name: &str) -> String {
    std::fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join(name))
        .unwrap_or_else(|e| panic!("{name}: {e}"))
}

#[test]
fn the_internal_schedule_route_accepts_the_workload_certificate() {
    let text = src("src/handlers/authorisations.rs");
    let start = text
        .find("pub async fn internal_schedule_run(")
        .expect("the internal schedule handler");
    let rest = &text[start..];
    let end = rest.find("\n/// ").unwrap_or(rest.len());
    let body = &rest[..end];
    assert!(
        body.contains("auth::verify(&state.workload_registry, &state.config, &headers)"),
        "the internal schedule route must authenticate with the certificate fallback"
    );
    assert!(
        !body.contains("auth::verify_token(&state.config, &headers)"),
        "the internal schedule route must not demand a bearer alone: cron has none"
    );
}

#[test]
fn the_cron_workload_is_granted_the_schedule_scope() {
    let text = src("src/registration.rs");
    assert!(
        text.contains("workload: \"sentin8:cron\""),
        "the cron workload is declared in the M2M grants"
    );
    assert!(
        text.contains("\"bank8:payments:instructions:write\""),
        "the cron workload carries the scope the internal schedule route checks"
    );
}

#[test]
fn the_fallback_prefers_a_bearer_and_falls_back_only_when_absent() {
    let auth = src("src/auth.rs");
    assert!(
        auth.contains("pub async fn verify("),
        "the verify helper exists"
    );
    assert!(
        auth.contains("if !has_bearer"),
        "the certificate is resolved only without a bearer"
    );
    assert!(
        auth.contains("verify_token(config, headers).await"),
        "a bearer still takes the bearer path"
    );
    assert!(
        auth.contains("resolve_workload_identity(registry, headers)"),
        "the cert resolves via the registry map"
    );
    assert!(
        auth.contains("AuthContext::from_workload(workload, tls.env_id)"),
        "the cert becomes the caller's context"
    );
}

#[test]
fn the_workload_registry_is_boot_loaded_on_the_service_state() {
    let server = src("src/server.rs");
    let flat: String = server.split_whitespace().collect::<Vec<_>>().join(" ");
    assert!(
        flat.contains("WorkloadMap::boot_load( \"bank8:payments\", )")
            || flat.contains("WorkloadMap::boot_load(\"bank8:payments\")"),
        "the workload registry is boot-loaded from the platform map"
    );
    let state = src("src/handlers.rs");
    assert!(
        state.contains("pub workload_registry: sentin8::auth::workload_registry::WorkloadMap"),
        "AppState carries the workload registry"
    );
}

#[test]
fn a_workload_caller_is_not_a_customer_holder() {
    // TST-8: the ledger's `is_holder` rule (`!holder:view-all`) classified a
    // map-resolved workload certificate as a customer holder, and a holder
    // with no acting user id answered not-found on every service read. A
    // workload (m2m) caller is never a customer holder.
    let text = src("src/handlers.rs");
    let start = text
        .find("async fn resolve_caller_customer_id(")
        .expect("the customer resolver");
    let rest = &text[start..];
    let end = rest
        .find("fn cardholders_env_wide")
        .expect("the env-wide helper");
    let body = &rest[..end];
    assert!(
        body.contains("token_tp == \"m2m\""),
        "a workload caller is never resolved as a customer holder"
    );
    let env = &rest[end..];
    let env_end = env
        .find("/// Whether the caller may see ALL cards")
        .unwrap_or(env.len());
    assert!(
        env[..env_end].contains("token_tp == \"m2m\""),
        "a workload caller sees the environment, not another customer's records"
    );
}

#[test]
fn every_payments_handler_route_accepts_the_workload_certificate() {
    // TST-8: every route the service caller reaches uses the dual `verify`,
    // never a bearer-only check. The switch posts with a workload certificate
    // and no bearer token.
    let mut offenders = Vec::new();
    for entry in std::fs::read_dir(Path::new(env!("CARGO_MANIFEST_DIR")).join("src")).unwrap() {
        let path = entry.unwrap().path();
        if path.file_name().map(|n| n == "auth.rs").unwrap_or(false) {
            continue;
        }
        if !path.is_file() {
            continue;
        }
        let text = std::fs::read_to_string(&path).unwrap_or_default();
        for (i, line) in text.lines().enumerate() {
            if line.contains("verify_token(") && !line.contains("fn verify_token") {
                offenders.push(format!("{}:{}: {}", path.display(), i + 1, line.trim()));
            }
        }
    }
    assert!(
        offenders.is_empty(),
        "bearer-only call sites remain: {}",
        offenders.join("; ")
    );
}

#[test]
fn the_operator_card_book_lists_authorisations_with_their_certificate() {
    // BRD-14: the operator view of the card book lists authorizations,
    // decisions and captures with the certificate each decision read.
    let data = src("src/admin_data.rs");
    let start = data
        .find("pub async fn list_card_book_admin(")
        .expect("the card-book handler");
    let rest = &data[start..];
    let end = rest
        .find("\n/// Generic bounded-list helper")
        .unwrap_or(rest.len());
    let body = &rest[..end];
    for col in [
        "certificate_id",
        "decision_id",
        "capture_state",
        "capture_ref",
        "hold_id",
    ] {
        assert!(body.contains(col), "the card-book query selects `{col}`");
    }
    let ui = src("src/admin_ui.rs");
    assert!(
        ui.contains("fn card_book_page()"),
        "the card-book SDUI page exists"
    );
    assert!(
        ui.contains("\"card-book\" => card_book_page()"),
        "the page is dispatched"
    );
    let reg = src("src/registration.rs");
    assert!(
        reg.contains("route: \"card-book\""),
        "the page is advertised to Dash"
    );
    assert!(
        reg.contains("data_endpoint: \"/v1/admin/card-book\""),
        "the page names its data endpoint"
    );
    let server = src("src/server.rs");
    assert!(
        server.contains("/v1/admin/card-book"),
        "the card-book data route is served"
    );
}

#[test]
fn the_customer_notices_hook_into_the_decision_and_the_capture() {
    // BRD-13: the customer is told about each decision and each capture, in
    // plain words, through the messages page they already have.
    let text = src("src/handlers/authorisations.rs");
    let authorise = text
        .find("pub async fn authorise(")
        .expect("the authorise handler");
    let rest = &text[authorise..];
    let end = rest.find("\n/// ").unwrap_or(rest.len());
    let body = &rest[..end];
    assert!(
        body.contains("crate::notices::decision_notice(&answer)"),
        "the decision notice is built from the recorded answer"
    );
    assert!(
        body.contains("send_customer_notice("),
        "the decision notice is sent to the card's customer"
    );
    assert!(
        !body.contains("notices::decision_notice") || body.contains("send_customer_notice"),
        "the decision notice is not built without being sent"
    );

    let capture = text
        .find("pub async fn capture(")
        .expect("the capture handler");
    let rest = &text[capture..];
    let end = rest.find("\n/// ").unwrap_or(rest.len());
    let body = &rest[..end];
    assert_eq!(
        body.matches("crate::notices::capture_notice(").count(),
        2,
        "both success paths of a capture (the draw owed and the draw posted) send the capture notice"
    );

    let notices = src("src/notices.rs");
    assert!(
        notices.contains("pub fn decision_notice(") && notices.contains("pub fn capture_notice("),
        "the decision and the capture notices exist"
    );
    assert!(
        !notices.contains("band_change_notice"),
        "the band-change wording is the lending engine's: it owns the bands"
    );
    assert!(
        notices.contains("NOTICE_BUDGET") && notices.contains("tokio::time::timeout"),
        "the notice is bounded"
    );
    assert!(
        notices.contains("if post_url.trim().is_empty()") && notices.contains("_ => false"),
        "a refused or unconfigured notice is never fatal"
    );
}

#[test]
fn the_switch_workload_is_granted_the_post_scope_for_notices() {
    let reg = src("src/registration.rs");
    let start = reg
        .find("workload: \"bank8-payments-switch\"")
        .expect("the switch workload");
    let rest = &reg[start..];
    let end = rest.find("M2mGrant {").unwrap_or(rest.len());
    assert!(
        rest[..end].contains("\"sentin8:post:write\""),
        "the switch certificate may send the customer notice to Post"
    );
}

#[test]
fn the_notice_recipient_is_resolved_through_the_declared_cross_schema_grant() {
    // The customer notices address the customer's auth user, resolved from the
    // cardholder to the ledger customer. That read is the service's one
    // declared cross-schema grant and the service sets its own read context.
    let text = src("src/handlers/authorisations.rs");
    let start = text
        .find("async fn send_customer_notice(")
        .expect("the notice sender");
    let rest = &text[start..];
    let end = rest
        .find("/// Read one card and its owner.")
        .unwrap_or(rest.len());
    let body = &rest[..end];
    assert!(
        body.contains("ledger.customers cu ON cu.id = h.customer_id"),
        "the recipient joins the cardholder to the ledger customer"
    );
    assert!(
        body.contains("sentin8:holder:view-all"),
        "the read runs under the service's own context, not the caller's"
    );
    assert!(
        body.contains("crate::notices::send_notice("),
        "the resolved recipient is handed to the Post send"
    );
    let reg = src("src/registration.rs");
    assert!(
        reg.contains("table: \"customers\"") && reg.contains("privilege: \"SELECT\""),
        "the read stays inside the declared cross-schema grant"
    );
}

#[test]
fn the_card_token_lifecycle_is_the_token_simulators_forward_only_rule() {
    // SIM-3: the token lifecycle the specification defines is the one the
    // card-token route enforces. The route used to write a `status` column
    // that does not exist (the column is `token_status`), so no token could
    // ever move.
    let api = src("src/pay_api.rs");
    let start = api
        .find("pub async fn update_card_token(")
        .expect("the card token update handler");
    let rest = &api[start..];
    let end = rest
        .find("#[derive(Debug, Deserialize, ToSchema)]\npub struct UpdateCardTokenRequest")
        .unwrap_or(rest.len());
    let body = &rest[..end];
    assert!(
        body.contains("SET token_status = $2"),
        "the token row's real column is token_status, not status"
    );
    assert!(
        !body.contains("SET status = $2"),
        "the route must not write a column card_tokens does not have"
    );
    assert!(
        body.contains("transition_is_legal("),
        "the lifecycle guard is the simulator's own rule"
    );
    let get = api
        .find("pub async fn get_card_token(")
        .expect("the card token read handler");
    let rest = &api[get..];
    assert!(
        rest[..rest.find("\n}\n").unwrap_or(rest.len())].contains("token_status"),
        "the read returns the token's real lifecycle column"
    );
    // The simulator's transition table is what the spec says it is.
    use bank8_payments_server::wallet_token_simulator::{
        transition_is_legal, TokenState, TokenTransition,
    };
    assert!(!transition_is_legal(
        TokenState::Deleted,
        TokenTransition::Resume
    ));
    assert!(!transition_is_legal(
        TokenState::Deleted,
        TokenTransition::Suspend
    ));
    assert!(!transition_is_legal(
        TokenState::Deleted,
        TokenTransition::Delete
    ));
}

#[test]
fn a_card_can_be_offered_to_a_device_wallet_and_the_token_recorded() {
    // BRD-11: the provisioning route binds the card to the caller, refuses a
    // card that is not active, records the token against the card and points
    // the card at it. The number is never returned.
    let api = src("src/pay_api.rs");
    let start = api
        .find("pub async fn provision_wallet_token(")
        .expect("the wallet provisioning handler");
    let rest = &api[start..];
    let end = rest.find("\n/// ").unwrap_or(rest.len());
    let body = &rest[..end];
    assert!(
        body.contains("require_own_card("),
        "the card must be the caller's own"
    );
    assert!(
        body.contains("only an active card can be offered to a wallet"),
        "a frozen or cancelled card is refused"
    );
    assert!(
        body.contains("INSERT INTO card_tokens"),
        "the token is recorded against the card"
    );
    assert!(
        body.contains("UPDATE cards SET card_token_id"),
        "the card points at the token provisioned onto the device"
    );
    assert!(
        body.contains("token_provisioned"),
        "the provisioning emits its event"
    );
    assert!(
        body.contains("wallet_token_simulator::issue_token("),
        "the token reference and PAR come from the tokenisation script"
    );
    assert!(
        !body.contains("encrypted_pan"),
        "the card number is never returned to the wallet"
    );

    let server = src("src/server.rs");
    assert!(
        server.contains("/v1/cards/{id}/wallet-tokens"),
        "the provisioning route is served"
    );
    let openapi = src("src/openapi.rs");
    assert!(
        openapi.contains("pay_api::provision_wallet_token"),
        "the route is in the published contract"
    );
}

#[test]
fn an_outbound_transfer_names_its_scheme_and_its_currency() {
    // BRD-12: a transfer to a payee chooses the scheme it rides and names the
    // currency it is in; nothing defaults the currency.
    let api = src("src/transfers.rs");
    assert!(
        !api.contains("default_denom"),
        "the transfer module must not default the currency to one"
    );
    let handlers = src("src/handlers/transfers.rs");
    assert!(
        !handlers.contains("default_denom")
            && !handlers.contains("serde(default = \"default_denom\")"),
        "the transfer request carries no default currency"
    );
    assert!(
        api.contains("a transfer must name its currency"),
        "an unnamed currency is refused"
    );
    assert!(
        api.contains("a three-letter currency code"),
        "a malformed currency code is refused"
    );
    assert!(
        api.contains("Scheme::SepaCreditTransfer")
            && api.contains("Scheme::SepaInstant")
            && api.contains("Scheme::Domestic")
            && api.contains("Scheme::CrossBorder"),
        "the four schemes the service speaks are the choice"
    );

    assert!(
        handlers.contains("/v1/transfers"),
        "the transfer route is declared"
    );
    assert!(
        handlers.contains("bank8:payments:transfers:write")
            && handlers.contains("bank8:payments:transfers:read"),
        "the transfer routes are behind their own scopes"
    );
    assert!(
        handlers.contains("owner-match"),
        "the payer's account must be the caller's own (the ledger owner check)"
    );
    assert!(
        handlers.contains("product_type=clearing"),
        "the transfer credits the scheme's clearing account"
    );
    assert!(
        handlers.contains("INSERT INTO transfers"),
        "the transfer is recorded with its scheme and currency"
    );
    let server = src("src/server.rs");
    assert!(
        server.contains("/v1/transfers") && server.contains("transfers::create_transfer"),
        "the transfer routes are served"
    );
    let sql = src("sql/init.sql");
    assert!(
        sql.contains("CREATE TABLE IF NOT EXISTS payments.transfers")
            && sql.contains(
                "CHECK (scheme IN ('sepa_ct', 'sepa_instant', 'domestic', 'cross_border'))"
            ),
        "the transfers table records the scheme and its closed vocabulary"
    );
}

#[test]
fn the_outbound_scheme_simulator_acknowledges_in_iso20022() {
    // SIM-6: the outbound scheme simulator answers a domestic, cross-border or
    // real-time transfer in the ISO 20022 message set the service implements.
    let api = src("src/pay_api.rs");
    let start = api
        .find("pub async fn sandbox_simulate_scheme(")
        .expect("the scheme simulator handler");
    let rest = &api[start..];
    let end = rest.find("\n/// ").unwrap_or(rest.len());
    let body = &rest[..end];
    assert!(
        body.contains("sim::pacs002_ack(") && body.contains("sim::pacs004_return("),
        "the acknowledgement is a pacs.002 and a return is a pacs.004"
    );
    assert!(
        body.contains("sim::validate_ack("),
        "the acknowledgement is validated by the service's own check"
    );
    assert!(
        body.contains("INSERT") || body.contains("record_sandbox("),
        "the simulator records what it scripted"
    );

    let sim = src("src/scheme_simulator.rs");
    assert!(
        sim.contains("pub const SIMULATED: bool = true;"),
        "the module is marked simulated"
    );
    assert!(
        sim.contains("FIToFIPmtStsRpt") && sim.contains("FIToFICstmrCdtTrf"),
        "the documents are the ISO 20022 message set"
    );
    assert!(
        sim.contains("ACSC")
            && sim.contains("ACSP")
            && sim.contains("PDNG")
            && sim.contains("RJCT"),
        "the transaction status codes are the ISO 20022 set"
    );

    let server = src("src/server.rs");
    assert!(
        server.contains("/v1/sandbox/schemes/simulate"),
        "the simulator route is served"
    );
}

#[test]
fn the_iso20022_card_transaction_simulator_emits_caaa_xml_with_a_header() {
    // SIM-2: the card flows as ISO 20022 caaa XML messages with a business
    // application header and an ISO 4217 currency.
    let sim = src("src/card_transaction_simulator.rs");
    assert!(
        sim.contains("pub const SIMULATED: bool = true;"),
        "the module is marked simulated"
    );
    assert!(
        sim.contains("caaa.001.001.09")
            && sim.contains("caaa.002.001.09")
            && sim.contains("caaa.003.001.09")
            && sim.contains("caaa.004.001.09"),
        "the four caaa message families are defined"
    );
    assert!(
        sim.contains("AppHdr") && sim.contains("BizMsgIdr") && sim.contains("MsgDefIdr"),
        "every message carries a business application header"
    );
    assert!(
        sim.contains("ISO4217") && sim.contains("minor_units"),
        "the amount is formatted at the currency's ISO 4217 minor unit"
    );
    assert!(
        sim.contains("pub fn validate_message("),
        "the simulator carries its own structural validation"
    );
    let api = src("src/pay_api.rs");
    let start = api
        .find("pub async fn sandbox_simulate_card_iso20022(")
        .expect("the ISO 20022 card simulator handler");
    let rest = &api[start..];
    let end = rest.find("\n/// ").unwrap_or(rest.len());
    let body = &rest[..end];
    assert!(
        body.contains("is_iso4217("),
        "a currency outside the ISO 4217 list is refused"
    );
    assert!(
        body.contains("sim::validate_message("),
        "the generated messages are validated"
    );
    assert!(
        body.contains("record_sandbox("),
        "the simulator records what it scripted"
    );
    let server = src("src/server.rs");
    assert!(
        server.contains("/v1/sandbox/cards/iso20022/simulate"),
        "the simulator route is served"
    );
}

#[test]
fn the_admin_data_plane_reads_the_operators_environment_in_a_transaction() {
    // The operator console signs its staff user in at the staff auth, so the
    // token carries the staff env while the browser is on the customer env.
    // The admin reads resolve the tenant the way the ledger's admin pages do:
    // the explicit tenancy carrier first, then the TLS-injected env header,
    // then the token env - and always inside a transaction, because
    // `set_tenant_context` is transaction-local and a read on an autocommit
    // connection sees no rows under FORCE RLS.
    let data = src("src/admin_data.rs");
    assert!(
        data.contains("pub(crate) fn admin_env("),
        "the admin data plane resolves the tenant once, in one helper"
    );
    assert!(
        data.contains("crate::handlers::resolve_request_env(a, headers)"),
        "the tenancy carrier is honoured before the browser env"
    );
    assert!(
        data.contains("HEADER_ENV_ID"),
        "the TLS-injected browser env names the managed environment"
    );
    assert!(
        data.contains("SYSTEM_ENV_ID"),
        "a platform-plane host names no tenant and falls through"
    );
    assert!(
        !data.contains("state.pool.acquire()"),
        "no admin data read runs on an autocommit connection"
    );
    let begins = data.matches("state.pool.begin()").count();
    let commits = data.matches("conn.commit()").count();
    assert!(
        begins >= 4,
        "every admin data read opens a transaction ({begins})"
    );
    assert!(commits >= 4, "every admin data read commits ({commits})");
}
