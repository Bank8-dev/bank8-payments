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
