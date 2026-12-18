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
