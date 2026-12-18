// SPDX-FileCopyrightText: Copyright Logically Magic Inc. <hello@logicallymagic.com>
// SPDX-FileCopyrightText: Copyright Hamid Jahanzad <Hamid@Jahanzad.com>
// SPDX-FileCopyrightText: Copyright Contributors to the Bank8:Payments
// SPDX-License-Identifier: Apache-2.0

//! Sentin8 Payments - library re-exports for integration tests.

pub mod admin_data;
pub mod admin_ui;
pub mod app_auth;
pub mod auth;
pub mod authorisation_switch;
pub mod b8_flows;
pub mod calendars;
pub mod card_transaction_simulator;
pub mod cards;
pub mod clu;
pub mod config;
pub mod config_packs;
pub mod core_forward;
pub mod cores;
pub mod dashboards;
pub mod debit_rail_simulator;
pub mod event_streaming;
pub mod file_processing;
pub mod handlers;
pub mod host_functions;
pub mod idempotency;
pub mod integrations;
pub mod interruption;
pub mod iso8583;
pub mod iso8583_simulator;
pub mod iso8583_wire;
pub mod load_test;
pub mod mandates;
pub mod manual_decisions;
pub mod mdes;
pub mod membership_dirs;
pub mod notices;
pub mod openapi;

// The utoipa dump for registration::print - mirrored from main.rs; the
// lib crate compiles registration::print too (test harnesses embedding
// via #[path] never invoke it, so the pointer is referenced, not run).
#[cfg_attr(test, allow(dead_code))]
static OPENAPI_DUMP: fn() -> serde_json::Value = || {
    use utoipa::OpenApi as _;
    serde_json::to_value(openapi::PaymentsOpenApi::openapi()).unwrap_or(serde_json::Value::Null)
};

pub mod parameters;
pub mod pay_api;
pub mod payment_context;
pub mod payment_matching;
pub mod policy;
pub mod postings;
pub mod registration;
pub mod routes_missing;
pub mod scheme_simulator;
pub mod routing;
pub mod rule_execution;
pub mod rules;
pub mod sepa_flows;
pub mod server;
pub mod state_machine;
pub mod swift_agi;
pub mod templates;
pub mod transfers;
pub mod tips_flows;
pub mod visa_dps;
pub mod wallet_token_simulator;
pub mod worker;
