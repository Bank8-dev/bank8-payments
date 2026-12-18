// SPDX-FileCopyrightText: Copyright Logically Magic Inc. <hello@logicallymagic.com>
// SPDX-FileCopyrightText: Copyright Hamid Jahanzad <Hamid@Jahanzad.com>
// SPDX-FileCopyrightText: Copyright Contributors to the Bank8:Payments
// SPDX-License-Identifier: Apache-2.0

//! Sentin8:Policy wiring for Bank8:Payments.
//!
//! The policy contract itself lives in `bank8-policy-harness` so it is written
//! and fixed once rather than eight times. What stays here is the part that is
//! genuinely service-specific: **the list of actions this service's handlers
//! declare**. That list is the claim the coverage check verifies, so sharing it
//! would defeat its purpose.
//!
//! If a handler starts requiring a new action, add it below - the harness fails
//! until the declared scope-mirror permits it.

use bank8_payments_server::registration::SCOPE_MIRROR_POLICIES;

const SERVICE: &str = "bank8:payments";

/// Every action a handler in this service requires. Keep in sync with the
/// `EvalTarget::new(...)` calls in `src/handlers.rs`.
const HANDLER_ACTIONS: &[&str] = &[
    "bank8:payments:account-links:read",
    "bank8:payments:account-links:write",
    "bank8:payments:authorisations:read",
    "bank8:payments:authorisations:write",
    "bank8:payments:audit:read",
    "bank8:payments:calendars:read",
    "bank8:payments:calendars:write",
    "bank8:payments:cards:read",
    "bank8:payments:cards:write",
    "bank8:payments:cores:read",
    "bank8:payments:cores:write",
    "bank8:payments:dashboards:read",
    "bank8:payments:dashboards:write",
    "bank8:payments:files:read",
    "bank8:payments:files:write",
    "bank8:payments:instructions:read",
    "bank8:payments:instructions:write",
    "bank8:payments:integrations:read",
    "bank8:payments:integrations:write",
    "bank8:payments:internal:read",
    "bank8:payments:issuance:read",
    "bank8:payments:issuance:write",
    "bank8:payments:logics:read",
    "bank8:payments:logics:write",
    "bank8:payments:mandates:read",
    "bank8:payments:mandates:write",
    "bank8:payments:manual-decisions:read",
    "bank8:payments:manual-decisions:write",
    "bank8:payments:membership-directories:read",
    "bank8:payments:membership-directories:write",
    "bank8:payments:metrics:read",
    "bank8:payments:openmetrics:read",
    "bank8:payments:parameters:read",
    "bank8:payments:parameters:write",
    "bank8:payments:payment-instruments:read",
    "bank8:payments:payment-instruments:write",
    "bank8:payments:payments:read",
    "bank8:payments:payments:write",
    "bank8:payments:rules:publish",
    "bank8:payments:rules:read",
    "bank8:payments:rules:write",
    "bank8:payments:sandbox:write",
    "bank8:payments:scheduled-payments:read",
    "bank8:payments:scheduled-payments:write",
    "bank8:payments:tasks:approve",
    "bank8:payments:tasks:read",
    "bank8:payments:tasks:write",
    "bank8:payments:templates:read",
    "bank8:payments:templates:write",
    "bank8:payments:transfers:read",
    "bank8:payments:transfers:write",
    "bank8:payments:users:read",
];

#[test]
fn the_service_satisfies_the_platform_policy_contract() {
    bank8_policy_harness::assert_policy_contract(SERVICE, SCOPE_MIRROR_POLICIES, HANDLER_ACTIONS);
}
