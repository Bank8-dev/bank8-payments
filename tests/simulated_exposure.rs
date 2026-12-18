// SPDX-FileCopyrightText: Copyright Logically Magic Inc. <hello@logicallymagic.com>
// SPDX-FileCopyrightText: Copyright Hamid Jahanzad <Hamid@Jahanzad.com>
// SPDX-FileCopyrightText: Copyright Contributors to the Bank8:Payments
// SPDX-License-Identifier: Apache-2.0

//! Guard: simulated adapters must never be exposed as real ones.
//!
//! Several modules in this service implement a documented external protocol
//! while awaiting a live counterparty: the Visa DPS authoriser, the MDES
//! tokenisation steps, the CLU config-pack importer, the RULE-engine executor,
//! and the load-test runner. They return **deterministic, simulated** results.
//!
//! That is a legitimate way to build the integration ahead of the contract. The
//! hazard is different: if one of these is ever wired to a route without being
//! completed, a caller receives a simulated authorisation that looks exactly
//! like a real one. A payment would be "approved" by nobody.
//!
//! This test makes that impossible to do silently. It fails if:
//!
//! * a simulated module is no longer marked `SIMULATED`,
//! * a simulated module's symbols appear in the router,
//! * a simulated module's symbols appear in the published OpenAPI contract.
//!
//! When an adapter is genuinely finished, delete its `SIMULATED` constant and
//! remove it from the list below - the test will then stop guarding it, which is
//! the correct signal that it is real.

use std::path::Path;

/// Modules that currently return simulated results.
const SIMULATED_MODULES: &[(&str, &str)] = &[
    ("visa_dps", "Visa DPS card-scheme authorisation"),
    ("mdes", "MDES tokenisation"),
    ("clu", "CLU configuration-pack import"),
    ("rule_execution", "RULE-engine execution"),
    ("load_test", "Load-test runner"),
    // The ISO 8583 codec exists for the sandbox authorization simulator. It
    // is reached only through that simulator's sandbox route, never as a
    // route of its own.
    (
        "iso8583_wire",
        "ISO 8583 codec for the authorization simulator",
    ),
    ("iso8583_simulator", "ISO 8583 authorization simulator"),
    ("debit_rail_simulator", "Debit rail authorization simulator"),
    (
        "wallet_token_simulator",
        "Device wallet token simulator (EMV tokenisation)",
    ),
    (
        "scheme_simulator",
        "Outbound scheme simulator (ISO 20022 acknowledgements)",
    ),
    (
        "card_transaction_simulator",
        "ISO 20022 card transaction simulator (caaa messages)",
    ),
];

fn src_dir() -> &'static Path {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("src").leak()
}

fn read(path: &Path) -> String {
    std::fs::read_to_string(path).unwrap_or_else(|e| panic!("cannot read {}: {e}", path.display()))
}

#[test]
fn every_simulated_module_is_named_as_simulated() {
    for (module, description) in SIMULATED_MODULES {
        let path = src_dir().join(format!("{module}.rs"));
        assert!(
            path.exists(),
            "the simulated-module list names {module}, but src/{module}.rs no longer exists - \
             update SIMULATED_MODULES ({description})"
        );
        let source = read(&path);
        assert!(
            source.contains("pub const SIMULATED: bool = true;"),
            "src/{module}.rs ({description}) returns simulated results but is not marked \
             `pub const SIMULATED: bool = true;`. Mark it, or complete the adapter and remove it \
             from SIMULATED_MODULES."
        );
    }
}

#[test]
fn no_simulated_module_is_wired_into_the_router() {
    let router = read(&src_dir().join("server.rs"));
    for (module, description) in SIMULATED_MODULES {
        assert!(
            !router.contains(&format!("{module}::")),
            "src/server.rs routes into `{module}::` - {description} is simulated and must not \
             serve live traffic. Complete the adapter (and drop its SIMULATED flag) before \
             wiring it up."
        );
    }
}

#[test]
fn no_simulated_module_appears_in_the_published_api_contract() {
    let spec_text = read(&Path::new(env!("CARGO_MANIFEST_DIR")).join("docs/openapi.json"));
    let spec: serde_json::Value = serde_json::from_str(&spec_text).expect("valid spec JSON");
    let paths: Vec<String> = spec
        .get("paths")
        .and_then(|p| p.as_object())
        .map(|p| p.keys().cloned().collect())
        .unwrap_or_default();

    // The contract is what integrators build against, so a simulated capability
    // must not be advertised there.
    for (module, description) in SIMULATED_MODULES {
        let needle = module.replace('_', "-");
        let hits: Vec<&String> = paths
            .iter()
            .filter(|p| p.to_lowercase().contains(&needle) || p.to_lowercase().contains(module))
            .collect();
        assert!(
            hits.is_empty(),
            "{description} is simulated but appears in the published OpenAPI contract at {hits:?}"
        );
    }
}

#[test]
fn the_simulated_responses_identify_themselves() {
    // The other half of the guard: if a simulated result does reach a caller
    // by some path this test cannot see, the payload itself says so.
    let visa = read(&src_dir().join("visa_dps.rs"));
    assert!(
        visa.contains("pub simulated: bool"),
        "VisaDpsResponse must carry a `simulated` flag so a caller cannot mistake a \
         simulated decision for a live one"
    );
    let mdes = read(&src_dir().join("mdes.rs"));
    assert!(
        mdes.contains("pub simulated: bool"),
        "MdesResponse must carry a `simulated` flag"
    );
}

#[test]
fn the_direct_debit_flow_is_not_simulated() {
    // The one flow in this service that must be real: a direct debit is only
    // lawful with a resolved, live, in-limit mandate.
    let flows = read(&src_dir().join("b8_flows.rs"));
    assert!(
        flows.contains("resolve_mandate"),
        "the direct-debit flow must resolve its mandate before creating an instruction"
    );
    assert!(
        !flows.contains("Mandate resolution (stub)"),
        "the direct-debit mandate resolution must not be a stub"
    );
    let router = read(&src_dir().join("server.rs"));
    assert!(router.len() > 0, "router must exist");
    let handlers = read(&src_dir().join("handlers.rs"));
    assert!(
        handlers.contains("process_b8_direct_debit_outbound"),
        "the direct-debit flow must be reachable from a handler"
    );
}
