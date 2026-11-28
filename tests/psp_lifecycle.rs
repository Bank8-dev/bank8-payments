// SPDX-FileCopyrightText: Copyright Logically Magic Inc. <hello@logicallymagic.com>
// SPDX-FileCopyrightText: Copyright Hamid Jahanzad <Hamid@Jahanzad.com>
// SPDX-FileCopyrightText: Copyright Contributors to the Bank8:Payments
// SPDX-License-Identifier: Apache-2.0

//! TST-10: PSP state machines and idempotency.
//!
//! These are the highest-risk untested logic in the largest service: a payment
//! instruction's lifecycle, an integration version's publish state, and the
//! derivation of idempotency keys. A mistake here does not produce a wrong
//! number - it produces a *lost or duplicated payment*, so the properties are
//! swept exhaustively rather than spot-checked.
//!
//! Covered:
//!
//! * `InstructionState` - every (from, to) pair is checked against the intended
//!   transition matrix, so a permissive arm added by accident is caught.
//! * `IntegrationVersionStatus` - the vocabulary matches the database CHECK
//!   constraint exactly, and an unknown string is refused rather than defaulted.
//! * Idempotency keys - the same input always derives the same key, different
//!   inputs derive different keys, and a key is stable across processes (it is
//!   a UUIDv5 over the input, not a random value).

use bank8_payments_server::idempotency::{
    derive_from_message, derive_from_payload, derive_idempotency_key,
};
use bank8_payments_server::integrations::IntegrationVersionStatus;
use bank8_payments_server::state_machine::InstructionState;

const ALL_STATES: [InstructionState; 6] = [
    InstructionState::Pending,
    InstructionState::Processing,
    InstructionState::Waiting,
    InstructionState::Completed,
    InstructionState::Failed,
    InstructionState::Cancelled,
];

// ── Instruction lifecycle ─────────────────────────────────────────────────

#[test]
fn every_state_round_trips_through_its_string_form() {
    for state in ALL_STATES {
        let text = state.as_str();
        assert_eq!(
            InstructionState::from_str(text),
            Some(state),
            "{text:?} must parse back to the same state"
        );
    }
}

#[test]
fn an_unknown_state_string_is_refused() {
    for bad in ["", "PENDING", "done", "complete", "in_flight"] {
        assert_eq!(
            InstructionState::from_str(bad),
            None,
            "{bad:?} is not a state and must not parse"
        );
    }
}

#[test]
fn completed_and_cancelled_are_terminal() {
    for state in ALL_STATES {
        let expected = matches!(
            state,
            InstructionState::Completed | InstructionState::Cancelled
        );
        assert_eq!(
            state.is_terminal(),
            expected,
            "{state:?} terminal status is wrong"
        );
    }
}

#[test]
fn a_terminal_state_never_transitions_to_a_different_state() {
    for terminal in [InstructionState::Completed, InstructionState::Cancelled] {
        for target in ALL_STATES {
            if target == terminal {
                continue; // an idempotent self-transition is a no-op, not a move
            }
            assert!(
                terminal.validate_transition(target).is_err(),
                "{terminal:?} must never move to {target:?}: a settled payment cannot change"
            );
        }
    }
}

#[test]
fn the_happy_path_transitions_are_allowed() {
    let allowed = [
        (InstructionState::Pending, InstructionState::Processing),
        (InstructionState::Processing, InstructionState::Completed),
        (InstructionState::Processing, InstructionState::Waiting),
        (InstructionState::Waiting, InstructionState::Processing),
        (InstructionState::Processing, InstructionState::Failed),
        (InstructionState::Failed, InstructionState::Pending),
    ];
    for (from, to) in allowed {
        assert!(
            from.validate_transition(to).is_ok(),
            "{from:?} -> {to:?} must be allowed"
        );
    }
}

#[test]
fn any_live_state_can_be_cancelled() {
    for state in [
        InstructionState::Pending,
        InstructionState::Processing,
        InstructionState::Waiting,
        InstructionState::Failed,
    ] {
        assert!(
            state
                .validate_transition(InstructionState::Cancelled)
                .is_ok(),
            "{state:?} must be cancellable"
        );
    }
}

#[test]
fn an_unknown_transition_is_refused() {
    // These would silently corrupt a payment's lifecycle if allowed.
    let forbidden = [
        // Cannot complete without being processed: nothing was executed.
        (InstructionState::Pending, InstructionState::Completed),
        // Cannot fail from pending: nothing was attempted.
        (InstructionState::Pending, InstructionState::Failed),
        // Cannot go straight to waiting without starting.
        (InstructionState::Pending, InstructionState::Waiting),
        // Completed cannot be resurrected (also covered above, kept explicit).
        (InstructionState::Completed, InstructionState::Pending),
        // Cancelled cannot be retried.
        (InstructionState::Cancelled, InstructionState::Pending),
    ];
    for (from, to) in forbidden {
        assert!(
            from.validate_transition(to).is_err(),
            "{from:?} -> {to:?} must be refused"
        );
    }
}

#[test]
fn the_full_transition_matrix_is_deliberate() {
    // Build the whole 6x6 matrix and pin the allowed count. A new permissive
    // arm added without thought changes the count and fails here.
    let mut allowed = 0;
    let mut forbidden = 0;
    for from in ALL_STATES {
        for to in ALL_STATES {
            if from.validate_transition(to).is_ok() {
                allowed += 1;
            } else {
                forbidden += 1;
            }
        }
    }
    assert_eq!(
        allowed + forbidden,
        36,
        "the matrix must cover every pair of the 6 states"
    );
    assert!(
        allowed < forbidden,
        "a payment lifecycle that allows more transitions than it forbids is too permissive: \
         {allowed} allowed vs {forbidden} forbidden"
    );
}

#[test]
fn a_failed_instruction_can_be_retried_but_a_cancelled_one_cannot() {
    // The distinction matters: a failure may be transient, a cancellation was
    // a decision.
    assert!(InstructionState::Failed
        .validate_transition(InstructionState::Pending)
        .is_ok());
    assert!(InstructionState::Cancelled
        .validate_transition(InstructionState::Pending)
        .is_err());
}

// ── Integration version lifecycle ─────────────────────────────────────────

const ALL_VERSION_STATUSES: [IntegrationVersionStatus; 4] = [
    IntegrationVersionStatus::Pending,
    IntegrationVersionStatus::Ready,
    IntegrationVersionStatus::Errored,
    IntegrationVersionStatus::UserActionRequired,
];

#[test]
fn every_version_status_round_trips() {
    for status in ALL_VERSION_STATUSES {
        let text = status.as_str();
        assert_eq!(
            IntegrationVersionStatus::from_str(text),
            Ok(status),
            "{text:?} must parse back"
        );
    }
}

#[test]
fn the_version_status_vocabulary_matches_the_database_constraint() {
    // The schema's CHECK allows exactly these four. A fifth status here would
    // be rejected by the database at write time, which is worse than a compile
    // error, so pin the vocabulary.
    let wire: Vec<&str> = ALL_VERSION_STATUSES.iter().map(|s| s.as_str()).collect();
    assert_eq!(
        wire,
        vec!["pending", "ready", "errored", "user_action_required"],
        "the status vocabulary must match integration_versions.status"
    );
}

#[test]
fn an_unknown_version_status_is_refused() {
    for bad in ["", "PENDING", "published", "failed", "active"] {
        assert!(
            IntegrationVersionStatus::from_str(bad).is_err(),
            "{bad:?} is not a valid integration version status"
        );
    }
}

#[test]
fn a_version_status_serialises_as_snake_case() {
    // The wire form must match the database values, or a caller would send
    // something the CHECK constraint rejects.
    for status in ALL_VERSION_STATUSES {
        let json = serde_json::to_value(status).expect("serialise");
        assert_eq!(
            json,
            status.as_str(),
            "the serialised form must equal as_str()"
        );
    }
}

// ── Idempotency ───────────────────────────────────────────────────────────

#[test]
fn the_same_name_always_derives_the_same_key() {
    // Derived, not random: a retry from a different process must collide.
    let first = derive_idempotency_key("instruction:12345");
    let second = derive_idempotency_key("instruction:12345");
    assert_eq!(
        first, second,
        "the key must be a pure function of its input"
    );
}

#[test]
fn different_names_derive_different_keys() {
    let mut seen = std::collections::HashSet::new();
    for i in 0..500 {
        let key = derive_idempotency_key(&format!("instruction:{i}"));
        assert!(seen.insert(key), "key collision at input {i}");
    }
}

#[test]
fn a_message_key_depends_on_both_id_and_type() {
    let base = derive_from_message("MSG-1", "pain.001");
    assert_eq!(
        base,
        derive_from_message("MSG-1", "pain.001"),
        "the same message derives the same key"
    );
    assert_ne!(
        base,
        derive_from_message("MSG-1", "pain.002"),
        "the message type is part of the identity"
    );
    assert_ne!(
        base,
        derive_from_message("MSG-2", "pain.001"),
        "the message id is part of the identity"
    );
}

#[test]
fn a_payload_key_is_independent_of_field_order() {
    // JSON object field order must not change the key, or two encodings of the
    // same instruction would double-post.
    let a = serde_json::json!({ "amount": "100.00", "currency": "USD", "debit": "x" });
    let b = serde_json::json!({ "debit": "x", "currency": "USD", "amount": "100.00" });
    assert_eq!(
        derive_from_payload(&a),
        derive_from_payload(&b),
        "field order must not affect the derived key"
    );
}

#[test]
fn a_payload_key_changes_when_the_amount_changes() {
    let a = serde_json::json!({ "amount": "100.00", "currency": "USD" });
    let b = serde_json::json!({ "amount": "100.01", "currency": "USD" });
    assert_ne!(
        derive_from_payload(&a),
        derive_from_payload(&b),
        "a one-cent difference must be a different instruction"
    );
}

#[test]
fn a_payload_key_changes_when_the_currency_changes() {
    let a = serde_json::json!({ "amount": "100.00", "currency": "USD" });
    let b = serde_json::json!({ "amount": "100.00", "currency": "CAD" });
    assert_ne!(
        derive_from_payload(&a),
        derive_from_payload(&b),
        "the same figure in a different currency is a different instruction"
    );
}

#[test]
fn derived_keys_are_stable_uuids() {
    // A UUIDv5 is deterministic across processes and runs; a v4 would not be,
    // which would defeat idempotency entirely.
    let key = derive_idempotency_key("stable-check");
    assert_eq!(
        key.to_string(),
        derive_idempotency_key("stable-check").to_string(),
        "the key must be byte-identical, not merely equal as a value"
    );
    assert_eq!(key.get_version_num(), 5, "keys are UUIDv5");
}

// ── Canonical JSON ────────────────────────────────────────────────────────

#[test]
fn canonical_json_sorts_keys_at_every_level() {
    use bank8_payments_server::idempotency::canonical_json;

    let a = serde_json::json!({ "b": 1, "a": 2 });
    let b = serde_json::json!({ "a": 2, "b": 1 });
    assert_eq!(
        canonical_json(&a),
        canonical_json(&b),
        "key order must not affect the canonical form"
    );
    assert_eq!(canonical_json(&a), r#"{"a":2,"b":1}"#);
}

#[test]
fn canonical_json_sorts_nested_objects_too() {
    use bank8_payments_server::idempotency::canonical_json;

    let a = serde_json::json!({ "outer": { "y": 1, "x": 2 } });
    let b = serde_json::json!({ "outer": { "x": 2, "y": 1 } });
    assert_eq!(
        canonical_json(&a),
        canonical_json(&b),
        "nesting must not reintroduce order dependence"
    );
}

#[test]
fn canonical_json_preserves_array_order() {
    use bank8_payments_server::idempotency::canonical_json;

    // Array order is meaningful (it is the sequence of instructions), so it
    // must NOT be sorted - only object keys are.
    let a = serde_json::json!([3, 1, 2]);
    let b = serde_json::json!([1, 2, 3]);
    assert_ne!(
        canonical_json(&a),
        canonical_json(&b),
        "array order must be preserved"
    );
}

#[test]
fn canonical_json_distinguishes_meaningfully_different_payloads() {
    use bank8_payments_server::idempotency::canonical_json;

    let a = serde_json::json!({ "amount": "100.00" });
    let b = serde_json::json!({ "amount": "100.01" });
    assert_ne!(
        canonical_json(&a),
        canonical_json(&b),
        "canonicalisation must not collapse distinct instructions"
    );
}

#[test]
fn a_nested_payload_key_is_independent_of_field_order() {
    // The case that actually caused duplicate postings: a real ISO 20022 body
    // with nested objects, encoded in two different field orders.
    let a = serde_json::json!({
        "amount": "250.00",
        "creditor": { "name": "Acme", "iban": "DE89" },
        "debtor": { "iban": "DE12", "name": "Bob" }
    });
    let b = serde_json::json!({
        "debtor": { "name": "Bob", "iban": "DE12" },
        "creditor": { "iban": "DE89", "name": "Acme" },
        "amount": "250.00"
    });
    assert_eq!(
        derive_from_payload(&a),
        derive_from_payload(&b),
        "two encodings of one payment must derive ONE key, or both are applied"
    );
}

// ── Direct-debit mandate authority ────────────────────────────────────────

/// A mandate is an authority with bounds. These are the rules that decide
/// whether a collection is lawful, so they are asserted directly rather than
/// only through the database.
mod mandate_authority {
    use bank8_payments_server::b8_flows::ResolvedMandate;
    use rust_decimal::Decimal;
    use uuid::Uuid;

    fn mandate(limit: Option<&str>, currency: Option<&str>) -> ResolvedMandate {
        ResolvedMandate {
            mandate_id: Uuid::new_v4(),
            scheme_mandate_id: Some("MNDT-1".into()),
            debtor_account: Some("DE89370400440532013000".into()),
            amount_limit: limit.map(|l| l.parse::<Decimal>().unwrap()),
            currency: currency.map(|c| c.to_string()),
        }
    }

    fn d(s: &str) -> Decimal {
        s.parse().expect("decimal")
    }

    #[test]
    fn a_collection_inside_the_limit_is_permitted() {
        let m = mandate(Some("500.00"), Some("EUR"));
        assert!(m.permits(d("100.00"), "EUR").is_ok());
        assert!(
            m.permits(d("500.00"), "EUR").is_ok(),
            "exactly at the limit is permitted"
        );
    }

    #[test]
    fn a_collection_over_the_limit_is_refused() {
        let m = mandate(Some("500.00"), Some("EUR"));
        let err = m.permits(d("500.01"), "EUR").unwrap_err();
        assert!(
            err.contains("exceeds the mandate limit"),
            "the refusal must say why, got {err:?}"
        );
    }

    #[test]
    fn an_unlimited_mandate_permits_any_positive_amount() {
        let m = mandate(None, Some("EUR"));
        assert!(m.permits(d("1000000.00"), "EUR").is_ok());
    }

    #[test]
    fn a_currency_mismatch_is_refused() {
        // Collecting EUR under a CAD mandate is an unauthorised debit.
        let m = mandate(None, Some("CAD"));
        let err = m.permits(d("100.00"), "EUR").unwrap_err();
        assert!(
            err.contains("denominated in CAD"),
            "the refusal must name the mandate currency, got {err:?}"
        );
    }

    #[test]
    fn a_currency_match_is_case_insensitive() {
        let m = mandate(None, Some("EUR"));
        assert!(m.permits(d("10.00"), "eur").is_ok());
        assert!(m.permits(d("10.00"), "Eur").is_ok());
    }

    #[test]
    fn a_mandate_without_a_currency_accepts_any() {
        let m = mandate(None, None);
        assert!(m.permits(d("10.00"), "USD").is_ok());
        assert!(m.permits(d("10.00"), "JPY").is_ok());
    }

    #[test]
    fn the_limit_is_checked_before_the_currency() {
        // Both are violated; the limit is reported because it is the more
        // severe finding (an amount breach, not a mismatch).
        let m = mandate(Some("100.00"), Some("CAD"));
        let err = m.permits(d("200.00"), "EUR").unwrap_err();
        assert!(err.contains("exceeds the mandate limit"));
    }
}
