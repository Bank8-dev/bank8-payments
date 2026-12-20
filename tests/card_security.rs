// SPDX-FileCopyrightText: Copyright Logically Magic Inc. <hello@logicallymagic.com>
// SPDX-FileCopyrightText: Copyright Hamid Jahanzad <Hamid@Jahanzad.com>
// SPDX-FileCopyrightText: Copyright Contributors to the Bank8:Payments
// SPDX-License-Identifier: Apache-2.0

//! Security properties of card-data handling.
//!
//! `src/cards.rs` unit tests cover the round trip. These assert the
//! adversarial properties that decide whether the scheme is acceptable for
//! cardholder data at rest:
//!
//! * ciphertext is non-deterministic, so two rows holding the same card
//!   cannot be correlated by an attacker with database access,
//! * every single-bit change to the ciphertext is detected, not just gross
//!   corruption,
//! * a wrong key never yields a plausible PAN,
//! * the nonce is fresh for every single encryption,
//! * masking never reveals enough of a short value to reconstruct it.
//!
//! A failure in any of these is a data-breach-shaped bug rather than a
//! functional one, which is why they are asserted directly.

use bank8_payments_server::cards::CardEncryption;

const PAN: &str = "4111111111111111";

/// A holder must never receive another holder's cards, even masked.
///
/// The `cards` policy scopes by environment only, so the service binds the
/// list to the caller's own cardholders. This pins that the list keeps its
/// filter: an edit that drops it would show every customer every card.
#[test]
fn the_cards_list_is_scoped_to_the_callers_cardholders() {
    let src = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src/handlers.rs");
    let text = std::fs::read_to_string(src).expect("handlers.rs");
    let start = text
        .find("pub async fn list_cards(")
        .expect("list_cards handler");
    let handler = &text[start..];
    let end = handler.find("\n}\n").expect("the handler's end");
    let body = &handler[..end];
    assert!(
        body.contains("cards_env_wide"),
        "the cards list must ask whether the caller sees the environment"
    );
    assert!(
        body.contains("resolve_caller_customer_id"),
        "the cards list must resolve the caller's customer for a holder"
    );
    assert!(
        body.contains("cardholder_id IN (SELECT id FROM cardholders WHERE customer_id = $1)"),
        "the cards list must filter to the caller's cardholders, not return the environment"
    );
}

fn key() -> Vec<u8> {
    CardEncryption::generate_data_key().into_bytes()
}

#[test]
fn ciphertext_is_never_deterministic() {
    let k = key();
    // Encrypt the same PAN many times: a deterministic scheme (including any
    // fixed-IV construction) would produce repeats.
    let mut seen = std::collections::HashSet::new();
    for _ in 0..64 {
        let ct = CardEncryption::encrypt_pan(PAN, &k).expect("encrypt");
        assert!(
            seen.insert(ct.clone()),
            "the same PAN encrypted twice produced identical ciphertext"
        );
    }
}

#[test]
fn every_encryption_carries_a_fresh_nonce() {
    use base64::Engine as _;
    let k = key();
    let mut seen = std::collections::HashSet::new();
    for _ in 0..64 {
        let ct = CardEncryption::encrypt_pan(PAN, &k).expect("encrypt");
        let raw = base64::engine::general_purpose::STANDARD
            .decode(ct)
            .expect("base64");
        let nonce = &raw[..CardEncryption::NONCE_LEN];
        assert!(
            seen.insert(nonce.to_vec()),
            "a nonce was reused; GCM security collapses under nonce reuse"
        );
    }
}

#[test]
fn a_wrong_key_never_recovers_the_pan() {
    let k1 = key();
    let k2 = key();
    let ct = CardEncryption::encrypt_pan(PAN, &k1).expect("encrypt");

    let attempt = CardEncryption::decrypt_pan(&ct, &k2);
    assert!(
        attempt.is_err(),
        "a wrong key must fail closed, got {:?}",
        attempt.ok()
    );
}

#[test]
fn tampering_any_byte_is_detected() {
    use base64::Engine as _;
    let k = key();
    let ct = CardEncryption::encrypt_pan(PAN, &k).expect("encrypt");
    let raw = base64::engine::general_purpose::STANDARD
        .decode(&ct)
        .expect("base64");

    // Flip one bit in every byte position, including the nonce and the tag.
    for index in 0..raw.len() {
        for bit in 0..8 {
            let mut tampered = raw.clone();
            tampered[index] ^= 1 << bit;
            let encoded = base64::engine::general_purpose::STANDARD.encode(&tampered);
            assert!(
                CardEncryption::decrypt_pan(&encoded, &k).is_err(),
                "flipping bit {bit} of byte {index} was not detected"
            );
        }
    }
}

#[test]
fn a_truncated_payload_fails_closed() {
    use base64::Engine as _;
    let k = key();
    let ct = CardEncryption::encrypt_pan(PAN, &k).expect("encrypt");
    let raw = base64::engine::general_purpose::STANDARD
        .decode(&ct)
        .expect("base64");

    // Anything at or below the nonce length cannot possibly hold a tag.
    for keep in 0..=CardEncryption::NONCE_LEN {
        let encoded = base64::engine::general_purpose::STANDARD.encode(&raw[..keep]);
        assert!(
            CardEncryption::decrypt_pan(&encoded, &k).is_err(),
            "a payload truncated to {keep} bytes must be refused"
        );
    }
}

#[test]
fn an_empty_key_is_refused_rather_than_derived() {
    let ct = CardEncryption::encrypt_pan(PAN, b"some-key");
    assert!(ct.is_ok(), "a normal key encrypts");

    assert!(
        CardEncryption::encrypt_pan(PAN, b"").is_err(),
        "an empty key must be refused outright, not hashed into something"
    );
}

#[test]
fn the_round_trip_preserves_the_exact_pan() {
    let k = key();
    for pan in [
        "4111111111111111",
        "5555555555554444",
        "378282246310005",
        "0000",
        "4111 1111 1111 1111",
    ] {
        let ct = CardEncryption::encrypt_pan(pan, &k).expect("encrypt");
        let back = CardEncryption::decrypt_pan(&ct, &k).expect("decrypt");
        assert_eq!(back, pan, "the PAN must round-trip byte for byte");
    }
}

#[test]
fn a_generated_key_is_the_required_length() {
    use base64::Engine as _;
    let encoded = CardEncryption::generate_data_key();
    let raw = base64::engine::general_purpose::STANDARD
        .decode(&encoded)
        .expect("a generated key must be valid base64");
    assert_eq!(
        raw.len(),
        CardEncryption::KEY_LEN,
        "AES-256 needs exactly 32 bytes"
    );
}

#[test]
fn generated_keys_are_unique() {
    let mut seen = std::collections::HashSet::new();
    for _ in 0..64 {
        assert!(
            seen.insert(CardEncryption::generate_data_key()),
            "key generation must not repeat a key"
        );
    }
}

// ── Masking ───────────────────────────────────────────────────────────────

#[test]
fn masking_reveals_only_the_last_four_digits() {
    let masked = CardEncryption::mask_pan(PAN);
    assert_eq!(masked, "************1111");
    assert!(
        !masked.contains("411111"),
        "the leading digits must not survive masking"
    );
}

#[test]
fn masking_ignores_separators_so_a_formatted_pan_is_not_leaked() {
    let masked = CardEncryption::mask_pan("4111 1111 1111 1111");
    assert_eq!(masked, "************1111");
    let dashed = CardEncryption::mask_pan("4111-1111-1111-1111");
    assert_eq!(dashed, "************1111");
}

#[test]
fn a_short_value_is_fully_masked() {
    // Four visible digits of a six-digit value would reveal most of it, so
    // anything under seven digits is masked completely.
    for short in ["123", "1234", "123456"] {
        let masked = CardEncryption::mask_pan(short);
        assert!(
            masked.chars().all(|c| c == '*'),
            "{short:?} must be fully masked, got {masked:?}"
        );
        assert_eq!(
            masked.len(),
            short.chars().filter(|c| c.is_ascii_digit()).count().max(4),
            "the mask keeps the value's length"
        );
    }
}

#[test]
fn exactly_seven_digits_reveal_four() {
    let masked = CardEncryption::mask_pan("1234567");
    assert_eq!(
        masked, "***4567",
        "seven digits is the first maskable length"
    );
}

#[test]
fn re_masking_never_reveals_more() {
    // Masking an already-masked value must never expose additional digits.
    // It legitimately collapses to a shorter mask (only four digits remain,
    // which is below the reveal threshold), which is strictly safer.
    let once = CardEncryption::mask_pan(PAN);
    let twice = CardEncryption::mask_pan(&once);

    let visible = |s: &str| s.chars().filter(|c| c.is_ascii_digit()).count();
    assert!(
        visible(&twice) <= visible(&once),
        "re-masking must not reveal more digits: {once:?} -> {twice:?}"
    );
    assert!(
        twice.chars().all(|c| c == '*'),
        "only four digits survive the first mask, so the second fully masks"
    );
}
