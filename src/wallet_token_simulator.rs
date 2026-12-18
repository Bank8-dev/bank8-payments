// SPDX-FileCopyrightText: Copyright Logically Magic Inc. <hello@logicallymagic.com>
// SPDX-FileCopyrightText: Copyright Hamid Jahanzad <Hamid@Jahanzad.com>
// SPDX-FileCopyrightText: Copyright Contributors to the Bank8:Payments
// SPDX-License-Identifier: Apache-2.0

//! The device wallet token simulator's script (DESIGN.md "The device wallet
//! token simulator").
//!
//! The simulator plays the two outside parties of EMV payment tokenisation:
//! the TOKEN REQUESTOR (the wallet on the device, asking for a token) and the
//! TOKEN SERVICE PROVIDER (the party that issues the token and the payment
//! account reference the token resolves to). It is pure - no I/O, no clock, no
//! randomness - so every run of a scripted scene produces the same identifiers
//! for the same inputs.
//!
//! The script follows the EMV tokenisation specification's message flow:
//!
//! 1. **Token request** - the token requestor asks for a token for a card,
//!    naming the wallet it is provisioning into (a phone, a watch, a wearable)
//!    and its own requestor identifier.
//! 2. **Token service provider authorises** - the issuer decides whether the
//!    card may be tokenised (an active card is eligible; a frozen, cancelled or
//!    unknown card is not).
//! 3. **Token issuance** - the token service provider issues the token with a
//!    deterministic token reference (the PAN surrogate the device stores), the
//!    token's expiry, and a payment account reference (PAR): the stable id
//!    behind the PAN that the requestor, the acquirer and the issuer share.
//! 4. **Token lifecycle** - a token is `active`, then `suspended` or `deleted`,
//!    and only an `active` token may be used for a purchase. The transitions
//!    are forward-only: a deleted token is never reinstated.
//!
//! The simulator holds no authority of its own. The sandbox handler owns the
//! card gate and the token row in `payments.card_tokens`; this module is the
//! message and lifecycle script it follows.

/// Marks this module as a simulator component for the exposure guard.
pub const SIMULATED: bool = true;

use serde::{Deserialize, Serialize};

/// The token lifecycle states, from the specification's token state set.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TokenState {
    /// Issued and usable for purchases.
    Active,
    /// Parked by the issuer or the wallet; no new purchases.
    Suspended,
    /// Gone for good. A deleted token is never reinstated.
    Deleted,
}

impl TokenState {
    /// The state's own word, as the token row and the API carry it.
    #[must_use]
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::Suspended => "suspended",
            Self::Deleted => "deleted",
        }
    }

    /// Parse a state from the token row's word.
    #[must_use]
    pub fn from_str(s: &str) -> Option<Self> {
        match s.trim() {
            "active" => Some(Self::Active),
            "suspended" => Some(Self::Suspended),
            "deleted" => Some(Self::Deleted),
            _ => None,
        }
    }
}

/// One transition of the token lifecycle.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TokenTransition {
    Suspend,
    Resume,
    Delete,
}

/// Whether the lifecycle admits a transition: `active -> suspended`,
/// `suspended -> active` (a resume) and `* -> deleted`. A deleted token never
/// comes back - the specification's terminal state.
#[must_use]
pub fn transition_is_legal(from: TokenState, to: TokenTransition) -> bool {
    match (from, to) {
        (TokenState::Deleted, _) => false,
        (TokenState::Active, TokenTransition::Suspend)
        | (TokenState::Suspended, TokenTransition::Resume)
        | (TokenState::Active, TokenTransition::Delete)
        | (TokenState::Suspended, TokenTransition::Delete) => true,
        // A token already in the target state is not a transition: the
        // requestor asks for a state change, not a no-op.
        (TokenState::Active, TokenTransition::Resume)
        | (TokenState::Suspended, TokenTransition::Suspend) => false,
    }
}

/// The state a transition lands in.
#[must_use]
pub fn apply_transition(to: TokenTransition) -> TokenState {
    match to {
        TokenTransition::Suspend => TokenState::Suspended,
        TokenTransition::Resume => TokenState::Active,
        TokenTransition::Delete => TokenState::Deleted,
    }
}

/// The device kinds a wallet provisions a token onto (the specification's
/// device type codes abbreviated to the words the API carries).
pub const DEVICE_TYPES: &[&str] = &["phone", "watch", "tablet", "wearable"];

/// A token request from a token requestor.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TokenRequest {
    /// The token requestor's identifier (the wallet's own id with the TSP).
    pub token_requestor_id: String,
    /// The device the token is provisioned onto.
    pub device_type: String,
    /// Whether the card is eligible to be tokenised (the issuer's gate: an
    /// active card is, a frozen, cancelled or unknown card is not).
    pub card_eligible: bool,
}

/// The token service provider's answer.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TokenIssuance {
    /// The deterministic token reference (a PAN surrogate), when issued.
    pub token_reference: Option<String>,
    /// The payment account reference (PAR): the stable id behind the PAN that
    /// the requestor, the acquirer and the issuer share. Always carried on an
    /// issuance, never derived from the PAN itself.
    pub payment_account_reference: Option<String>,
    /// The state the token starts in, when issued.
    pub state: Option<TokenState>,
    /// Why the request was refused, when it was.
    pub refusal: Option<String>,
}

/// Issue a token for a card, under the specification's flow.
///
/// The token reference and the payment account reference are both derived
/// from the card and the requestor (the token reference includes the requestor
/// so the same card provisioned into two wallets yields two tokens; the PAR is
/// per card, shared by every token for it, as the specification defines it).
#[must_use]
pub fn issue_token(
    card_id: uuid::Uuid,
    request: &TokenRequest,
    token_sequence: u32,
) -> TokenIssuance {
    if request.token_requestor_id.trim().is_empty() {
        return TokenIssuance {
            token_reference: None,
            payment_account_reference: None,
            state: None,
            refusal: Some("the token requestor identifier is required".into()),
        };
    }
    if !DEVICE_TYPES.contains(&request.device_type.trim()) {
        return TokenIssuance {
            token_reference: None,
            payment_account_reference: None,
            state: None,
            refusal: Some(format!(
                "unknown device type '{}': expected one of {}",
                request.device_type,
                DEVICE_TYPES.join(", ")
            )),
        };
    }
    if !request.card_eligible {
        return TokenIssuance {
            token_reference: None,
            payment_account_reference: None,
            state: None,
            refusal: Some("the card is not eligible for tokenisation".into()),
        };
    }
    let reference = token_reference(card_id, &request.token_requestor_id, token_sequence);
    let par = payment_account_reference(card_id);
    TokenIssuance {
        token_reference: Some(reference),
        payment_account_reference: Some(par),
        state: Some(TokenState::Active),
        refusal: None,
    }
}

/// The deterministic token reference: a UUIDv5 over the card, the requestor
/// and the token's position on the card, so a second token for the same card
/// and requestor is a different token (a re-provision after a delete).
#[must_use]
pub fn token_reference(card_id: uuid::Uuid, requestor_id: &str, token_sequence: u32) -> String {
    let namespace = uuid::Uuid::NAMESPACE_URL;
    let payload = format!("token|{card_id}|{}|{token_sequence}", requestor_id.trim());
    uuid::Uuid::new_v5(&namespace, payload.as_bytes()).to_string()
}

/// The payment account reference: derived from the card alone, so every token
/// issued for one card resolves to the same PAR.
#[must_use]
pub fn payment_account_reference(card_id: uuid::Uuid) -> String {
    let namespace = uuid::Uuid::NAMESPACE_URL;
    let payload = format!("payment-account-reference|{card_id}");
    uuid::Uuid::new_v5(&namespace, payload.as_bytes()).to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn requestor() -> TokenRequest {
        TokenRequest {
            token_requestor_id: "wallet.phone.test".into(),
            device_type: "phone".into(),
            card_eligible: true,
        }
    }

    #[test]
    fn an_eligible_card_gets_a_token_and_a_payment_account_reference() {
        let card = uuid::Uuid::new_v4();
        let issued = issue_token(card, &requestor(), 1);
        assert!(issued.refusal.is_none());
        assert_eq!(issued.state, Some(TokenState::Active));
        let token = issued.token_reference.expect("token reference");
        assert!(uuid::Uuid::parse_str(&token).is_ok(), "token is a uuid");
        let par = issued
            .payment_account_reference
            .expect("payment account reference");
        assert!(uuid::Uuid::parse_str(&par).is_ok(), "PAR is a uuid");
        assert_ne!(token, par, "the token and its PAR are different ids");
    }

    #[test]
    fn the_token_reference_is_deterministic_for_the_same_inputs() {
        let card = uuid::Uuid::new_v4();
        let a = issue_token(card, &requestor(), 1).token_reference;
        let b = issue_token(card, &requestor(), 1).token_reference;
        assert_eq!(a, b);
    }

    #[test]
    fn a_re_provisioned_token_is_a_different_token_with_the_same_par() {
        let card = uuid::Uuid::new_v4();
        let first = issue_token(card, &requestor(), 1);
        let second = issue_token(card, &requestor(), 2);
        assert_ne!(first.token_reference, second.token_reference);
        assert_eq!(
            first.payment_account_reference, second.payment_account_reference,
            "the PAR is per card, shared by every token for it"
        );
    }

    #[test]
    fn two_wallets_on_one_card_get_two_tokens_with_one_par() {
        let card = uuid::Uuid::new_v4();
        let phone = issue_token(card, &requestor(), 1);
        let mut watch = requestor();
        watch.token_requestor_id = "wallet.watch.test".into();
        watch.device_type = "watch".into();
        let watch = issue_token(card, &watch, 1);
        assert_ne!(phone.token_reference, watch.token_reference);
        assert_eq!(
            phone.payment_account_reference,
            watch.payment_account_reference
        );
    }

    #[test]
    fn an_ineligible_card_is_refused() {
        let mut r = requestor();
        r.card_eligible = false;
        let issued = issue_token(uuid::Uuid::new_v4(), &r, 1);
        assert!(issued.token_reference.is_none());
        assert!(issued.payment_account_reference.is_none());
        assert!(issued.refusal.is_some());
    }

    #[test]
    fn a_requestor_without_an_identifier_or_a_known_device_is_refused() {
        let mut r = requestor();
        r.token_requestor_id = "  ".into();
        assert!(issue_token(uuid::Uuid::new_v4(), &r, 1).refusal.is_some());
        let mut r = requestor();
        r.device_type = "toaster".into();
        assert!(issue_token(uuid::Uuid::new_v4(), &r, 1).refusal.is_some());
    }

    #[test]
    fn the_lifecycle_is_forward_only_and_deleted_is_terminal() {
        // active -> suspended -> active (resume) is the suspend/resume path.
        assert!(transition_is_legal(
            TokenState::Active,
            TokenTransition::Suspend
        ));
        assert_eq!(
            apply_transition(TokenTransition::Suspend),
            TokenState::Suspended
        );
        assert!(transition_is_legal(
            TokenState::Suspended,
            TokenTransition::Resume
        ));
        assert_eq!(
            apply_transition(TokenTransition::Resume),
            TokenState::Active
        );
        // A no-op transition is refused.
        assert!(!transition_is_legal(
            TokenState::Active,
            TokenTransition::Resume
        ));
        assert!(!transition_is_legal(
            TokenState::Suspended,
            TokenTransition::Suspend
        ));
        // Deleted is terminal from any state.
        for from in [
            TokenState::Active,
            TokenState::Suspended,
            TokenState::Deleted,
        ] {
            assert!(
                transition_is_legal(from, TokenTransition::Delete) == (from != TokenState::Deleted)
            );
        }
        for to in [
            TokenTransition::Suspend,
            TokenTransition::Resume,
            TokenTransition::Delete,
        ] {
            assert!(!transition_is_legal(TokenState::Deleted, to));
        }
    }

    #[test]
    fn the_state_words_round_trip() {
        for state in [
            TokenState::Active,
            TokenState::Suspended,
            TokenState::Deleted,
        ] {
            assert_eq!(TokenState::from_str(state.as_str()), Some(state));
        }
        assert_eq!(TokenState::from_str("gone"), None);
    }

    #[test]
    fn the_module_is_marked_as_simulated() {
        let src = include_str!("wallet_token_simulator.rs");
        assert!(src.contains("pub const SIMULATED: bool = true;"));
    }
}
