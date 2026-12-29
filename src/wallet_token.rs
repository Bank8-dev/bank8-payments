// SPDX-FileCopyrightText: Copyright Logically Magic Inc. <hello@logicallymagic.com>
// SPDX-FileCopyrightText: Copyright Hamid Jahanzad <Hamid@Jahanzad.com>
// SPDX-FileCopyrightText: Copyright Contributors to the Bank8:Payments
// SPDX-License-Identifier: Apache-2.0

//! The wallet token lifecycle - the issuer's own record of a tokenised card.
//!
//! The token service provider that issues the token reference and the payment
//! account reference is an outside party (Simul8:Cards plays it in a sandbox).
//! This module owns only what the ISSUER holds: the token's state machine
//! (active, suspended, deleted - a deleted token is never reinstated) and the
//! device kinds a wallet may provision onto. See `services/payments/DESIGN.md`
//! section "Device wallet tokens".

/// A token's lifecycle state, as the `card_tokens.token_status` column carries
/// it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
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
    #[allow(dead_code)]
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
    /// Suspend an active token.
    Suspend,
    /// Resume a suspended token.
    Resume,
    /// Delete a token (terminal state).
    Delete,
}

/// Whether the lifecycle admits a transition: `active -> suspended`,
/// `suspended -> active` (a resume) and `* -> deleted`. A deleted token never
/// comes back - the terminal state.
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
#[allow(dead_code)]
pub fn apply_transition(to: TokenTransition) -> TokenState {
    match to {
        TokenTransition::Suspend => TokenState::Suspended,
        TokenTransition::Resume => TokenState::Active,
        TokenTransition::Delete => TokenState::Deleted,
    }
}

/// The device kinds a wallet provisions a token onto.
#[allow(dead_code)]
pub const DEVICE_TYPES: &[&str] = &["phone", "watch", "tablet", "wearable"];

/// The payment account reference: derived from the card alone, so every token
/// issued for one card resolves to the same PAR. The token reference itself is
/// the token service provider's (an outside party); the issuer derives the PAR
/// it shares with that provider.
#[must_use]
pub fn payment_account_reference(card_id: uuid::Uuid) -> String {
    let namespace = uuid::Uuid::NAMESPACE_URL;
    let payload = format!("payment-account-reference|{card_id}");
    uuid::Uuid::new_v5(&namespace, payload.as_bytes()).to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_deleted_token_is_never_reinstated() {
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
    fn the_lifecycle_is_forward_only() {
        assert!(transition_is_legal(
            TokenState::Active,
            TokenTransition::Suspend
        ));
        assert!(transition_is_legal(
            TokenState::Suspended,
            TokenTransition::Resume
        ));
        assert!(transition_is_legal(
            TokenState::Active,
            TokenTransition::Delete
        ));
        assert!(!transition_is_legal(
            TokenState::Active,
            TokenTransition::Resume
        ));
        assert!(!transition_is_legal(
            TokenState::Suspended,
            TokenTransition::Suspend
        ));
    }

    #[test]
    fn the_par_is_stable_per_card() {
        let card = uuid::Uuid::nil();
        assert_eq!(
            payment_account_reference(card),
            payment_account_reference(card)
        );
        assert!(DEVICE_TYPES.contains(&"phone"));
    }
}
