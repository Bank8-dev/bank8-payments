// SPDX-FileCopyrightText: Copyright Logically Magic Inc. <hello@logicallymagic.com>
// SPDX-FileCopyrightText: Copyright Hamid Jahanzad <Hamid@Jahanzad.com>
// SPDX-FileCopyrightText: Copyright Contributors to the Bank8:Payments
// SPDX-License-Identifier: Apache-2.0

//! The debit rail simulator's script.
//!
//! The simulator plays the card scheme's debit rail (DESIGN.md "The debit
//! rail simulator"). The debit rail is the same scheme rail the credit
//! card uses, with one difference the switch honours: a debit
//! authorization debits the customer's own account and approves on the
//! spot, never a credit decision and never a hold against a line. This
//! module is the script the simulator follows: which messages it sends and
//! which code each outcome answers with. It is pure - no I/O, no clock, no
//! randomness - so every run of a scripted scene produces the same bytes.
//!
//! The sandbox handler supplies the switch's real answers.

use crate::iso8583_wire::{WireError, WireMessage};

/// Marks this module as a simulator component for the exposure guard.
pub const SIMULATED: bool = true;

/// Message type indicators a debit authorization uses. The debit rail
/// speaks the same ISO 8583 set as the credit card; a debit purchase is a
/// `0100` with the debit processing code.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MessageType {
    /// `0100`: the network asks for an authorization.
    AuthorizationRequest,
    /// `0110`: the issuer answers the request.
    AuthorizationResponse,
    /// `0220`: the acquirer presents the settled purchase (the debit
    /// already moved at authorization, so presentment only confirms).
    Presentment,
    /// `0230`: the issuer acknowledges the presentment.
    PresentmentResponse,
}

impl MessageType {
    #[must_use]
    pub fn mti(&self) -> &'static str {
        match self {
            Self::AuthorizationRequest => "0100",
            Self::AuthorizationResponse => "0110",
            Self::Presentment => "0220",
            Self::PresentmentResponse => "0230",
        }
    }

    /// The message type that answers this one, when the standard defines a
    /// reply.
    #[must_use]
    pub fn response(&self) -> Option<Self> {
        match self {
            Self::AuthorizationRequest => Some(Self::AuthorizationResponse),
            Self::Presentment => Some(Self::PresentmentResponse),
            Self::AuthorizationResponse | Self::PresentmentResponse => None,
        }
    }
}

/// The debit processing code: a purchase from a customer's own account.
/// Element 3 is `00` (purchase) then the account kind `10` (savings) or
/// `20` (cheque), the published debit pair. A credit purchase carries the
/// credit account kind instead; this is what makes the rail a debit rail.
pub const DEBIT_PURCHASE_PROCESSING_CODE: &str = "002000";

/// Response codes the simulator answers with, from the 1987 edition.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResponseCode {
    /// `00`: approved. The account was debited on the spot.
    Approved,
    /// `51`: the account does not hold enough for the purchase.
    InsufficientFunds,
    /// `62`: the card is restricted (frozen, or otherwise not usable).
    RestrictedCard,
    /// `91`: the issuer or switch could not answer in time.
    IssuerInoperative,
}

impl ResponseCode {
    /// The two-digit code, from the published set.
    #[must_use]
    pub fn code(&self) -> &'static str {
        match self {
            Self::Approved => "00",
            Self::InsufficientFunds => "51",
            Self::RestrictedCard => "62",
            Self::IssuerInoperative => "91",
        }
    }
}

/// A scene the simulator can play. Each is deterministic.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Scene {
    /// The purchase is debited from the account and approved in full.
    Approve,
    /// The account does not hold enough for the purchase.
    DeclineInsufficientFunds,
    /// The card is frozen.
    DeclineFrozenCard,
    /// The switch does not answer in time.
    SlowResponse,
}

impl Scene {
    /// The response code the scene ends with.
    #[must_use]
    pub fn response_code(&self) -> ResponseCode {
        match self {
            Self::Approve => ResponseCode::Approved,
            Self::DeclineInsufficientFunds => ResponseCode::InsufficientFunds,
            Self::DeclineFrozenCard => ResponseCode::RestrictedCard,
            Self::SlowResponse => ResponseCode::IssuerInoperative,
        }
    }

    /// Whether the scene approves.
    #[must_use]
    pub fn approves(&self) -> bool {
        matches!(self, Self::Approve)
    }
}

/// What one debit authorization carries on the wire.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DebitAuthorization {
    /// The card's primary account number, as the wire format carries it.
    pub pan: String,
    /// The amount, in the currency's minor units.
    pub amount_minor: String,
    /// Expiry, as `YYMM`.
    pub expiry: String,
    /// The transaction time, as `YYMMDDhhmm`.
    pub local_transaction_time: String,
    /// The merchant's identifier, as the acceptor field carries it.
    pub acceptor_id: String,
    /// The currency, as its ISO 4217 numeric code.
    pub currency_code: String,
    /// The network's reference for this transaction.
    pub reference: String,
}

/// Build the debit authorization request: a `0100` carrying the debit
/// processing code so the issuer debits the customer's own account.
///
/// # Errors
/// `WireError` when a value does not fit the field that carries it.
pub fn build_debit_authorization_request(
    auth: &DebitAuthorization,
) -> Result<WireMessage, WireError> {
    let mut m = WireMessage::new(MessageType::AuthorizationRequest.mti())?;
    m.set(2, &auth.pan)?;
    // Element 3: a purchase from the customer's own account - the debit
    // processing code, distinct from the credit card's purchase code.
    m.set(3, DEBIT_PURCHASE_PROCESSING_CODE)?;
    m.set(4, &auth.amount_minor)?;
    m.set(12, &auth.local_transaction_time)?;
    m.set(14, &auth.expiry)?;
    m.set(22, "012")?;
    m.set(42, &auth.acceptor_id)?;
    m.set(49, &auth.currency_code)?;
    Ok(m)
}

/// Build the response to a debit message, carrying a response code.
///
/// # Errors
/// `WireError` when the response code or the echoed fields do not fit.
pub fn build_debit_response(
    to: MessageType,
    auth: &DebitAuthorization,
    code: ResponseCode,
) -> Result<WireMessage, WireError> {
    let kind = to
        .response()
        .ok_or_else(|| WireError::Mti(format!("{} has no response", to.mti())))?;
    let mut m = WireMessage::new(kind.mti())?;
    m.set(2, &auth.pan)?;
    m.set(4, &auth.amount_minor)?;
    m.set(39, code.code())?;
    Ok(m)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn auth() -> DebitAuthorization {
        DebitAuthorization {
            pan: "4111111111111111".into(),
            amount_minor: "2500".into(),
            expiry: "2612".into(),
            local_transaction_time: "2612141030".into(),
            acceptor_id: "000000000000001".into(),
            currency_code: "840".into(),
            reference: "debit-1".into(),
        }
    }

    #[test]
    fn the_debit_request_carries_the_debit_processing_code() {
        let m = build_debit_authorization_request(&auth()).unwrap();
        assert_eq!(m.mti, "0100");
        assert_eq!(
            m.get(3),
            Some(DEBIT_PURCHASE_PROCESSING_CODE),
            "a debit purchase is a 01xx with the debit account kind"
        );
        assert_ne!(
            DEBIT_PURCHASE_PROCESSING_CODE, "000000",
            "the credit purchase code is not the debit code"
        );
        assert_eq!(m.get(4), Some("000000002500"));
    }

    #[test]
    fn the_debit_request_round_trips_through_the_codec() {
        let m = build_debit_authorization_request(&auth()).unwrap();
        let wire = m.encode();
        assert_eq!(WireMessage::decode(&wire).unwrap(), m);
    }

    #[test]
    fn every_scene_ends_in_a_published_code() {
        for (scene, code) in [
            (Scene::Approve, "00"),
            (Scene::DeclineInsufficientFunds, "51"),
            (Scene::DeclineFrozenCard, "62"),
            (Scene::SlowResponse, "91"),
        ] {
            assert_eq!(scene.response_code().code(), code, "{scene:?}");
            assert_eq!(code.len(), 2);
        }
        assert!(Scene::Approve.approves());
        for s in [
            Scene::DeclineInsufficientFunds,
            Scene::DeclineFrozenCard,
            Scene::SlowResponse,
        ] {
            assert!(!s.approves(), "{s:?}");
        }
    }

    #[test]
    fn every_code_is_one_the_switch_answers_with() {
        let switch_codes = [
            crate::authorisation_switch::response_code::APPROVED,
            crate::authorisation_switch::response_code::INSUFFICIENT_FUNDS,
            crate::authorisation_switch::response_code::RESTRICTED_CARD,
            crate::authorisation_switch::response_code::ISSUER_INOPERATIVE,
        ];
        for c in [
            ResponseCode::Approved,
            ResponseCode::InsufficientFunds,
            ResponseCode::RestrictedCard,
            ResponseCode::IssuerInoperative,
        ] {
            assert!(
                switch_codes.contains(&c.code()),
                "the simulator answers {} but the switch never does",
                c.code()
            );
        }
    }

    #[test]
    fn a_response_carries_the_response_code_element() {
        let m = build_debit_response(
            MessageType::AuthorizationRequest,
            &auth(),
            ResponseCode::InsufficientFunds,
        )
        .unwrap();
        assert_eq!(m.mti, "0110");
        assert_eq!(m.get(39), Some("51"));
    }

    #[test]
    fn building_a_response_to_a_response_is_refused() {
        assert!(build_debit_response(
            MessageType::AuthorizationResponse,
            &auth(),
            ResponseCode::Approved
        )
        .is_err());
    }

    #[test]
    fn the_module_is_marked_as_simulated() {
        let src = include_str!("debit_rail_simulator.rs");
        assert!(src.contains("pub const SIMULATED: bool = true;"));
    }
}
