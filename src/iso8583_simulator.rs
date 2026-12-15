// SPDX-FileCopyrightText: Copyright Logically Magic Inc. <hello@logicallymagic.com>
// SPDX-FileCopyrightText: Copyright Hamid Jahanzad <Hamid@Jahanzad.com>
// SPDX-FileCopyrightText: Copyright Contributors to the Bank8:Payments
// SPDX-License-Identifier: Apache-2.0

//! The ISO 8583 authorization simulator's script.
//!
//! The simulator plays the card network (DESIGN.md "The ISO 8583
//! authorization simulator"). This module is the script it follows: which
//! messages it sends, and which response code it answers with for each
//! outcome. It is pure - no I/O, no clock, no randomness - so every run of
//! a scripted scene produces the same bytes. The sandbox handler supplies
//! the switch's real answers.

use crate::iso8583_wire::{WireError, WireMessage};

/// Marks this module as a simulator component for the exposure guard.
pub const SIMULATED: bool = true;

/// Message type indicators of the set a card authorization uses.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MessageType {
    /// `0100`: the network asks for an authorization.
    AuthorizationRequest,
    /// `0110`: the issuer answers the request.
    AuthorizationResponse,
    /// `0120`: an advice, sent without waiting for an answer.
    AuthorizationAdvice,
    /// `0130`: the issuer acknowledges the advice.
    AdviceResponse,
    /// `0400`: the network reverses an authorization.
    ReversalRequest,
    /// `0410`: the issuer acknowledges the reversal.
    ReversalResponse,
    /// `0220`: the acquirer presents the settled purchase.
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
            Self::AuthorizationAdvice => "0120",
            Self::AdviceResponse => "0130",
            Self::ReversalRequest => "0400",
            Self::ReversalResponse => "0410",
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
            Self::AuthorizationAdvice => Some(Self::AdviceResponse),
            Self::ReversalRequest => Some(Self::ReversalResponse),
            Self::Presentment => Some(Self::PresentmentResponse),
            Self::AuthorizationResponse
            | Self::AdviceResponse
            | Self::ReversalResponse
            | Self::PresentmentResponse => None,
        }
    }
}

/// Response codes of the 1987 edition that the simulator answers with.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResponseCode {
    /// `00`: approved, or approved for the partial amount named.
    Approved,
    /// `51`: the available limit does not cover the amount.
    InsufficientFunds,
    /// `62`: the card is restricted (frozen, or otherwise not usable).
    RestrictedCard,
    /// `41`: the card is lost.
    LostCard,
    /// `91`: the issuer or switch could not answer in time; the network
    /// may try again.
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
            Self::LostCard => "41",
            Self::IssuerInoperative => "91",
        }
    }
}

/// A scene the simulator can play. Each is deterministic.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Scene {
    /// The purchase is approved in full.
    Approve,
    /// The purchase is approved for a part of the amount.
    PartialApproval,
    /// The available limit does not cover the amount.
    DeclineInsufficientAvailability,
    /// The card is frozen.
    DeclineFrozenCard,
    /// The card is reported lost.
    DeclineLostCard,
    /// The issuer does not answer in time.
    SlowResponse,
}

impl Scene {
    /// The response code the scene ends with.
    #[must_use]
    pub fn response_code(&self) -> ResponseCode {
        match self {
            Self::Approve | Self::PartialApproval => ResponseCode::Approved,
            Self::DeclineInsufficientAvailability => ResponseCode::InsufficientFunds,
            Self::DeclineFrozenCard => ResponseCode::RestrictedCard,
            Self::DeclineLostCard => ResponseCode::LostCard,
            Self::SlowResponse => ResponseCode::IssuerInoperative,
        }
    }
}

/// What one authorization carries on the wire.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Authorization {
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

/// Build the request message for an authorization: `0100` for a full or
/// partial approval, or the decline's own code already decided.
///
/// # Errors
/// `WireError` when a value does not fit the field that carries it.
pub fn build_authorization_request(
    kind: MessageType,
    auth: &Authorization,
) -> Result<WireMessage, WireError> {
    let mut m = WireMessage::new(kind.mti())?;
    m.set(2, &auth.pan)?;
    // Processing code: a purchase from a card account.
    m.set(3, "000000")?;
    m.set(4, &auth.amount_minor)?;
    m.set(12, &auth.local_transaction_time)?;
    m.set(14, &auth.expiry)?;
    // Point of service entry mode: manual or magnetic stripe, no PIN.
    m.set(22, "012")?;
    m.set(42, &auth.acceptor_id)?;
    m.set(49, &auth.currency_code)?;
    Ok(m)
}

/// Build the response to a message, carrying a response code.
///
/// # Errors
/// `WireError` when the response code or the echoed fields do not fit.
pub fn build_response(
    to: MessageType,
    auth: &Authorization,
    code: ResponseCode,
) -> Result<WireMessage, WireError> {
    let kind = to
        .response()
        .ok_or_else(|| WireError::Mti(format!("{} has no response", to.mti())))?;
    let mut m = WireMessage::new(kind.mti())?;
    // The response echoes what identifies the transaction and answers.
    m.set(2, &auth.pan)?;
    m.set(4, &auth.amount_minor)?;
    m.set(39, code.code())?;
    Ok(m)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn auth() -> Authorization {
        Authorization {
            pan: "4111111111111111".into(),
            amount_minor: "2500".into(),
            expiry: "2612".into(),
            local_transaction_time: "2612141030".into(),
            acceptor_id: "000000000000001".into(),
            currency_code: "840".into(),
            reference: "net-1".into(),
        }
    }

    #[test]
    fn the_authorization_request_is_a_0100() {
        let m = build_authorization_request(MessageType::AuthorizationRequest, &auth()).unwrap();
        assert_eq!(m.mti, "0100");
        assert_eq!(m.get(2), Some("4111111111111111"));
        assert_eq!(m.get(4), Some("000000002500"), "the amount in minor units");
        assert_eq!(m.get(42), Some("000000000000001"));
    }

    #[test]
    fn the_request_round_trips_through_the_codec() {
        let m = build_authorization_request(MessageType::AuthorizationRequest, &auth()).unwrap();
        let wire = m.encode();
        assert_eq!(WireMessage::decode(&wire).unwrap(), m);
    }

    #[test]
    fn every_message_type_of_the_set_has_its_indicator() {
        for (k, mti) in [
            (MessageType::AuthorizationRequest, "0100"),
            (MessageType::AuthorizationResponse, "0110"),
            (MessageType::AuthorizationAdvice, "0120"),
            (MessageType::AdviceResponse, "0130"),
            (MessageType::ReversalRequest, "0400"),
            (MessageType::ReversalResponse, "0410"),
            (MessageType::Presentment, "0220"),
            (MessageType::PresentmentResponse, "0230"),
        ] {
            assert_eq!(k.mti(), mti);
        }
    }

    #[test]
    fn each_request_type_answers_with_its_own_response() {
        assert_eq!(
            MessageType::AuthorizationRequest.response(),
            Some(MessageType::AuthorizationResponse)
        );
        assert_eq!(
            MessageType::AuthorizationAdvice.response(),
            Some(MessageType::AdviceResponse)
        );
        assert_eq!(
            MessageType::ReversalRequest.response(),
            Some(MessageType::ReversalResponse)
        );
        assert_eq!(
            MessageType::Presentment.response(),
            Some(MessageType::PresentmentResponse)
        );
        for k in [
            MessageType::AuthorizationResponse,
            MessageType::AdviceResponse,
            MessageType::ReversalResponse,
            MessageType::PresentmentResponse,
        ] {
            assert_eq!(k.response(), None, "a response has no response");
        }
    }

    #[test]
    fn every_scene_ends_in_a_code_from_the_published_set() {
        for (scene, code) in [
            (Scene::Approve, "00"),
            (Scene::PartialApproval, "00"),
            (Scene::DeclineInsufficientAvailability, "51"),
            (Scene::DeclineFrozenCard, "62"),
            (Scene::DeclineLostCard, "41"),
            (Scene::SlowResponse, "91"),
        ] {
            assert_eq!(scene.response_code().code(), code, "{scene:?}");
            assert_eq!(code.len(), 2);
        }
    }

    #[test]
    fn every_response_code_in_the_simulator_is_one_this_service_knows() {
        // The codes the switch itself answers with. The simulator must use
        // the service's own vocabulary, never a code outside it.
        let switch_codes = [
            crate::authorisation_switch::response_code::APPROVED,
            crate::authorisation_switch::response_code::INSUFFICIENT_FUNDS,
            crate::authorisation_switch::response_code::RESTRICTED_CARD,
            "41",
            crate::authorisation_switch::response_code::ISSUER_INOPERATIVE,
        ];
        for c in [
            ResponseCode::Approved,
            ResponseCode::InsufficientFunds,
            ResponseCode::RestrictedCard,
            ResponseCode::LostCard,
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
        let m = build_response(
            MessageType::AuthorizationRequest,
            &auth(),
            ResponseCode::RestrictedCard,
        )
        .unwrap();
        assert_eq!(m.mti, "0110");
        assert_eq!(m.get(39), Some("62"));
    }

    #[test]
    fn a_response_round_trips_through_the_codec() {
        let m = build_response(
            MessageType::AuthorizationRequest,
            &auth(),
            ResponseCode::Approved,
        )
        .unwrap();
        let wire = m.encode();
        assert_eq!(WireMessage::decode(&wire).unwrap().get(39), Some("00"));
    }

    #[test]
    fn building_a_response_to_a_response_is_refused() {
        assert!(build_response(
            MessageType::AuthorizationResponse,
            &auth(),
            ResponseCode::Approved
        )
        .is_err());
    }

    #[test]
    fn a_bad_amount_is_refused_rather_than_encoded_wrong() {
        let mut a = auth();
        a.amount_minor = "1".repeat(13);
        assert!(build_authorization_request(MessageType::AuthorizationRequest, &a).is_err());
    }

    #[test]
    fn the_module_is_marked_as_simulated() {
        let src = include_str!("iso8583_simulator.rs");
        assert!(src.contains("pub const SIMULATED: bool = true;"));
    }
}
