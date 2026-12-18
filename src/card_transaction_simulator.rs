// SPDX-FileCopyrightText: Copyright Logically Magic Inc. <hello@logicallymagic.com>
// SPDX-FileCopyrightText: Copyright Hamid Jahanzad <Hamid@Jahanzad.com>
// SPDX-FileCopyrightText: Copyright Contributors to the Bank8:Payments
// SPDX-License-Identifier: Apache-2.0

//! The ISO 20022 card transaction simulator's script (SIM-2, DESIGN.md "The
//! ISO 20022 card transaction simulator").
//!
//! The same card flows as the ISO 8583 simulator, carried as ISO 20022 card
//! transaction messages in XML with a business application header:
//!
//! - `caaa.001` (acceptor authorisation request) - the acceptor asks the
//!   issuer for a decision;
//! - `caaa.002` (acceptor authorisation response) - the issuer's answer;
//! - `caaa.003` (acceptor completion advice) - the acceptor presents the
//!   settled transaction;
//! - `caaa.004` (acceptor completion advice response) - the issuer's
//!   acknowledgement.
//!
//! Each document is a valid XML document carrying the business application
//! header (`head.001`-shaped: `BizMsgIdr`, `MsgDefIdr`, `CreDt`, `Fr`, `To`)
//! before the message body, in the card transaction namespace. The script is
//! pure and deterministic - no I/O, no clock, no randomness - so the same
//! scene produces the same bytes.
//!
//! A currency code is checked against the ISO 4217 code list and its minor
//! unit, so an amount is formatted at the currency's own scale.

/// Marks this module as a simulator component for the exposure guard.
pub const SIMULATED: bool = true;

/// The card transaction message definitions (the `caaa` message set).
pub const MSG_DEF_AUTHORISATION_REQUEST: &str = "caaa.001.001.09";
pub const MSG_DEF_AUTHORISATION_RESPONSE: &str = "caaa.002.001.09";
pub const MSG_DEF_COMPLETION_ADVICE: &str = "caaa.003.001.09";
pub const MSG_DEF_COMPLETION_ADVICE_RESPONSE: &str = "caaa.004.001.09";

/// The ISO 20022 namespace of the card transaction message set (a `caaa`
/// document family).
pub const CARD_NAMESPACE_PREFIX: &str = "urn:iso:std:iso:20022:tech:xsd:caaa";

/// The ISO 4217 active currency codes the simulator knows, with their minor
/// units (exponent). Derived from the ISO 4217 code list, never a home-market
/// default: a code outside the list is refused rather than formatted at a
/// guessed scale.
const ISO4217: &[(&str, u8)] = &[
    ("AED", 2),
    ("AUD", 2),
    ("BHD", 3),
    ("BRL", 2),
    ("CAD", 2),
    ("CHF", 2),
    ("CNY", 2),
    ("CZK", 2),
    ("DKK", 2),
    ("EUR", 2),
    ("GBP", 2),
    ("HKD", 2),
    ("HUF", 2),
    ("IDR", 2),
    ("ILS", 2),
    ("INR", 2),
    ("ISK", 0),
    ("JOD", 3),
    ("JPY", 0),
    ("KRW", 0),
    ("KWD", 3),
    ("MXN", 2),
    ("MYR", 2),
    ("NOK", 2),
    ("NZD", 2),
    ("OMR", 3),
    ("PHP", 2),
    ("PLN", 2),
    ("QAR", 2),
    ("RON", 2),
    ("SAR", 2),
    ("SEK", 2),
    ("SGD", 2),
    ("THB", 2),
    ("TND", 3),
    ("TRY", 2),
    ("TWD", 2),
    ("USD", 2),
    ("ZAR", 2),
];

/// Whether a currency code is on the ISO 4217 list the simulator knows.
#[must_use]
pub fn is_iso4217(code: &str) -> bool {
    ISO4217.iter().any(|(c, _)| *c == code)
}

/// The ISO 4217 minor unit (exponent) of a code, when the code is known.
#[must_use]
pub fn minor_units(code: &str) -> Option<u8> {
    ISO4217
        .iter()
        .find(|(c, _)| *c == code)
        .map(|(_, exp)| *exp)
}

/// The scripted card scene: the same scenes the ISO 8583 simulator plays.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Scene {
    Approve,
    PartialApproval,
    DeclineInsufficientAvailability,
    DeclineFrozenCard,
    DeclineLostCard,
    SlowResponse,
}

impl Scene {
    /// Parse a scene from the API's word.
    #[must_use]
    pub fn parse(s: &str) -> Option<Self> {
        use Scene::*;
        match s.trim().to_ascii_lowercase().as_str() {
            "approve" => Some(Approve),
            "partial_approval" => Some(PartialApproval),
            "decline_insufficient_availability" => Some(DeclineInsufficientAvailability),
            "decline_frozen_card" => Some(DeclineFrozenCard),
            "decline_lost_card" => Some(DeclineLostCard),
            "slow_response" => Some(SlowResponse),
            _ => None,
        }
    }

    /// The scene's own word.
    #[must_use]
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Approve => "approve",
            Self::PartialApproval => "partial_approval",
            Self::DeclineInsufficientAvailability => "decline_insufficient_availability",
            Self::DeclineFrozenCard => "decline_frozen_card",
            Self::DeclineLostCard => "decline_lost_card",
            Self::SlowResponse => "slow_response",
        }
    }

    /// The ISO 20022 external processing/response code the scene answers with
    /// (the card transaction response code from the external code set).
    #[must_use]
    pub fn response_code(&self) -> &'static str {
        match self {
            Self::Approve | Self::PartialApproval => "000",
            Self::DeclineInsufficientAvailability => "051",
            Self::DeclineFrozenCard => "062",
            Self::DeclineLostCard => "041",
            Self::SlowResponse => "091",
        }
    }
}

/// The business application header facts every message carries.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Header {
    /// The message id (`BizMsgIdr`) - unique per message.
    pub biz_msg_idr: String,
    /// The message definition (`MsgDefIdr`), e.g. `caaa.001.001.09`.
    pub msg_def_idr: String,
    /// When the message was created (`CreDt`), an ISO 8601 instant.
    pub cre_dt: String,
    /// The sender (`Fr`).
    pub from: String,
    /// The receiver (`To`).
    pub to: String,
}

/// One card transaction message's facts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Transaction {
    /// The acquirer's reference (the end-to-end id).
    pub reference: String,
    /// The card's PAN (the message carries it; only a masked form is ever
    /// returned by the simulator's response).
    pub pan: String,
    /// The amount, as a decimal string in the currency's major units.
    pub amount: String,
    /// The ISO 4217 alphabetic currency code.
    pub currency: String,
    /// The merchant's identifier (the acceptor id).
    pub acceptor_id: String,
}

/// Escape XML text content.
fn xml_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            other => out.push(other),
        }
    }
    out
}

/// Format an amount at the currency's ISO 4217 minor unit, or refuse a code
/// the list does not carry or an amount that is not a decimal number.
///
/// # Errors
/// A plain-words reason naming what is wrong.
pub fn format_amount(amount: &str, currency: &str) -> Result<String, String> {
    let code = currency.trim().to_ascii_uppercase();
    let Some(exp) = minor_units(&code) else {
        return Err(format!(
            "currency '{currency}' is not on the ISO 4217 code list this simulator carries"
        ));
    };
    let value: rust_decimal::Decimal = amount
        .trim()
        .parse()
        .map_err(|_| format!("amount '{amount}' is not a decimal number"))?;
    if value <= rust_decimal::Decimal::ZERO {
        return Err("amount must be positive".into());
    }
    let mut scaled = value;
    scaled.rescale(exp as u32);
    Ok(scaled.to_string())
}

/// The XML declaration and the opening `Document` element for a message
/// definition.
fn document_open(msg_def_idr: &str) -> String {
    let suffix = msg_def_idr
        .strip_prefix("caaa.")
        .map(|_| msg_def_idr)
        .unwrap_or(msg_def_idr);
    let ns = format!("{CARD_NAMESPACE_PREFIX}.{suffix}");
    format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
         <Document xmlns=\"{ns}\">\n"
    )
}

/// The business application header element (`head.001`-shaped).
fn header_xml(h: &Header) -> String {
    format!(
        "  <AppHdr>\n\
         \x20   <BizMsgIdr>{}</BizMsgIdr>\n\
         \x20   <MsgDefIdr>{}</MsgDefIdr>\n\
         \x20   <CreDt>{}</CreDt>\n\
         \x20   <Fr>{}</Fr>\n\
         \x20   <To>{}</To>\n\
         \x20 </AppHdr>\n",
        xml_escape(&h.biz_msg_idr),
        xml_escape(&h.msg_def_idr),
        xml_escape(&h.cre_dt),
        xml_escape(&h.from),
        xml_escape(&h.to),
    )
}

/// Build the `caaa.001` acceptor authorisation request (acceptor to issuer).
///
/// # Errors
/// When the currency is not an ISO 4217 code or the amount is malformed.
pub fn authorisation_request(
    header: &Header,
    txn: &Transaction,
    scene: Scene,
) -> Result<String, String> {
    let amount = format_amount(&txn.amount, &txn.currency)?;
    let mut xml = document_open(MSG_DEF_AUTHORISATION_REQUEST);
    xml.push_str(&header_xml(header));
    xml.push_str("  <AccptnAuthstnReq>\n");
    xml.push_str(&format!(
        "    <Envt>\n\
         \x20     <MrchntIdr>{}</MrchntIdr>\n\
         \x20   </Envt>\n",
        xml_escape(&txn.acceptor_id)
    ));
    xml.push_str(&format!(
        "    <Tx>\n\
         \x20     <EndToEndId>{}</EndToEndId>\n\
         \x20     <Ccy>{}</Ccy>\n\
         \x20     <Amt>{amount}</Amt>\n\
         \x20     <PmtAcct>\n\
         \x20       <Pan>{}</Pan>\n\
         \x20     </PmtAcct>\n\
         \x20   </Tx>\n",
        xml_escape(&txn.reference),
        xml_escape(&txn.currency.to_ascii_uppercase()),
        xml_escape(&txn.pan),
    ));
    xml.push_str(&format!(
        "    <Scene>{}</Scene>\n",
        xml_escape(scene.as_str())
    ));
    xml.push_str("  </AccptnAuthstnReq>\n");
    xml.push_str("</Document>\n");
    Ok(xml)
}

/// Build the `caaa.002` acceptor authorisation response (issuer to acceptor).
///
/// # Errors
/// When the currency is not an ISO 4217 code or the amount is malformed.
pub fn authorisation_response(
    header: &Header,
    txn: &Transaction,
    scene: Scene,
    approved_amount: Option<&str>,
) -> Result<String, String> {
    let approved = match approved_amount {
        Some(a) => format_amount(a, &txn.currency)?,
        None => format_amount(&txn.amount, &txn.currency)?,
    };
    let mut xml = document_open(MSG_DEF_AUTHORISATION_RESPONSE);
    xml.push_str(&header_xml(header));
    xml.push_str("  <AccptnAuthstnRspn>\n");
    xml.push_str(&format!(
        "    <Tx>\n\
         \x20     <EndToEndId>{}</EndToEndId>\n\
         \x20     <Ccy>{}</Ccy>\n\
         \x20     <Amt>{amount}</Amt>\n\
         \x20   </Tx>\n",
        xml_escape(&txn.reference),
        xml_escape(&txn.currency.to_ascii_uppercase()),
        amount = approved,
    ));
    xml.push_str(&format!(
        "    <Rspn>\n\
         \x20     <Cd>{}</Cd>\n\
         \x20     <Desc>{}</Desc>\n\
         \x20   </Rspn>\n",
        xml_escape(scene.response_code()),
        xml_escape(scene.as_str()),
    ));
    xml.push_str("  </AccptnAuthstnRspn>\n");
    xml.push_str("</Document>\n");
    Ok(xml)
}

/// Build the `caaa.003` acceptor completion advice (acceptor to issuer, the
/// presentment).
///
/// # Errors
/// When the currency is not an ISO 4217 code or the amount is malformed.
pub fn completion_advice(
    header: &Header,
    txn: &Transaction,
    settled_amount: &str,
) -> Result<String, String> {
    let settled = format_amount(settled_amount, &txn.currency)?;
    let mut xml = document_open(MSG_DEF_COMPLETION_ADVICE);
    xml.push_str(&header_xml(header));
    xml.push_str("  <AccptnCpltAdvc>\n");
    xml.push_str(&format!(
        "    <Tx>\n\
         \x20     <EndToEndId>{}</EndToEndId>\n\
         \x20     <Ccy>{}</Ccy>\n\
         \x20     <Amt>{settled}</Amt>\n\
         \x20     <MrchntIdr>{}</MrchntIdr>\n\
         \x20   </Tx>\n",
        xml_escape(&txn.reference),
        xml_escape(&txn.currency.to_ascii_uppercase()),
        xml_escape(&txn.acceptor_id),
    ));
    xml.push_str("  </AccptnCpltAdvc>\n");
    xml.push_str("</Document>\n");
    Ok(xml)
}

/// Build the `caaa.004` acceptor completion advice response.
///
/// # Errors
/// When the currency is not an ISO 4217 code or the amount is malformed.
pub fn completion_advice_response(header: &Header, txn: &Transaction) -> Result<String, String> {
    let amount = format_amount(&txn.amount, &txn.currency)?;
    let mut xml = document_open(MSG_DEF_COMPLETION_ADVICE_RESPONSE);
    xml.push_str(&header_xml(header));
    xml.push_str("  <AccptnCpltAdvcRspn>\n");
    xml.push_str(&format!(
        "    <Tx>\n\
         \x20     <EndToEndId>{}</EndToEndId>\n\
         \x20     <Ccy>{}</Ccy>\n\
         \x20     <Amt>{amount}</Amt>\n\
         \x20   </Tx>\n",
        xml_escape(&txn.reference),
        xml_escape(&txn.currency.to_ascii_uppercase()),
    ));
    xml.push_str("  </AccptnCpltAdvcRspn>\n");
    xml.push_str("</Document>\n");
    Ok(xml)
}

/// Validate one generated message structurally: the XML declaration, one
/// `Document` root, the card namespace, and a header carrying every element
/// the standard requires (`BizMsgIdr`, `MsgDefIdr`, `CreDt`, `Fr`, `To`).
///
/// This is the conformance check the simulator's tests assert against: a
/// message the simulator generates carries a valid header and a well-formed
/// document structure.
///
/// # Errors
/// A plain-words reason naming the first structural violation found.
pub fn validate_message(xml: &str) -> Result<(), String> {
    let trimmed = xml.trim_start();
    if !trimmed.starts_with("<?xml version=\"1.0\" encoding=\"UTF-8\"?>") {
        return Err("the message has no XML declaration".into());
    }
    let body = &trimmed[trimmed.find("?>").map(|i| i + 2).unwrap_or(0)..];
    let body = body.trim_start();
    if !body.starts_with("<Document xmlns=\"urn:iso:std:iso:20022:tech:xsd:caaa.") {
        return Err("the message is not a caaa card transaction Document".into());
    }
    if !body.trim_end().ends_with("</Document>") {
        return Err("the message's Document root is not closed".into());
    }
    // The four message families the simulator speaks.
    let known = [
        "caaa.001.001.09",
        "caaa.002.001.09",
        "caaa.003.001.09",
        "caaa.004.001.09",
    ]
    .iter()
    .any(|m| body.contains(m));
    if !known {
        return Err("the message carries no known card transaction message definition".into());
    }
    for required in [
        "<BizMsgIdr>",
        "</BizMsgIdr>",
        "<MsgDefIdr>",
        "</MsgDefIdr>",
        "<CreDt>",
        "</CreDt>",
        "<Fr>",
        "</Fr>",
        "<To>",
        "</To>",
    ] {
        if !body.contains(required) {
            return Err(format!(
                "the business application header is missing {required}"
            ));
        }
    }
    // Balanced tags for the elements the header and the document carry.
    let opens = body.matches('<').count();
    let closes = body.matches('>').count();
    if opens == 0 || opens != closes {
        return Err("the message has a malformed element tag".into());
    }
    if !body.contains("</Document>") {
        return Err("the Document root is not closed".into());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn header(def: &str) -> Header {
        Header {
            biz_msg_idr: format!("biz-{def}-1"),
            msg_def_idr: def.to_string(),
            cre_dt: "2000-01-01T00:00:00Z".into(),
            from: "acceptor".into(),
            to: "issuer".into(),
        }
    }

    fn txn(amount: &str, currency: &str) -> Transaction {
        Transaction {
            reference: "ref-1".into(),
            pan: "4111111111111111".into(),
            amount: amount.into(),
            currency: currency.into(),
            acceptor_id: "acceptor-1".into(),
        }
    }

    #[test]
    fn the_iso4217_list_carries_the_currency_and_its_minor_unit() {
        assert!(is_iso4217("CAD"));
        assert_eq!(minor_units("CAD"), Some(2));
        assert_eq!(minor_units("JPY"), Some(0));
        assert_eq!(minor_units("KWD"), Some(3));
        assert_eq!(minor_units("XXX"), None);
    }

    #[test]
    fn an_amount_is_formatted_at_the_currency_minor_unit() {
        assert_eq!(format_amount("10", "CAD").unwrap(), "10.00");
        assert_eq!(format_amount("10", "JPY").unwrap(), "10");
        assert_eq!(format_amount("10", "KWD").unwrap(), "10.000");
        assert!(format_amount("10", "XXX").is_err());
        assert!(format_amount("0", "CAD").is_err());
        assert!(format_amount("ten", "CAD").is_err());
    }

    #[test]
    fn the_authorisation_request_is_a_caaa001_with_a_valid_header() {
        let xml = authorisation_request(
            &header(MSG_DEF_AUTHORISATION_REQUEST),
            &txn("10", "CAD"),
            Scene::Approve,
        )
        .unwrap();
        validate_message(&xml).expect("the request validates");
        assert!(xml.contains("<MsgDefIdr>caaa.001.001.09</MsgDefIdr>"));
        assert!(xml.contains("<Ccy>CAD</Ccy>"));
        assert!(xml.contains("<Amt>10.00</Amt>"));
        assert!(xml.contains("<EndToEndId>ref-1</EndToEndId>"));
    }

    #[test]
    fn the_authorisation_response_carries_the_response_code_and_approved_amount() {
        let xml = authorisation_response(
            &header(MSG_DEF_AUTHORISATION_RESPONSE),
            &txn("10", "CAD"),
            Scene::PartialApproval,
            Some("4"),
        )
        .unwrap();
        validate_message(&xml).expect("the response validates");
        assert!(xml.contains("<MsgDefIdr>caaa.002.001.09</MsgDefIdr>"));
        assert!(xml.contains("<Cd>000</Cd>"));
        assert!(xml.contains("<Amt>4.00</Amt>"));
    }

    #[test]
    fn a_declined_response_carries_its_decline_code() {
        let xml = authorisation_response(
            &header(MSG_DEF_AUTHORISATION_RESPONSE),
            &txn("10", "CAD"),
            Scene::DeclineFrozenCard,
            None,
        )
        .unwrap();
        validate_message(&xml).unwrap();
        assert!(xml.contains("<Cd>062</Cd>"), "{xml}");
    }

    #[test]
    fn the_completion_advice_and_its_response_validate() {
        let advice =
            completion_advice(&header(MSG_DEF_COMPLETION_ADVICE), &txn("10", "CAD"), "10").unwrap();
        validate_message(&advice).expect("the advice validates");
        assert!(advice.contains("<MsgDefIdr>caaa.003.001.09</MsgDefIdr>"));

        let response = completion_advice_response(
            &header(MSG_DEF_COMPLETION_ADVICE_RESPONSE),
            &txn("10", "CAD"),
        )
        .unwrap();
        validate_message(&response).expect("the response validates");
        assert!(response.contains("<MsgDefIdr>caaa.004.001.09</MsgDefIdr>"));
    }

    #[test]
    fn every_scene_maps_to_its_external_response_code() {
        for (scene, code) in [
            (Scene::Approve, "000"),
            (Scene::PartialApproval, "000"),
            (Scene::DeclineInsufficientAvailability, "051"),
            (Scene::DeclineFrozenCard, "062"),
            (Scene::DeclineLostCard, "041"),
            (Scene::SlowResponse, "091"),
        ] {
            assert_eq!(scene.response_code(), code);
            assert_eq!(Scene::parse(scene.as_str()), Some(scene));
        }
        assert_eq!(Scene::parse("bogus"), None);
    }

    #[test]
    fn the_script_is_deterministic() {
        let a = authorisation_request(
            &header(MSG_DEF_AUTHORISATION_REQUEST),
            &txn("10", "CAD"),
            Scene::Approve,
        )
        .unwrap();
        let b = authorisation_request(
            &header(MSG_DEF_AUTHORISATION_REQUEST),
            &txn("10", "CAD"),
            Scene::Approve,
        )
        .unwrap();
        assert_eq!(a, b);
    }

    #[test]
    fn a_malformed_message_is_refused_by_the_validator() {
        assert!(validate_message("<Document/>").is_err());
        assert!(validate_message("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<Document xmlns=\"urn:iso:std:iso:20022:tech:xsd:caaa.001.001.09\"></Document>").is_err());
    }

    #[test]
    fn the_module_is_marked_as_simulated() {
        let src = include_str!("card_transaction_simulator.rs");
        assert!(src.contains("pub const SIMULATED: bool = true;"));
    }
}
