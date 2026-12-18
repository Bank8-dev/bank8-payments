// SPDX-FileCopyrightText: Copyright Logically Magic Inc. <hello@logicallymagic.com>
// SPDX-FileCopyrightText: Copyright Hamid Jahanzad <Hamid@Jahanzad.com>
// SPDX-FileCopyrightText: Copyright Contributors to the Bank8:Payments
// SPDX-License-Identifier: Apache-2.0

//! The outbound scheme simulator's script (SIM-6, DESIGN.md "The outbound
//! scheme simulator").
//!
//! The simulator plays the receiving scheme for a transfer the bank sends out:
//! a domestic transfer, a cross-border transfer and a real-time payment. It is
//! pure and deterministic and answers in the ISO 20022 messages this service
//! already implements:
//!
//! - `pain.001` (customer credit transfer initiation) is the bank's outgoing
//!   instruction;
//! - `pacs.008` (FI-to-FI customer credit transfer) is what the scheme
//!   receives and relays;
//! - `pacs.002` (payment status report) is the scheme's acknowledgement,
//!   carrying the ISO 20022 transaction status (`ACSC` acceptedSettlementCompleted,
//!   `ACSP` acceptedSettlementInProcess, `RJCT` rejected, `PDNG` pending);
//! - `pacs.004` (payment return) is the scheme's answer when it sends the
//!   money back.
//!
//! Each message is built as the document shape the service's validators
//! already read (`Document.<messageType>.*`), so a simulated acknowledgement
//! validates against the same rules a live scheme's would.

/// Marks this module as a simulator component for the exposure guard.
pub const SIMULATED: bool = true;

use serde_json::{json, Value};
use uuid::Uuid;

/// The scheme a transfer is sent on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SchemeChannel {
    /// A domestic credit transfer (the B8 credit transfer).
    Domestic,
    /// A cross-border transfer (the SWIFT message set).
    CrossBorder,
    /// A real-time payment (SEPA Instant / TIPS).
    RealTime,
}

impl SchemeChannel {
    /// Parse the channel from the API's word.
    #[must_use]
    pub fn parse(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().replace('-', "_").as_str() {
            "domestic" | "b8" | "b8_ct" => Some(Self::Domestic),
            "cross_border" | "swift" => Some(Self::CrossBorder),
            "real_time" | "rtp" | "sepa_instant" | "tips" => Some(Self::RealTime),
            _ => None,
        }
    }

    /// The channel's own word.
    #[must_use]
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Domestic => "domestic",
            Self::CrossBorder => "cross_border",
            Self::RealTime => "real_time",
        }
    }

    /// The payment system the channel rides (the column the payments read
    /// carries).
    #[must_use]
    pub fn payment_system(&self) -> &'static str {
        match self {
            Self::Domestic => "B8",
            Self::CrossBorder => "SWIFT",
            Self::RealTime => "TIPS",
        }
    }
}

/// The scheme's answer to one transfer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SchemeAnswer {
    /// Accepted and settled (`ACSC`).
    Accepted,
    /// Accepted, settlement in process (`ACSP`).
    AcceptedPendingSettlement,
    /// Held for review (`PDNG`).
    Pending,
    /// Refused (`RJCT`).
    Rejected,
}

impl SchemeAnswer {
    /// Parse the answer from the API's word.
    #[must_use]
    pub fn parse(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().replace('-', "_").as_str() {
            "accepted" | "acsc" => Some(Self::Accepted),
            "accepted_settlement_in_process" | "accepted_pending_settlement" | "acsp" => {
                Some(Self::AcceptedPendingSettlement)
            }
            "pending" | "pdng" => Some(Self::Pending),
            "rejected" | "rjct" => Some(Self::Rejected),
            _ => None,
        }
    }

    /// The ISO 20022 transaction status code the answer carries.
    #[must_use]
    pub fn status_code(&self) -> &'static str {
        match self {
            Self::Accepted => "ACSC",
            Self::AcceptedPendingSettlement => "ACSP",
            Self::Pending => "PDNG",
            Self::Rejected => "RJCT",
        }
    }

    /// The reason code a rejection carries (the ISO 20022 ReasonCode subset the
    /// service classifies with).
    #[must_use]
    pub fn reason_code(&self) -> Option<&'static str> {
        match self {
            Self::Rejected => Some("AC04"), // closed account / refused by the beneficiary side
            _ => None,
        }
    }
}

/// Build the `pacs.002` payment status report acknowledging one transfer.
///
/// The document is the shape this service's validator reads: `Document.
/// FIToFIPmtStsRpt` with `GrpHdr.MsgId` and a `TxInf` carrying the original
/// message reference, the transaction status and the reason code when refused.
#[must_use]
pub fn pacs002_ack(
    channel: SchemeChannel,
    answer: SchemeAnswer,
    original_msg_id: &str,
    uetr: &str,
    amount: &str,
    currency: &str,
) -> Value {
    let now = "2000-01-01T00:00:00Z"; // deterministic: the script carries no clock
    let mut tx_inf = json!({
        "StsId": format!(
            "sts-{}",
            Uuid::new_v5(&Uuid::NAMESPACE_URL, format!("sts|{uetr}").as_bytes())
        ),
        "OrgnlMsgId": original_msg_id,
        "OrgnlMsgNmId": "pacs.008",
        "TxSts": answer.status_code(),
        "OrgnlUETR": uetr,
        "OrgnlTxRef": {
            "Amt": { "InstdAmt": amount, "Ccy": currency },
        },
    });
    if let Some(reason) = answer.reason_code() {
        tx_inf["StsRsnInf"] = json!({
            "Rsn": { "Cd": reason },
        });
    }
    json!({
        "Document": {
            "FIToFIPmtStsRpt": {
                "GrpHdr": {
                    "MsgId": format!("ack-{original_msg_id}"),
                    "CreDtTm": now,
                },
                "TxInf": tx_inf,
                "channel": channel.as_str(),
                "payment_system": channel.payment_system(),
            }
        }
    })
}

/// Build the `pacs.004` payment return the scheme sends when it returns the
/// money (a refused beneficiary account or a recalled transfer).
#[must_use]
pub fn pacs004_return(
    original_msg_id: &str,
    uetr: &str,
    amount: &str,
    currency: &str,
    reason: &str,
) -> Value {
    let now = "2000-01-01T00:00:00Z";
    json!({
        "Document": {
            "PmtRtr": {
                "GrpHdr": {
                    "MsgId": format!("rtr-{original_msg_id}"),
                    "CreDtTm": now,
                },
                "TxInf": {
                    "RtrId": format!("ret-{uetr}"),
                    "OrgnlMsgId": original_msg_id,
                    "OrgnlMsgNmId": "pacs.008",
                    "OrgnlUETR": uetr,
                    "RtrdIntrBkSttlmAmt": { "Amt": amount, "Ccy": currency },
                    "RtrRsnInf": { "Rsn": { "Cd": reason } },
                },
            }
        }
    })
}

/// Build the `pacs.008` the bank sends the scheme for one transfer.
#[must_use]
pub fn pacs008_message(
    channel: SchemeChannel,
    msg_id: &str,
    uetr: &str,
    debtor_account: &str,
    creditor_account: &str,
    amount: &str,
    currency: &str,
) -> Value {
    let now = "2000-01-01T00:00:00Z";
    json!({
        "Document": {
            "FIToFICstmrCdtTrf": {
                "GrpHdr": {
                    "MsgId": msg_id,
                    "CreDtTm": now,
                    "NbOfTxs": "1",
                    "SttlmInf": { "SttlmMtd": "CLRG", "channel": channel.as_str() },
                },
                "CdtTrfTxInf": {
                    "PmtId": { "EndToEndId": uetr, "UETR": uetr },
                    "IntrBkSttlmAmt": { "Amt": amount, "Ccy": currency },
                    "DbtrAcct": { "Id": { "Othr": { "Id": debtor_account } } },
                    "CdtrAcct": { "Id": { "Othr": { "Id": creditor_account } } },
                },
            }
        }
    })
}

/// Check the acknowledgement is one the service's own validator would accept:
/// the document type, the group header message id and the transaction info.
///
/// # Errors
/// A plain-words reason when a required part is missing.
pub fn validate_ack(ack: &Value) -> Result<(), String> {
    let doc = ack
        .get("Document")
        .ok_or_else(|| "pacs.002 missing Document".to_string())?;
    let rsl = doc
        .get("FIToFIPmtStsRpt")
        .ok_or_else(|| "pacs.002 missing FIToFIPmtStsRpt".to_string())?;
    let grp_hdr = rsl
        .get("GrpHdr")
        .ok_or_else(|| "pacs.002 missing GrpHdr".to_string())?;
    if grp_hdr.get("MsgId").is_none() {
        return Err("pacs.002 missing GrpHdr.MsgId".into());
    }
    if rsl.get("TxInf").is_none() {
        return Err("pacs.002 missing TxInf".into());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn each_channel_and_answer_parses_and_round_trips() {
        for channel in [
            SchemeChannel::Domestic,
            SchemeChannel::CrossBorder,
            SchemeChannel::RealTime,
        ] {
            assert_eq!(SchemeChannel::parse(channel.as_str()), Some(channel));
            assert!(!channel.payment_system().is_empty());
        }
        assert_eq!(SchemeChannel::parse("nope"), None);
        for answer in [
            SchemeAnswer::Accepted,
            SchemeAnswer::AcceptedPendingSettlement,
            SchemeAnswer::Pending,
            SchemeAnswer::Rejected,
        ] {
            assert_eq!(SchemeAnswer::parse(answer.status_code()), Some(answer));
        }
        assert_eq!(SchemeAnswer::Accepted.status_code(), "ACSC");
        assert_eq!(SchemeAnswer::Rejected.reason_code(), Some("AC04"));
    }

    #[test]
    fn the_acknowledgement_is_a_pacs002_the_services_own_validator_accepts() {
        for (channel, answer) in [
            (SchemeChannel::Domestic, SchemeAnswer::Accepted),
            (
                SchemeChannel::CrossBorder,
                SchemeAnswer::AcceptedPendingSettlement,
            ),
            (SchemeChannel::RealTime, SchemeAnswer::Pending),
            (SchemeChannel::Domestic, SchemeAnswer::Rejected),
        ] {
            let ack = pacs002_ack(channel, answer, "msg-1", "uetr-1", "10.00", "CAD");
            validate_ack(&ack).expect("the acknowledgement validates");
            let rsl = &ack["Document"]["FIToFIPmtStsRpt"];
            assert_eq!(rsl["TxInf"]["TxSts"], answer.status_code());
            assert_eq!(rsl["TxInf"]["OrgnlMsgId"], "msg-1");
            assert_eq!(rsl["TxInf"]["OrgnlUETR"], "uetr-1");
            if answer == SchemeAnswer::Rejected {
                assert_eq!(rsl["TxInf"]["StsRsnInf"]["Rsn"]["Cd"], "AC04");
            } else {
                assert!(rsl["TxInf"].get("StsRsnInf").is_none());
            }
        }
    }

    #[test]
    fn the_acknowledgement_is_deterministic() {
        let a = pacs002_ack(
            SchemeChannel::Domestic,
            SchemeAnswer::Accepted,
            "msg-1",
            "uetr-1",
            "10.00",
            "CAD",
        );
        let b = pacs002_ack(
            SchemeChannel::Domestic,
            SchemeAnswer::Accepted,
            "msg-1",
            "uetr-1",
            "10.00",
            "CAD",
        );
        assert_eq!(a, b);
    }

    #[test]
    fn the_outgoing_pacs008_carries_the_uetr_and_the_amount_in_its_currency() {
        let msg = pacs008_message(
            SchemeChannel::CrossBorder,
            "msg-1",
            "uetr-1",
            "acc-debit",
            "acc-credit",
            "250.00",
            "EUR",
        );
        let cdt = &msg["Document"]["FIToFICstmrCdtTrf"];
        assert_eq!(cdt["GrpHdr"]["MsgId"], "msg-1");
        assert_eq!(cdt["CdtTrfTxInf"]["PmtId"]["UETR"], "uetr-1");
        assert_eq!(cdt["CdtTrfTxInf"]["IntrBkSttlmAmt"]["Ccy"], "EUR");
        assert_eq!(cdt["CdtTrfTxInf"]["IntrBkSttlmAmt"]["Amt"], "250.00");
    }

    #[test]
    fn the_return_is_a_pacs004_with_its_reason() {
        let rtr = pacs004_return("msg-1", "uetr-1", "250.00", "EUR", "AC04");
        let tx = &rtr["Document"]["PmtRtr"]["TxInf"];
        assert_eq!(tx["OrgnlMsgId"], "msg-1");
        assert_eq!(tx["RtrRsnInf"]["Rsn"]["Cd"], "AC04");
        assert_eq!(tx["RtrdIntrBkSttlmAmt"]["Ccy"], "EUR");
    }

    #[test]
    fn an_incomplete_acknowledgement_is_refused() {
        assert!(validate_ack(&json!({})).is_err());
        assert!(validate_ack(&json!({ "Document": { "FIToFIPmtStsRpt": {} } })).is_err());
    }

    #[test]
    fn the_module_is_marked_as_simulated() {
        let src = include_str!("scheme_simulator.rs");
        assert!(src.contains("pub const SIMULATED: bool = true;"));
    }
}
