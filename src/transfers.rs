// SPDX-FileCopyrightText: Copyright Logically Magic Inc. <hello@logicallymagic.com>
// SPDX-FileCopyrightText: Copyright Hamid Jahanzad <Hamid@Jahanzad.com>
// SPDX-FileCopyrightText: Copyright Contributors to the Bank8:Payments
// SPDX-License-Identifier: Apache-2.0

//! Outbound transfers to a payee (BRD-12, DESIGN.md "Transfers to a payee").
//!
//! The pure half: the scheme vocabulary an outbound transfer may choose, the
//! amount and currency rules, and the ledger instruction the transfer becomes.
//! No I/O, no clock, no randomness - the handler owns the transaction and the
//! peer calls.
//!
//! A transfer leaves the payer's own account and is credited to the chosen
//! scheme's clearing account at the ledger, which is where the money waits for
//! the scheme to settle it. That is the only money movement here: the scheme's
//! own settlement is the scheme's work, not this service's.

use rust_decimal::Decimal;

use crate::postings::{build_instruction, PostingType};

/// The schemes an outbound transfer may choose, in the words the API carries.
///
/// These are the payment systems the service already speaks (its configuration
/// packs declare the SEPA Instant/TIPS and SEPA Credit Transfer flows, the B8
/// credit transfer, and SWIFT): a scheme this service does not implement is
/// refused rather than accepted and then dropped.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Scheme {
    /// SEPA Credit Transfer: a euro credit transfer over the SEPA schemas.
    SepaCreditTransfer,
    /// SEPA Instant (TIPS): a real-time euro credit transfer.
    SepaInstant,
    /// The domestic B8 credit transfer.
    Domestic,
    /// A cross-border SWIFT transfer.
    CrossBorder,
}

impl Scheme {
    /// Parse a scheme from the API's word.
    #[must_use]
    pub fn parse(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().replace('-', "_").as_str() {
            "sepa_ct" | "sepa_credit_transfer" => Some(Self::SepaCreditTransfer),
            "sepa_instant" | "sepa_instant_tips" | "tips" => Some(Self::SepaInstant),
            "domestic" | "b8_ct" | "b8" => Some(Self::Domestic),
            "swift" | "cross_border" => Some(Self::CrossBorder),
            _ => None,
        }
    }

    /// The scheme's own word.
    #[must_use]
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::SepaCreditTransfer => "sepa_ct",
            Self::SepaInstant => "sepa_instant",
            Self::Domestic => "domestic",
            Self::CrossBorder => "cross_border",
        }
    }

    /// The payment system the scheme rides (the column the payments read
    /// carries).
    #[must_use]
    pub fn payment_system(&self) -> &'static str {
        match self {
            Self::SepaCreditTransfer => "SEPA",
            Self::SepaInstant => "TIPS",
            Self::Domestic => "B8",
            Self::CrossBorder => "SWIFT",
        }
    }
}

/// A validated outbound transfer request: what the handler records.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TransferPlan {
    pub scheme: Scheme,
    pub amount: Decimal,
    pub denomination: String,
}

/// Validate the transfer's amount, currency and scheme.
///
/// The currency is REQUIRED here (never defaulted): a transfer in a currency
/// the caller did not name could leave the payer's account in the wrong one.
///
/// # Errors
/// A plain-words refusal naming the first problem found.
pub fn plan_transfer(
    scheme: &str,
    amount: &str,
    denomination: &str,
) -> Result<TransferPlan, String> {
    let scheme = Scheme::parse(scheme).ok_or_else(|| {
        format!(
            "unknown scheme '{scheme}': expected sepa_ct, sepa_instant, domestic or cross_border"
        )
    })?;
    let amount: Decimal = amount
        .trim()
        .parse()
        .map_err(|_| format!("amount '{amount}' is not a decimal number"))?;
    if amount <= Decimal::ZERO {
        return Err("amount must be positive".into());
    }
    let denomination = denomination.trim().to_ascii_uppercase();
    if denomination.is_empty() {
        return Err("a transfer must name its currency".into());
    }
    if denomination.len() != 3 || !denomination.chars().all(|c| c.is_ascii_alphabetic()) {
        return Err(format!(
            "currency '{denomination}' is not a three-letter currency code"
        ));
    }
    if denomination == "EUR" && scheme == Scheme::Domestic {
        // The domestic scheme is not a euro scheme: a euro transfer rides SEPA.
        return Err(
            "the domestic scheme does not carry EUR transfers: use sepa_ct or sepa_instant".into(),
        );
    }
    Ok(TransferPlan {
        scheme,
        amount,
        denomination,
    })
}

/// The ledger instruction a transfer becomes: the payer's account is debited
/// and the scheme's clearing account credited, in the transfer's own currency.
#[must_use]
pub fn clearing_instruction(
    plan: &TransferPlan,
    payer_account: uuid::Uuid,
    clearing_account: uuid::Uuid,
    description: Option<&str>,
) -> crate::postings::PostingInstruction {
    build_instruction(
        PostingType::Transfer,
        payer_account,
        clearing_account,
        &plan.amount.to_string(),
        &plan.denomination,
        description,
    )
}

/// The batch id for the transfer's ledger posting - deterministic from the
/// transfer id, so a retried request dedupes on the ledger's own idempotency.
#[must_use]
pub fn batch_id_for(transfer_id: uuid::Uuid) -> String {
    format!("payments-transfer-{transfer_id}")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::str::FromStr as _;

    #[test]
    fn each_scheme_parses_and_round_trips() {
        for scheme in [
            Scheme::SepaCreditTransfer,
            Scheme::SepaInstant,
            Scheme::Domestic,
            Scheme::CrossBorder,
        ] {
            assert_eq!(Scheme::parse(scheme.as_str()), Some(scheme));
            assert!(!scheme.payment_system().is_empty());
        }
        assert_eq!(Scheme::parse("sepa-instant"), Some(Scheme::SepaInstant));
        assert_eq!(Scheme::parse("bogus"), None);
    }

    #[test]
    fn a_valid_transfer_plans_its_amount_scheme_and_currency() {
        let plan = plan_transfer("sepa_ct", "125.50", "eur").expect("a valid transfer");
        assert_eq!(plan.scheme, Scheme::SepaCreditTransfer);
        assert_eq!(plan.amount, Decimal::from_str_exact("125.50").unwrap());
        assert_eq!(plan.denomination, "EUR");
    }

    #[test]
    fn an_unknown_scheme_a_non_positive_amount_or_a_bad_currency_is_refused() {
        assert!(plan_transfer("carrier_pigeon", "10", "CAD").is_err());
        assert!(plan_transfer("domestic", "0", "CAD").is_err());
        assert!(plan_transfer("domestic", "-5", "CAD").is_err());
        assert!(plan_transfer("domestic", "ten", "CAD").is_err());
        assert!(plan_transfer("domestic", "10", "").is_err());
        assert!(plan_transfer("domestic", "10", "C$").is_err());
    }

    #[test]
    fn a_euro_domestic_transfer_is_refused_because_it_rides_sepa() {
        let err = plan_transfer("domestic", "10", "EUR").unwrap_err();
        assert!(err.contains("sepa_ct"), "{err}");
        assert!(plan_transfer("sepa_ct", "10", "EUR").is_ok());
    }

    #[test]
    fn the_instruction_debits_the_payer_and_credits_the_clearing_account() {
        let plan = plan_transfer("sepa_instant", "42.00", "EUR").unwrap();
        let payer = uuid::Uuid::new_v4();
        let clearing = uuid::Uuid::new_v4();
        let instr = clearing_instruction(&plan, payer, clearing, Some("rent"));
        assert_eq!(instr.instruction_type, "transfer");
        assert_eq!(instr.debit_account, payer);
        assert_eq!(instr.credit_account, clearing);
        assert_eq!(instr.amount, "42.00");
        assert_eq!(instr.denomination, "EUR");
    }

    #[test]
    fn the_batch_id_is_deterministic_per_transfer() {
        let id = uuid::Uuid::new_v4();
        assert_eq!(batch_id_for(id), batch_id_for(id));
        assert!(batch_id_for(id).contains(&id.to_string()));
    }
}
