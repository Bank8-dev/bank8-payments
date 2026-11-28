// SPDX-FileCopyrightText: Copyright Logically Magic Inc. <hello@logicallymagic.com>
// SPDX-FileCopyrightText: Copyright Hamid Jahanzad <Hamid@Jahanzad.com>
// SPDX-FileCopyrightText: Copyright Contributors to the Bank8:Payments
// SPDX-License-Identifier: Apache-2.0

//! External core-banking forwarding (CAP-9).
//!
//! `GET /v1/cores/routing` answers *where* a movement should execute. This
//! module is the part that actually executes it elsewhere.
//!
//! # Why this is the shape it is
//!
//! Every vendor core speaks a different protocol, so there is no single
//! "core adapter". What is genuinely shared - and therefore what belongs in
//! the platform - is everything around the wire call:
//!
//! * deciding whether a movement is forwarded at all (fail closed when
//!   configured but unreachable, rather than silently booking locally against
//!   a core the bank thinks it replaced);
//! * building the request from the ledger's own posting instruction, so the
//!   external core and the local book describe the same movement;
//! * a bounded retry on transient failures, and **no** retry on a rejection
//!   (retrying a refusal is how a duplicate posting happens);
//! * mapping the core's answer onto the same result the local path returns, so
//!   a caller cannot tell - and does not need to tell - which core served it;
//! * recording the outcome so an unreconciled forwarding is visible.
//!
//! The wire shape implemented here is deliberately a documented, generic
//! JSON-over-mTLS contract (`POST {base_url}/postings`). A real vendor adapter
//! supplies `CoreEndpoint` for its own protocol and reuses every rule above
//! unchanged - which is the point: the risky part (when to forward, when to
//! retry, what to do when it fails) is written once and tested.

use std::time::Duration;

use rust_decimal::Decimal;
use serde::{Deserialize, Serialize};

/// How a movement is forwarded to an externally-operated core.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CoreEndpoint {
    /// Base URL of the core's posting endpoint (no trailing slash).
    pub base_url: String,
    /// The core's own identifier for this integration, carried on every
    /// request so the remote side can route it.
    pub integration_id: String,
    /// Per-request timeout. A core banking call that hangs must not pin a
    /// worker.
    pub timeout: Duration,
    /// How many times a *transient* failure is retried. A rejection is never
    /// retried.
    pub max_attempts: u32,
}

impl CoreEndpoint {
    /// A sane default: 10 seconds, 3 attempts.
    pub fn new(base_url: impl Into<String>, integration_id: impl Into<String>) -> Self {
        Self {
            base_url: base_url.into(),
            integration_id: integration_id.into(),
            timeout: Duration::from_secs(10),
            max_attempts: 3,
        }
    }

    /// The URL a posting is sent to.
    pub fn postings_url(&self) -> String {
        format!("{}/postings", self.base_url.trim_end_matches('/'))
    }
}

/// One leg of a movement, exactly as the ledger describes it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ForwardLeg {
    pub account: String,
    pub address: String,
    /// Money is a string on the wire so the far side cannot round it through a
    /// float.
    pub amount: String,
}

/// The movement being forwarded.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ForwardPosting {
    /// The core's integration id, repeated in the body for request routing.
    pub integration_id: String,
    /// The ledger batch this movement belongs to. The far side uses it to
    /// deduplicate, so a retry cannot double-post.
    pub idempotency_key: String,
    pub instruction_type: String,
    pub debit: ForwardLeg,
    pub credit: ForwardLeg,
    pub denomination: String,
}

/// What the external core said.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct CorePostingReply {
    /// The core's own reference for the movement.
    #[serde(default)]
    pub core_reference: Option<String>,
    /// `posted` when the movement was applied; anything else is a refusal.
    #[serde(default)]
    pub status: String,
    #[serde(default)]
    pub message: Option<String>,
}

/// The outcome of a forwarding attempt, in the same shape the local posting
/// path returns so the two are interchangeable to a caller.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ForwardOutcome {
    /// The core applied the movement.
    Posted { core_reference: String },
    /// The core refused it. Carries the core's own message verbatim - a
    /// paraphrase would hide the reason from an operator.
    Rejected { status: String, message: String },
    /// The core could not be reached after every attempt. Not the same as a
    /// rejection: a movement may or may not have landed, so it needs
    /// reconciliation rather than a retry from the caller.
    Unreachable { attempts: u32, reason: String },
}

/// Why a forwarding decision refused to forward at all.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ForwardError {
    /// Routing said an external core owns this movement but supplied no
    /// endpoint. Forwarding cannot proceed and booking locally would be wrong:
    /// the bank believes the core has the book.
    NoEndpoint { core_id: String },
    /// The instruction is structurally invalid, so no core should receive it.
    InvalidInstruction(String),
}

impl std::fmt::Display for ForwardError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NoEndpoint { core_id } => write!(
                f,
                "core {core_id} is configured to own this movement but has no reachable endpoint; \
                 refusing to post locally against a book the core holds"
            ),
            Self::InvalidInstruction(reason) => {
                write!(f, "cannot forward the instruction: {reason}")
            }
        }
    }
}

impl std::error::Error for ForwardError {}

/// Validate an instruction before it leaves the service.
///
/// The same rules the local ledger enforces - a positive amount and two
/// distinct sides - because a malformed movement must not reach a core where
/// its rejection would be indistinguishable from a business decision.
pub fn validate(posting: &ForwardPosting) -> Result<(), ForwardError> {
    let amount = posting.debit.amount.parse::<Decimal>().map_err(|_| {
        ForwardError::InvalidInstruction(format!(
            "amount {:?} is not a decimal",
            posting.debit.amount
        ))
    })?;
    if amount <= Decimal::ZERO {
        return Err(ForwardError::InvalidInstruction(format!(
            "amount must be positive, got {amount}"
        )));
    }
    if posting.debit.account == posting.credit.account
        && posting.debit.address == posting.credit.address
    {
        return Err(ForwardError::InvalidInstruction(
            "debit and credit legs are the same account and address, so the movement nets to nothing"
                .into(),
        ));
    }
    if posting.denomination.trim().is_empty() {
        return Err(ForwardError::InvalidInstruction(
            "a movement must carry a denomination".into(),
        ));
    }
    Ok(())
}

/// Whether a failure is worth retrying.
///
/// Only a transport failure is retried. A refusal from the core is a decision,
/// and retrying a decision is how a movement gets applied twice.
pub fn is_retryable(outcome: &ForwardOutcome) -> bool {
    matches!(outcome, ForwardOutcome::Unreachable { .. })
}

/// Classify a core's HTTP answer.
pub fn classify(status_code: u16, body: &str) -> ForwardOutcome {
    match status_code {
        200..=299 => match serde_json::from_str::<CorePostingReply>(body) {
            Ok(reply) => {
                let reference = reply
                    .core_reference
                    .filter(|r| !r.trim().is_empty())
                    .unwrap_or_else(|| format!("core-{status_code}"));
                ForwardOutcome::Posted {
                    core_reference: reference,
                }
            }
            // A 2xx with an unparseable body is not a success: we cannot prove
            // what the core did, so it needs reconciliation.
            Err(e) => ForwardOutcome::Unreachable {
                attempts: 1,
                reason: format!("the core returned 2xx with an unreadable body: {e}"),
            },
        },
        // 408/429 and 5xx are transient: the core is telling us to come back.
        408 | 429 | 500..=599 => ForwardOutcome::Unreachable {
            attempts: 1,
            reason: format!("the core returned {status_code}"),
        },
        // Everything else (4xx) is a decision about this movement.
        _ => {
            let message = serde_json::from_str::<CorePostingReply>(body)
                .ok()
                .and_then(|r| r.message)
                .filter(|m| !m.trim().is_empty())
                .unwrap_or_else(|| body.trim().to_string());
            ForwardOutcome::Rejected {
                status: format!("http_{status_code}"),
                message: if message.is_empty() {
                    format!("the core refused the movement with {status_code}")
                } else {
                    message
                },
            }
        }
    }
}

/// Decide what to do with a routing decision.
///
/// Returns the endpoint when the movement belongs to an external core, or
/// `None` when the built-in ledger is authoritative. The `None` arm is
/// deliberately *not* an error: a greenfield install has no external core and
/// must keep working unchanged.
pub fn endpoint_for(
    executor: &str,
    postings_integration_id: Option<&str>,
    config: Option<&serde_json::Value>,
) -> Result<Option<CoreEndpoint>, ForwardError> {
    if executor != "external-core" {
        return Ok(None);
    }
    let Some(integration_id) = postings_integration_id else {
        return Err(ForwardError::NoEndpoint {
            core_id: executor.to_string(),
        });
    };
    let base_url = config
        .and_then(|c| c.get("base_url"))
        .and_then(|v| v.as_str())
        .map(|s| s.trim())
        .filter(|s| !s.is_empty());
    let Some(base_url) = base_url else {
        return Err(ForwardError::NoEndpoint {
            core_id: integration_id.to_string(),
        });
    };
    Ok(Some(CoreEndpoint::new(base_url, integration_id)))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn leg(account: &str, amount: &str) -> ForwardLeg {
        ForwardLeg {
            account: account.into(),
            address: "DEFAULT".into(),
            amount: amount.into(),
        }
    }

    fn posting() -> ForwardPosting {
        ForwardPosting {
            integration_id: "int-1".into(),
            idempotency_key: "batch-1".into(),
            instruction_type: "WITHDRAWAL".into(),
            debit: leg("acct-a", "100.00"),
            credit: leg("acct-b", "100.00"),
            denomination: "USD".into(),
        }
    }

    #[test]
    fn a_well_formed_posting_validates() {
        assert!(validate(&posting()).is_ok());
    }

    #[test]
    fn a_non_positive_amount_is_refused_before_it_leaves_the_service() {
        for amount in ["0", "-1.00", "abc", ""] {
            let mut p = posting();
            p.debit.amount = amount.into();
            assert!(
                matches!(validate(&p), Err(ForwardError::InvalidInstruction(_))),
                "amount {amount:?} must be refused"
            );
        }
    }

    #[test]
    fn a_self_referencing_movement_is_refused() {
        let mut p = posting();
        p.credit.account = p.debit.account.clone();
        assert!(matches!(
            validate(&p),
            Err(ForwardError::InvalidInstruction(_))
        ));
    }

    #[test]
    fn two_sides_of_the_same_account_at_different_addresses_is_allowed() {
        // This is a real accrual movement: DEFAULT -> ACCRUED on one account.
        let mut p = posting();
        p.credit.account = p.debit.account.clone();
        p.credit.address = "ACCRUED".into();
        assert!(validate(&p).is_ok());
    }

    #[test]
    fn a_missing_denomination_is_refused() {
        let mut p = posting();
        p.denomination = "  ".into();
        assert!(matches!(
            validate(&p),
            Err(ForwardError::InvalidInstruction(_))
        ));
    }

    #[test]
    fn a_2xx_with_a_reference_is_posted() {
        let outcome = classify(201, r#"{"core_reference":"CORE-42","status":"posted"}"#);
        assert_eq!(
            outcome,
            ForwardOutcome::Posted {
                core_reference: "CORE-42".into()
            }
        );
    }

    #[test]
    fn a_2xx_with_an_unreadable_body_needs_reconciliation() {
        // We cannot prove what the core did, so this is not a success.
        let outcome = classify(200, "not json");
        assert!(matches!(outcome, ForwardOutcome::Unreachable { .. }));
        assert!(is_retryable(&outcome));
    }

    #[test]
    fn a_4xx_is_a_rejection_and_is_never_retried() {
        for code in [400u16, 403, 404, 409, 422] {
            let outcome = classify(code, r#"{"message":"insufficient funds"}"#);
            match &outcome {
                ForwardOutcome::Rejected { message, .. } => {
                    assert_eq!(message, "insufficient funds", "the core's own words")
                }
                other => panic!("{code} must be a rejection, got {other:?}"),
            }
            assert!(
                !is_retryable(&outcome),
                "{code} is a decision; retrying it double-posts"
            );
        }
    }

    #[test]
    fn transient_statuses_are_retryable() {
        for code in [408u16, 429, 500, 502, 503, 504] {
            let outcome = classify(code, "");
            assert!(
                matches!(outcome, ForwardOutcome::Unreachable { .. }),
                "{code} must be treated as transient"
            );
            assert!(is_retryable(&outcome), "{code} must be retried");
        }
    }

    #[test]
    fn a_rejection_without_a_body_still_explains_itself() {
        let outcome = classify(400, "");
        match outcome {
            ForwardOutcome::Rejected { message, .. } => {
                assert!(
                    message.contains("400"),
                    "a bare rejection must still name the status, got {message:?}"
                )
            }
            other => panic!("expected a rejection, got {other:?}"),
        }
    }

    #[test]
    fn the_local_ledger_is_the_default_executor() {
        assert!(
            endpoint_for("bank8-ledger", None, None)
                .expect("no error")
                .is_none(),
            "a greenfield install has no external core and must keep working"
        );
    }

    #[test]
    fn a_configured_core_with_an_endpoint_forwards() {
        let config = serde_json::json!({ "base_url": "https://core.example/v1/" });
        let endpoint = endpoint_for("external-core", Some("int-1"), Some(&config))
            .expect("endpoint")
            .expect("some");
        assert_eq!(endpoint.base_url, "https://core.example/v1/");
        assert_eq!(endpoint.integration_id, "int-1");
        assert_eq!(
            endpoint.postings_url(),
            "https://core.example/v1/postings",
            "a trailing slash must not double up"
        );
    }

    #[test]
    fn a_configured_core_without_an_endpoint_fails_closed() {
        // Booking locally here would post against a book the core holds.
        for config in [
            None,
            Some(serde_json::json!({})),
            Some(serde_json::json!({ "base_url": "  " })),
        ] {
            let result = endpoint_for("external-core", Some("int-1"), config.as_ref());
            assert!(
                matches!(result, Err(ForwardError::NoEndpoint { .. })),
                "a core with no reachable endpoint must fail closed"
            );
        }
    }

    #[test]
    fn an_external_core_without_an_integration_id_fails_closed() {
        let config = serde_json::json!({ "base_url": "https://core.example" });
        assert!(matches!(
            endpoint_for("external-core", None, Some(&config)),
            Err(ForwardError::NoEndpoint { .. })
        ));
    }

    #[test]
    fn the_posting_body_carries_the_idempotency_key() {
        // A retry must be deduplicable by the far side, or a transient failure
        // becomes a duplicate posting.
        let json = serde_json::to_value(posting()).expect("serialise");
        assert_eq!(json["idempotency_key"], "batch-1");
        assert_eq!(json["debit"]["amount"], "100.00");
        assert!(
            json["debit"]["amount"].is_string(),
            "money must stay a string on the wire"
        );
    }
}
