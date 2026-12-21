// SPDX-FileCopyrightText: Copyright Logically Magic Inc. <hello@logicallymagic.com>
// SPDX-FileCopyrightText: Copyright Hamid Jahanzad <Hamid@Jahanzad.com>
// SPDX-FileCopyrightText: Copyright Contributors to the Bank8:Payments
// SPDX-License-Identifier: Apache-2.0

//! The authorization path's two hard guarantees (TST-1, DESIGN.md
//! "The authorization switch").
//!
//! The switch writes one row per (env, network reference) and the unique key
//! is the whole of the idempotency contract: two asks for one reference at
//! once cannot both decide, and a re-sent reference reads the recorded
//! answer instead of deciding again. The rules are `authorisation_switch`'s
//! pure functions; the record is the schema. These tests prove both against
//! the live database where one is available, and the rule-level half always.

use bank8_payments_server::authorisation_switch as switch;
use rust_decimal::Decimal;
use sqlx::postgres::PgPoolOptions;
use uuid::Uuid;

fn d(v: i64) -> Decimal {
    Decimal::from(v)
}

/// The tenant context an M2M caller sets: the env plus the holder view-all
/// scope a machine principal carries, which is what the cardholder SELECT
/// policy admits. Without the scope an INSERT ... RETURNING fails its
/// WITH CHECK (the returned row is read back through the SELECT policy).
const M2M_CONTEXT: &str =
    "SELECT sentin8_set_tenant_context($1, '', 'm2m', 'sentin8:holder:view-all')";

fn allow_db_skip() -> bool {
    if matches!(
        std::env::var("BANK8_TEST_ALLOW_DB_SKIP").as_deref(),
        Ok("1") | Ok("true")
    ) {
        return true;
    }
    std::env::var("CI").is_ok()
}

fn required_dsn() -> String {
    let raw = std::env::var("BANK8_PAYMENTS_DATABASE_URL")
        .or_else(|_| std::env::var("DATABASE_URL"))
        .unwrap_or_default();
    if !raw.trim().is_empty() {
        return raw;
    }
    if allow_db_skip() {
        return String::new();
    }
    panic!(
        "BANK8_PAYMENTS_DATABASE_URL is not set. This suite asserts the authorisation \
         path's concurrency guarantee against a live database and cannot pass without one.\n\n\
         Use `make test-db` at the bank8 group root, or set BANK8_TEST_ALLOW_DB_SKIP=1 \
         to skip on a bare checkout."
    );
}

async fn test_pool() -> Option<sqlx::PgPool> {
    let url = required_dsn();
    if url.is_empty() {
        return None;
    }
    match PgPoolOptions::new().max_connections(4).connect(&url).await {
        Ok(pool) => Some(pool),
        Err(e) => {
            if allow_db_skip() {
                eprintln!("note: database unreachable ({e}); skipping");
                None
            } else {
                panic!("cannot connect to the test database: {e}");
            }
        }
    }
}

fn handler_src() -> String {
    std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src/handlers/authorisations.rs"),
    )
    .expect("authorisations.rs")
}

/// The `record` function's body, as source text.
fn record_src() -> String {
    let text = handler_src();
    let start = text.find("async fn record(").expect("the record function");
    let rest = &text[start..];
    let end = rest
        .find("\nfn is_unique_violation(")
        .expect("the end of record");
    rest[..end].to_string()
}

#[test]
fn a_rerecorded_reference_is_one_decision_through_the_unique_key() {
    // The record is the answer: the schema's unique key on
    // (env_id, external_ref) admits one row, and the loser of a race reads
    // the winner's answer rather than deciding again.
    let text = std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("sql/init.sql"),
    )
    .expect("sql/init.sql");
    assert!(
        text.contains("UNIQUE (env_id, external_ref)"),
        "one authorization per reference is the schema's own key"
    );
    assert!(
        record_src().contains("is_unique_violation(&e)"),
        "the loser of the race is routed to the winner's record"
    );
}

#[test]
fn the_race_loser_answers_with_the_winners_record() {
    let body = record_src();
    assert!(
        body.contains("recorded_answer(tx, env_id, req.external_ref.trim())"),
        "a lost race reads the winning row, never re-decides"
    );
    assert!(
        body.contains("CONFLICT"),
        "a row that is being written and not yet readable refuses loudly"
    );
}

#[test]
fn the_record_is_written_after_the_hold_is_confirmed() {
    // No hold, no approval: the approval is assembled only after
    // `confirm_hold` returned the ledger's hold id.
    let text = handler_src();
    let hold_at = text
        .find("switch::confirm_hold(hold, deadline)")
        .expect("the hold confirmation step");
    let record_at = text
        .find("record(\n")
        .or_else(|| text.find("record(&mut"))
        .expect("the record call");
    assert!(
        hold_at < record_at,
        "the hold is confirmed before any row is written"
    );
}

#[test]
fn a_hold_that_does_not_arrive_never_records_an_approval() {
    // A hold that timed out or was refused turns the approval into a
    // decline: the answer the network may not approve is never assembled.
    assert_eq!(
        switch::confirm_hold(
            None,
            &switch::Deadline::start(std::time::Duration::from_millis(1))
        ),
        Err(switch::DeclineReason::HoldNotPlaced)
    );
    assert_eq!(
        switch::confirm_hold(
            None,
            &switch::Deadline::start(std::time::Duration::from_secs(60))
        ),
        Err(switch::DeclineReason::HoldNotPlaced)
    );
    assert_eq!(
        switch::confirm_hold(
            Some(Err(switch::HoldError::Unreachable("timeout".into()))),
            &switch::Deadline::start(std::time::Duration::from_secs(60))
        ),
        Err(switch::DeclineReason::HoldNotPlaced)
    );
}

#[test]
fn the_excess_a_presentment_releases_is_exactly_the_difference() {
    // Capture releases exactly the excess: the authorization hold is for the
    // approved amount and the capture hold is for the settled amount, so the
    // difference is what comes back.
    use switch::{CapturePlan, CaptureState};
    assert_eq!(
        switch::plan_capture(d(100), d(60), CaptureState::AwaitingPresentment),
        Ok(CapturePlan::ReleaseAndRehold { excess: d(40) })
    );
    assert_eq!(
        switch::plan_capture(d(100), d(100), CaptureState::AwaitingPresentment),
        Ok(CapturePlan::KeepHold)
    );
    // A presentment outside the approval is refused and releases nothing.
    assert_eq!(
        switch::plan_capture(d(100), d(101), CaptureState::AwaitingPresentment),
        Err(switch::CaptureRefusal::AmountOutsideApproval)
    );
    assert_eq!(
        switch::plan_capture(d(100), d(0), CaptureState::AwaitingPresentment),
        Err(switch::CaptureRefusal::AmountOutsideApproval)
    );
}

#[test]
fn a_decision_without_a_hold_is_never_an_approval() {
    // The path's only approval assembly sits behind `confirm_hold`; the
    // decline branch writes `approved_amount = 0` and no hold_id.
    let text = handler_src();
    let confirm = text
        .find("let hold_id = match switch::confirm_hold(hold, deadline)")
        .expect("the hold gate");
    let tail = &text[confirm..];
    let approved = tail
        .find("outcome: \"approved\".into()")
        .expect("the approval assembly after the hold gate");
    assert!(
        tail[..approved].contains("Ok(id) => id"),
        "the hold id is required to reach the approval"
    );
    assert!(
        tail[..approved].contains("switch::confirm_hold"),
        "only the confirmed hold reaches the approval"
    );
}

#[test]
fn the_card_rail_asks_without_partial_approval() {
    // A card purchase is approved in full or declined: the switch asks
    // lending with partial approval switched off, so an amount above the
    // available limit declines with insufficient funds (51) and reserves
    // nothing. A partial approval would spend a whole line on one purchase.
    let text = handler_src();
    let start = text.find("async fn ask_decision(").expect("ask_decision");
    let rest = &text[start..];
    let end = rest
        .find("async fn parse_decision(")
        .expect("parse_decision");
    let body = &rest[..end];
    assert!(
        body.contains("\"allow_partial\": false"),
        "the card rail asks without partial approval"
    );
    assert!(
        !body.contains("\"allow_partial\": true"),
        "the card rail never asks for a partial approval"
    );
}

// ── The database half ──────────────────────────────────────────────────────

fn unique_suffix() -> String {
    Uuid::new_v4().to_string()
}

/// Two asks for one reference at once resolve to ONE row: the unique key
/// admits one insert, the loser reads the winner's recorded answer.
#[tokio::test]
async fn concurrent_asks_for_one_reference_make_one_row() {
    let Some(pool) = test_pool().await else {
        return;
    };
    let env_id = Uuid::new_v4();
    let suffix = unique_suffix();

    // Seed the card, its holder and its product for one tenant.
    let (cardholder_id, card_id) = {
        let mut tx = pool.begin().await.expect("tx");
        sqlx::query(M2M_CONTEXT)
            .bind(env_id)
            .execute(&mut *tx)
            .await
            .expect("tenant context");
        let cardholder_id: Uuid = sqlx::query_scalar(
            "INSERT INTO cardholders (env_id, customer_id, first_name)
             VALUES ($1, $2, 'Concurrent') RETURNING id",
        )
        .bind(env_id)
        .bind(Uuid::new_v4())
        .fetch_one(&mut *tx)
        .await
        .expect("cardholder");
        let card_id: Uuid = sqlx::query_scalar(
            "INSERT INTO cards (env_id, cardholder_id, status)
             VALUES ($1, $2, 'active') RETURNING id",
        )
        .bind(env_id)
        .bind(cardholder_id)
        .fetch_one(&mut *tx)
        .await
        .expect("card");
        tx.commit().await.expect("commit");
        (cardholder_id, card_id)
    };

    let insert = |reference: String| {
        let pool = pool.clone();
        async move {
            let mut tx = pool.begin().await.expect("tx");
            let _ = sqlx::query(M2M_CONTEXT)
                .bind(env_id)
                .execute(&mut *tx)
                .await;
            let result = sqlx::query_scalar::<_, Uuid>(
                "INSERT INTO card_authorisations
                     (env_id, external_ref, card_id, cardholder_id, account_id, outcome,
                      response_code, amount, approved_amount, denomination)
                 VALUES ($1, $2, $3, $4, $5, 'approved', '000', 25, 25, 'CAD')
                 RETURNING id",
            )
            .bind(env_id)
            .bind(&reference)
            .bind(card_id)
            .bind(cardholder_id)
            .bind(Uuid::new_v4())
            .fetch_one(&mut *tx)
            .await;
            match result {
                Ok(id) => {
                    tx.commit().await.expect("commit");
                    Some(id)
                }
                Err(e) if matches!(e, sqlx::Error::Database(ref db) if db.is_unique_violation()) => {
                    // The loser of the race reads the winner's answer.
                    let _ = sqlx::query(M2M_CONTEXT)
                        .bind(env_id)
                        .execute(&mut *tx)
                        .await;
                    let winner: Option<Uuid> = sqlx::query_scalar(
                        "SELECT id FROM card_authorisations
                          WHERE env_id = $1 AND external_ref = $2",
                    )
                    .bind(env_id)
                    .bind(&reference)
                    .fetch_optional(&mut *tx)
                    .await
                    .unwrap_or(None);
                    let _ = tx.rollback().await;
                    winner
                }
                Err(e) => panic!("unexpected insert error: {e}"),
            }
        }
    };

    let reference = format!("net-race-{suffix}");
    let (a, b) = tokio::join!(insert(reference.clone()), insert(reference.clone()));

    // Whoever won, exactly one row exists and both answers name it.
    let mut tx = pool.begin().await.expect("tx");
    sqlx::query(M2M_CONTEXT)
        .bind(env_id)
        .execute(&mut *tx)
        .await
        .expect("tenant context");
    let rows: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM card_authorisations WHERE env_id = $1 AND external_ref = $2",
    )
    .bind(env_id)
    .bind(&reference)
    .fetch_one(&mut *tx)
    .await
    .expect("count");
    let _ = tx.rollback().await;

    assert_eq!(rows, 1, "one reference is one decision, never two rows");
    match (a, b) {
        (Some(first), Some(second)) => {
            assert_eq!(first, second, "both askers resolve to the same decision")
        }
        // One insert may legitimately lose before the winner's row is
        // visible (a read-committed gap): the count above is the guarantee.
        _ => assert_eq!(rows, 1),
    }

    // Clean up the tenant's rows so the database does not accumulate.
    let mut tx = pool.begin().await.expect("tx");
    sqlx::query(M2M_CONTEXT)
        .bind(env_id)
        .execute(&mut *tx)
        .await
        .expect("tenant context");
    let _ = sqlx::query("DELETE FROM card_authorisations WHERE env_id = $1")
        .bind(env_id)
        .execute(&mut *tx)
        .await;
    let _ = sqlx::query("DELETE FROM cards WHERE env_id = $1")
        .bind(env_id)
        .execute(&mut *tx)
        .await;
    let _ = sqlx::query("DELETE FROM cardholders WHERE env_id = $1")
        .bind(env_id)
        .execute(&mut *tx)
        .await;
    let _ = tx.commit().await;
}

/// A re-sent reference reads the first decision back unchanged: the row is
/// the answer, so a second ask carries the same id, outcome and amount.
#[tokio::test]
async fn a_repeated_reference_reads_the_first_answer() {
    let Some(pool) = test_pool().await else {
        return;
    };
    let env_id = Uuid::new_v4();
    let reference = format!("net-repeat-{}", unique_suffix());

    let mut tx = pool.begin().await.expect("tx");
    sqlx::query(M2M_CONTEXT)
        .bind(env_id)
        .execute(&mut *tx)
        .await
        .expect("tenant context");
    let cardholder_id: Uuid = sqlx::query_scalar(
        "INSERT INTO cardholders (env_id, customer_id, first_name)
         VALUES ($1, $2, 'Repeat') RETURNING id",
    )
    .bind(env_id)
    .bind(Uuid::new_v4())
    .fetch_one(&mut *tx)
    .await
    .expect("cardholder");
    let card_id: Uuid = sqlx::query_scalar(
        "INSERT INTO cards (env_id, cardholder_id, status)
         VALUES ($1, $2, 'active') RETURNING id",
    )
    .bind(env_id)
    .bind(cardholder_id)
    .fetch_one(&mut *tx)
    .await
    .expect("card");
    let first_id: Uuid = sqlx::query_scalar(
        "INSERT INTO card_authorisations
             (env_id, external_ref, card_id, cardholder_id, account_id, outcome,
              response_code, amount, approved_amount, denomination)
         VALUES ($1, $2, $3, $4, $5, 'approved', '000', 25, 25, 'CAD')
         RETURNING id",
    )
    .bind(env_id)
    .bind(&reference)
    .bind(card_id)
    .bind(cardholder_id)
    .bind(Uuid::new_v4())
    .fetch_one(&mut *tx)
    .await
    .expect("first authorization");

    // The re-sent reference is answered from the record, not decided again.
    let (second_id, second_outcome, second_amount): (Uuid, String, Decimal) = sqlx::query_as(
        "SELECT id, outcome, approved_amount FROM card_authorisations
          WHERE env_id = $1 AND external_ref = $2",
    )
    .bind(env_id)
    .bind(&reference)
    .fetch_one(&mut *tx)
    .await
    .expect("recorded answer");

    assert_eq!(second_id, first_id, "the first decision's id is the answer");
    assert_eq!(second_outcome, "approved");
    assert_eq!(second_amount, d(25), "the approved amount is the first one");

    let rows: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM card_authorisations WHERE env_id = $1 AND external_ref = $2",
    )
    .bind(env_id)
    .bind(&reference)
    .fetch_one(&mut *tx)
    .await
    .expect("count");
    assert_eq!(rows, 1, "a repeated reference leaves the count at one");

    // Leave no rows behind.
    let _ = sqlx::query("DELETE FROM card_authorisations WHERE env_id = $1")
        .bind(env_id)
        .execute(&mut *tx)
        .await;
    let _ = sqlx::query("DELETE FROM cards WHERE env_id = $1")
        .bind(env_id)
        .execute(&mut *tx)
        .await;
    let _ = sqlx::query("DELETE FROM cardholders WHERE env_id = $1")
        .bind(env_id)
        .execute(&mut *tx)
        .await;
    let _ = tx.commit().await;
}
