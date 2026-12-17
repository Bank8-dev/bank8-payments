// SPDX-FileCopyrightText: Copyright Logically Magic Inc. <hello@logicallymagic.com>
// SPDX-FileCopyrightText: Copyright Hamid Jahanzad <Hamid@Jahanzad.com>
// SPDX-FileCopyrightText: Copyright Contributors to the Bank8:Payments
// SPDX-License-Identifier: Apache-2.0

//! Reconciliation of unsynced holds and owed draws (DESIGN.md
//! "Reconciliation").
//!
//! The sweep is a database pass plus two HTTP calls to the credit engine,
//! so these tests pin the properties by reading the source of the sweep and
//! its wiring: the sweep is bounded, it selects by state, it completes each
//! item only through the engine's idempotent endpoints, and it runs on the
//! same schedule as presentment expiry. An edit that moves money by another
//! path, or drops the schedule wiring, fails a test.

fn handler_src() -> String {
    std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src/handlers/authorisations.rs"),
    )
    .expect("authorisations.rs")
}

/// The `reconcile_unsynced` function's body, as source text.
fn reconcile_src() -> String {
    let text = handler_src();
    let start = text
        .find("async fn reconcile_unsynced(")
        .expect("the reconcile_unsynced function");
    let rest = &text[start..];
    let end = rest
        .find("\n/// The schedule types this service's own sweeps answer.")
        .expect("the end of reconcile_unsynced");
    rest[..end].to_string()
}

/// The expiry schedule's dispatch branch, as source text.
fn expiry_dispatch_src() -> String {
    let text = handler_src();
    let start = text
        .find("SWEEP_AUTHORISATION_EXPIRY => {")
        .expect("the expiry schedule branch");
    let rest = &text[start..];
    let end = rest
        .find("other => {")
        .expect("the end of the expiry branch");
    rest[..end].to_string()
}

#[test]
fn the_sweep_runs_on_the_expiry_schedule() {
    // One fire, two passes: the expiry sweep releases what no presentment
    // claimed, then reconciliation completes what the hot path left.
    let branch = expiry_dispatch_src();
    assert!(
        branch.contains("expire_unpresented("),
        "the expiry schedule still runs the expiry sweep"
    );
    assert!(
        branch.contains("reconcile_unsynced("),
        "the expiry schedule runs the reconciliation sweep"
    );
}

#[test]
fn the_sweep_is_bounded() {
    // Both passes select a page, never the whole table: a backlog is
    // drained across fires, not held in memory in one run.
    let body = reconcile_src();
    assert_eq!(
        body.matches("LIMIT 200").count(),
        2,
        "the hold pass and the draw pass are each bounded"
    );
}

#[test]
fn the_sweep_finds_items_by_recorded_state() {
    // An unsynced hold is an approval whose `hold_synced` flag is false;
    // an owed draw is a capture whose `draw_state` is 'owed'. The sweep
    // trusts the state the switch recorded, never a guess.
    let body = reconcile_src();
    assert!(
        body.contains("hold_synced = false"),
        "unsynced holds are found by the recorded flag"
    );
    assert!(
        body.contains("draw_state = 'owed'"),
        "owed draws are found by the recorded state"
    );
    assert!(
        body.contains("AND decision_id IS NOT NULL"),
        "an item without a credit decision has nothing to reconcile"
    );
}

#[test]
fn the_sweep_completes_items_only_through_the_engine() {
    // Reconciliation never moves money itself: the hold is recorded through
    // the engine's hold endpoint and the draw through its capture endpoint.
    // It never posts to the ledger, and never takes the debit path.
    let body = reconcile_src();
    assert!(
        body.contains("sync_hold_to_lending("),
        "the unsynced hold is completed through the engine's hold endpoint"
    );
    assert!(
        body.contains("draw_on_lending("),
        "the owed draw is completed through the engine's capture endpoint"
    );
    assert!(
        !body.contains("post_to_ledger"),
        "reconciliation must not post to the ledger itself"
    );
    assert!(
        !body.contains("/v1/postings"),
        "reconciliation must not call the ledger's posting endpoint"
    );
    assert!(
        !body.contains("post_debit("),
        "reconciliation is not the debit path"
    );
}

#[test]
fn the_sweep_marks_what_it_completed_and_retries_the_rest() {
    // A call that answers marks the item done; a call that fails leaves the
    // state as it was, so the next fire finds it again. The counters tell
    // the Cron the difference.
    let body = reconcile_src();
    assert!(
        body.contains("SET hold_synced = true"),
        "a synced hold is marked synced"
    );
    assert!(
        body.contains("SET draw_state = 'posted'"),
        "a draw the engine made is marked posted"
    );
    assert!(
        body.contains("holds_failed += 1"),
        "a hold that did not sync is counted for the next pass"
    );
    assert!(
        body.contains("draws_failed += 1"),
        "a draw that did not post is counted for the next pass"
    );
    assert!(
        body.contains("draws_posted += 1"),
        "a draw the engine made is counted"
    );
    assert!(
        body.contains("holds_synced += 1"),
        "a hold the engine recorded is counted"
    );
}

#[test]
fn a_hold_the_engine_already_carries_counts_as_synced() {
    // The engine's hold endpoint is idempotent per decision: a re-send for
    // a decision that already carries a hold answers 409, which means the
    // hold is recorded. Only the other conflict ("it reserved nothing")
    // stays owed.
    let text = handler_src();
    let start = text
        .find("async fn sync_hold_to_lending(")
        .expect("sync_hold_to_lending");
    let rest = &text[start..];
    let end = rest
        .find("/// How long the hold sync may take")
        .expect("the end of sync_hold_to_lending");
    let body = &rest[..end];
    assert!(
        body.contains("already carries a hold"),
        "a 409 that says the hold is recorded counts as synced"
    );
    assert!(
        body.contains("StatusCode::CONFLICT"),
        "the conflict branch is checked"
    );
}

#[test]
fn the_schema_carries_the_state_the_sweep_reads() {
    let text = std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("sql/init.sql"),
    )
    .expect("sql/init.sql");
    for column in ["hold_synced", "draw_state", "draw_posting_id"] {
        assert!(
            text.contains(column),
            "the card_authorisations schema carries `{column}`"
        );
    }
    assert!(
        text.contains("draw_state IN ('none', 'owed', 'posted')"),
        "the draw state has the three recorded values"
    );
    assert!(
        text.contains("ADD COLUMN IF NOT EXISTS hold_synced"),
        "the schema re-applies on an existing database"
    );
}
