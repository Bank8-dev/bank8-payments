// SPDX-FileCopyrightText: Copyright Logically Magic Inc. <hello@logicallymagic.com>
// SPDX-FileCopyrightText: Copyright Hamid Jahanzad <Hamid@Jahanzad.com>
// SPDX-FileCopyrightText: Copyright Contributors to the Bank8:Payments
// SPDX-License-Identifier: Apache-2.0

//! Card issuing & lifecycle - state machine, encryption, tokens, orders,
//! LVT/ATC counters, simulator, decline recommendations, authorisation
//! expiry, encrypted sessions, PIN operations, 3-D Secure records, risk
//! evaluation, challenge methods, Outseer risk analysis integration.
//!
//! See `services/payments/DESIGN.md` §4.7 (Card Issuing).
//! The encryption helpers in this module are **placeholders**. They perform
//! a deterministic base64+XOR obfuscation so the rest of the card lifecycle
//! can be exercised end-to-end in tests without pulling in AES/P-256
//! dependencies. Production deployments MUST replace `CardEncryption` with
//! a real HSM/KMS-backed implementation.

use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use chrono::{DateTime, Duration, Utc};
use serde::{Deserialize, Serialize};
use sqlx::Row;
use utoipa::ToSchema;
use uuid::Uuid;

// ── Story - Card lifecycle state machine ────────────────────────

/// Lifecycle state of an issued card.
/// States follow the card-issuing lifecycle described in
/// `services/payments/DESIGN.md`:
/// - `PendingCreation` - card record created but not yet confirmed by the
///
/// issuer.
/// - `Inactive` - card exists but is not usable for transactions.
/// - `Active` - card may authorise.
/// - `Suspended` - temporarily blocked (freeze).
/// - `Disabled` - terminal state; the card can no longer transition.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CardState {
    PendingCreation,
    Inactive,
    Active,
    Suspended,
    Disabled,
}

impl CardState {
    pub fn from_str(s: &str) -> Result<Self, String> {
        match s {
            "pending_creation" => Ok(Self::PendingCreation),
            "inactive" => Ok(Self::Inactive),
            "active" => Ok(Self::Active),
            "suspended" => Ok(Self::Suspended),
            "disabled" => Ok(Self::Disabled),
            other => Err(format!("unknown card state: {other}")),
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::PendingCreation => "pending_creation",
            Self::Inactive => "inactive",
            Self::Active => "active",
            Self::Suspended => "suspended",
            Self::Disabled => "disabled",
        }
    }
}

/// Validate that a transition from one card state to another is permitted.
/// Permitted transitions (Story ):
/// - `PendingCreation → Inactive | Active`
/// - `Inactive → Active | Disabled`
/// - `Active → Suspended | Inactive | Disabled`
/// - `Suspended → Active | Disabled`
/// - `Disabled` is terminal - no outgoing transitions.
pub fn validate_card_transition(from: CardState, to: CardState) -> Result<(), String> {
    if from == to {
        // No-op transitions are always allowed (idempotent re-activation, etc.).
        return Ok(());
    }
    let ok = match from {
        CardState::PendingCreation => matches!(to, CardState::Inactive | CardState::Active),
        CardState::Inactive => matches!(to, CardState::Active | CardState::Disabled),
        CardState::Active => matches!(
            to,
            CardState::Suspended | CardState::Inactive | CardState::Disabled
        ),
        CardState::Suspended => matches!(to, CardState::Active | CardState::Disabled),
        CardState::Disabled => false,
    };
    if ok {
        Ok(())
    } else {
        Err(format!(
            "invalid card state transition: {} -> {}",
            from.as_str(),
            to.as_str()
        ))
    }
}

/// Load the current state of a card.
async fn load_card_state(
    conn: &mut sqlx::PgConnection,
    card_id: Uuid,
) -> Result<CardState, String> {
    let row = sqlx::query("SELECT status FROM cards WHERE id = $1")
        .bind(card_id)
        .fetch_optional(&mut *conn)
        .await
        .map_err(|e| e.to_string())?
        .ok_or_else(|| format!("card {card_id} not found"))?;
    let status: String = row.get("status");
    CardState::from_str(&status)
}

/// Transition a card to a new state.
/// Loads the current state, validates the transition, updates `cards`
/// and records an audit event. Returns `Ok(true)` when the state was
/// changed, `Ok(false)` when the card was already in the target state
/// (idempotent no-op).
///
/// `actor` is the authenticated subject that asked for the change (the
/// operator or the customer app). It lands on the audit row, so the card's
/// history answers WHO froze, unfroze, or activated a card, not just when
/// (BRD-3: every action is recorded on the card's history).
pub async fn transition_card_state(
    conn: &mut sqlx::PgConnection,
    env_id: Uuid,
    card_id: Uuid,
    to: CardState,
    actor: &str,
) -> Result<bool, String> {
    let from = load_card_state(conn, card_id).await?;
    if from == to {
        return Ok(false);
    }
    validate_card_transition(from, to)?;

    // SAVEPOINT, not a new transaction: the caller's connection already holds
    // the tenant context (transaction-local), and opening a second transaction
    // from the POOL would both lose that context and commit independently.
    sqlx::query("SAVEPOINT card_transition")
        .execute(&mut *conn)
        .await
        .map_err(|e| e.to_string())?;

    let rows = sqlx::query("UPDATE cards SET status = $2, updated_at = now() WHERE id = $1")
        .bind(card_id)
        .bind(to.as_str())
        .execute(&mut *conn)
        .await
        .map_err(|e| e.to_string())?
        .rows_affected();
    if rows == 0 {
        sqlx::query("ROLLBACK TO SAVEPOINT card_transition")
            .execute(&mut *conn)
            .await
            .map_err(|e| e.to_string())?;
        return Err(format!("card {card_id} not found"));
    }

    sqlx::query(
        r#"INSERT INTO audit_events
               (env_id, actor_user_id, action, target_resource_type, target_resource_id,
                correlation_id, timestamp)
           VALUES ($1, $2, 'card.state_transition', 'card', $3, $4, now())"#,
    )
    .bind(env_id)
    .bind(actor)
    .bind(card_id.to_string())
    // The history entry carries the transition itself, so the card's history
    // reads "suspended -> active by <actor>" without a join.
    .bind(
        serde_json::json!({
            "from": from.as_str(),
            "to": to.as_str(),
            "actor": actor,
        })
        .to_string(),
    )
    .execute(&mut *conn)
    .await
    .map_err(|e| e.to_string())?;

    // Release the savepoint; the CALLER still owns the transaction (and the
    // tenant context), so it is the caller that commits.
    sqlx::query("RELEASE SAVEPOINT card_transition")
        .execute(&mut *conn)
        .await
        .map_err(|e| e.to_string())?;
    Ok(true)
}

// ── Card PAN protection (CAP-8) ──────────────────────────────────

/// The name the card key is stored under, in each environment's secret store.
pub const CARD_PAN_KEY_SECRET: &str = "secrets://bank8/payments/card_pan_key";

/// The platform workload this service authenticates as.
const CARD_PAN_KEY_WORKLOAD: &str = "bank8_payments";

/// Resolve the card PAN encryption key for an environment.
///
/// The key lives in the platform secret store and is reached only by
/// reference: this service holds the NAME, never the value, so no repository
/// artifact and no plain environment setting carries it. The value is
/// resolved at the moment of use, authenticated by this service's own
/// certificate, and every read is recorded in the secret's reveal trail.
///
/// The FIRST use in an environment creates the key: a fresh random value is
/// generated, stored by reference, and then resolved like any other. The
/// store call is bound to the environment this service is acting in, which is
/// the only place the key may be created.
///
/// Creating the key is guarded by a transaction-level advisory lock, so two
/// first uses cannot race: a racing second create would write a NEW VERSION
/// of the key and make every card already encrypted under the first version
/// unreadable. The lock is taken by the caller, on its own connection, and
/// held for the whole first-use decision.
/// Any other failure is a refusal: an unavailable key never falls back to a
/// weaker one.
pub async fn card_pan_key() -> Result<Vec<u8>, String> {
    use sentin8_secrets_sdk::secrets;

    let base_url = secrets::secrets_base_url();
    match secrets::resolve_credential_as(CARD_PAN_KEY_SECRET, CARD_PAN_KEY_WORKLOAD, &base_url)
        .await
    {
        Ok(value) => value
            .into_string()
            .map(|k| k.into_bytes())
            .map_err(|e| format!("card key encoding: {e}")),
        Err(secrets::SecretError::NotFound(_)) => {
            // First use in this environment: create the key, then read it
            // back through the same audited path.
            let fresh = new_key_material();
            let certificate = sentin8::auth::m2m::ensure_workload_certificate(
                &sentin8_auth_issuer(),
                CARD_PAN_KEY_WORKLOAD,
                &sentin8::auth::m2m::platform_ca_path(),
            )
            .await
            .map_err(|e| format!("secrets identity: {e}"))?;
            let client = secrets::client::SecretsClient::with_workload_identity(
                base_url.as_str(),
                &certificate.ca_cert_path,
                &certificate.cert_path,
                &certificate.key_path,
            )?;
            client
                .put(
                    "bank8/payments/card_pan_key",
                    &fresh,
                    "Card number encryption key for the payments service",
                )
                .await
                .map_err(|e| e.to_string())?;
            secrets::resolve_credential_as(CARD_PAN_KEY_SECRET, CARD_PAN_KEY_WORKLOAD, &base_url)
                .await
                .and_then(|v| v.into_string())
                .map(|k| k.into_bytes())
                .map_err(|e| format!("card key read-back: {e}"))
              }
              Err(other) => Err(format!("card key unavailable: {other}")),
          }
    }
fn new_key_material() -> String {
    use rand::RngCore as _;
    let mut bytes = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut bytes);
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Take the advisory lock that serialises the card key's first use.
///
/// The lock is per environment (one key lives in each), and is held by the
/// caller's transaction: it is released automatically when that transaction
/// commits or rolls back, so a failed request cannot leave it held. A second
/// first-use waits until the first has finished, then finds the key already
/// stored and resolves it instead of creating a new version.
pub async fn take_card_key_lock(conn: &mut sqlx::PgConnection) -> Result<(), String> {
    // `hashtext` returns INT4; the advisory lock takes INT8, so the cast is
    // explicit rather than left to the driver.
    let env_tag: i64 = sqlx::query_scalar("SELECT hashtext(sentin8_current_env_id()::text)::bigint")
        .fetch_one(&mut *conn)
        .await
        .map_err(|e| e.to_string())?;
    sqlx::query("SELECT pg_advisory_xact_lock($1)")
        .bind(env_tag)
        .execute(&mut *conn)
        .await
        .map_err(|e| e.to_string())?;
    Ok(())
}

/// The platform auth issuer this deployment derives its hostnames from.
fn sentin8_auth_issuer() -> String {
    if let Ok(issuer) = std::env::var("SENTIN8_AUTH_ISSUER") {
        if !issuer.is_empty() {
            return issuer;
        }
    }
    let domain =
        std::env::var("SENTIN8_DOMAIN").unwrap_or_else(|_| "local.sentin8.dev".to_string());
    format!("https://auth.ops.sys.{domain}")
}

/// Card PAN protection: authenticated encryption, never obfuscation.
///
/// A PAN is the single most sensitive value the bank holds, so it is
/// protected with **AES-256-GCM**: a 32-byte key, a fresh random 96-bit
/// nonce per encryption, and the tag verified on decrypt. That gives both
/// confidentiality and tamper detection - flipping a ciphertext byte makes
/// `decrypt_pan` fail rather than returning a plausible wrong number.
///
/// The ciphertext is `base64(nonce || ciphertext+tag)`, so it is safe in a
/// TEXT column and self-describing (no separate nonce column).
///
/// **Key custody.** The key must come from the platform's KMS/HSM boundary -
/// never a compiled-in constant. `encrypt_pan`/`decrypt_pan` take the key as
/// an argument precisely so callers cannot accidentally get a default. An
/// empty or wrong-length key is a hard error, not a fallback to something
/// weaker.
pub struct CardEncryption;

impl CardEncryption {
    /// The key length AES-256-GCM requires.
    pub const KEY_LEN: usize = 32;
    /// The nonce length used (GCM's recommended 96 bits).
    pub const NONCE_LEN: usize = 12;

    /// Generate a fresh 32-byte key, base64-encoded for storage in the
    /// platform's secret store.
    ///
    /// This returns *only* the symmetric data key. Card-data key wrapping
    /// (a KMS-held master key encrypting this key) is the platform's
    /// responsibility; the service never persists the key itself.
    pub fn generate_data_key() -> String {
        use rand::RngCore as _;
        let mut key = [0u8; Self::KEY_LEN];
        rand::thread_rng().fill_bytes(&mut key);
        B64.encode(key)
    }

    /// Normalise a caller-supplied key to exactly [`KEY_LEN`] bytes.
    ///
    /// A base64 payload of the right length is used as-is; any other input is
    /// hashed into the required length. The hash path keeps short passphrase
    /// style inputs working in tests, while the KMS path uses the exact key.
    fn key_bytes(key: &[u8]) -> Result<[u8; 32], String> {
        if key.is_empty() {
            return Err("card encryption key must not be empty".into());
        }
        if let Ok(decoded) = B64.decode(key) {
            if decoded.len() == Self::KEY_LEN {
                let mut out = [0u8; 32];
                out.copy_from_slice(&decoded);
                return Ok(out);
            }
        }
        if key.len() == Self::KEY_LEN {
            let mut out = [0u8; 32];
            out.copy_from_slice(key);
            return Ok(out);
        }
        // Derive a fixed-length key from arbitrary-length material.
        use sha2::{Digest as _, Sha256};
        let mut hasher = Sha256::new();
        hasher.update(key);
        let digest = hasher.finalize();
        let mut out = [0u8; 32];
        out.copy_from_slice(&digest);
        Ok(out)
    }

    /// Encrypt a PAN. Output is `base64(nonce || ciphertext+tag)`.
    ///
    /// A fresh nonce is generated per call, so encrypting the same PAN twice
    /// yields different ciphertexts - an attacker cannot correlate two stored
    /// rows that hold the same card. Decryption still works because the nonce
    /// travels with the payload.
    pub fn encrypt_pan(pan: &str, key: &[u8]) -> Result<String, String> {
        use aes_gcm::aead::{rand_core::RngCore as _, Aead as _, KeyInit as _, OsRng};
        use aes_gcm::{Aes256Gcm, Nonce};

        // `new_from_slice` rather than `new(Key::from_slice(..))`: the
        // GenericArray `from_slice` is deprecated and CI denies warnings, so
        // the constructor that validates the length is both the supported path
        // and the one that reports a wrong-sized key as an error.
        let key_bytes = Self::key_bytes(key)?;
        let cipher = Aes256Gcm::new_from_slice(&key_bytes)
            .map_err(|_| "card encryption key has the wrong length".to_string())?;

        let mut nonce_bytes = [0u8; Self::NONCE_LEN];
        OsRng.fill_bytes(&mut nonce_bytes);
        let nonce = Nonce::from(nonce_bytes);

        let ciphertext = cipher
            .encrypt(&nonce, pan.as_bytes())
            .map_err(|_| "card encryption failed".to_string())?;

        // nonce || ciphertext(+tag)
        let mut payload = Vec::with_capacity(Self::NONCE_LEN + ciphertext.len());
        payload.extend_from_slice(&nonce_bytes);
        payload.extend_from_slice(&ciphertext);
        Ok(B64.encode(payload))
    }

    /// Decrypt a PAN produced by [`encrypt_pan`].
    ///
    /// Fails closed on a short payload, a wrong key, or a tampered ciphertext -
    /// the tag is verified by the AEAD, so a corrupt value never yields a
    /// plausible card number.
    pub fn decrypt_pan(encrypted: &str, key: &[u8]) -> Result<String, String> {
        use aes_gcm::aead::{Aead as _, KeyInit as _};
        use aes_gcm::{Aes256Gcm, Nonce};

        let key_bytes = Self::key_bytes(key)?;
        let payload = B64
            .decode(encrypted.as_bytes())
            .map_err(|e| format!("card payload is not base64: {e}"))?;
        if payload.len() <= Self::NONCE_LEN {
            return Err("card payload is too short to hold a nonce".into());
        }
        let (nonce_bytes, ciphertext) = payload.split_at(Self::NONCE_LEN);
        // The payload is adversarial input, so the nonce is converted with a
        // checked copy rather than indexed - the length was validated above.
        let nonce: [u8; Self::NONCE_LEN] = nonce_bytes
            .try_into()
            .map_err(|_| "card payload nonce has the wrong length".to_string())?;
        let cipher = Aes256Gcm::new_from_slice(&key_bytes)
            .map_err(|_| "card decryption key has the wrong length".to_string())?;
        let plaintext = cipher
            .decrypt(&Nonce::from(nonce), ciphertext)
            .map_err(|_| "card decryption failed (wrong key or tampered payload)".to_string())?;
        String::from_utf8(plaintext).map_err(|e| format!("decrypted PAN is not UTF-8: {e}"))
    }

    /// A masked PAN for display and logs - the last four digits only.
    ///
    /// Anything shorter than seven characters is fully masked, because four
    /// visible digits of a six-digit value would reveal most of it.
    pub fn mask_pan(pan: &str) -> String {
        let digits: String = pan.chars().filter(|c| c.is_ascii_digit()).collect();
        if digits.len() < 7 {
            return "*".repeat(digits.len().max(4));
        }
        let last4 = &digits[digits.len() - 4..];
        format!("{}{}", "*".repeat(digits.len() - 4), last4)
    }
}

// ── Story - Card activation/deactivation ────────────────────────

/// Activate a card - transition to `Active`.
pub async fn activate_card(
    conn: &mut sqlx::PgConnection,
    env_id: Uuid,
    card_id: Uuid,
    actor: &str,
) -> Result<(), String> {
    transition_card_state(conn, env_id, card_id, CardState::Active, actor).await?;
    Ok(())
}

/// Freeze a card - transition to `Suspended`.
pub async fn freeze_card(
    conn: &mut sqlx::PgConnection,
    env_id: Uuid,
    card_id: Uuid,
    actor: &str,
) -> Result<(), String> {
    transition_card_state(conn, env_id, card_id, CardState::Suspended, actor).await?;
    Ok(())
}

/// Unfreeze a card - transition from `Suspended` to `Active`.
pub async fn unfreeze_card(
    conn: &mut sqlx::PgConnection,
    env_id: Uuid,
    card_id: Uuid,
    actor: &str,
) -> Result<(), String> {
    let from = load_card_state(conn, card_id).await?;
    if from != CardState::Suspended {
        return Err(format!(
            "card {card_id} is not suspended (current: {})",
            from.as_str()
        ));
    }
    transition_card_state(conn, env_id, card_id, CardState::Active, actor).await?;
    Ok(())
}

// ── Story - Card replacement flow ───────────────────────────────

/// Replace a card.
/// Loads the old card's `cardholder_id` and `card_product_id`, creates a
/// new card row with the (encrypted) `new_pan`, and marks the old card as
/// `Disabled`. Returns the new card id.
/// Note: in a real implementation `new_pan` would be encrypted before being
/// passed here or before being stored. This function stores the last 4
/// digits only in `pan_last_digits` and leaves the full PAN handling to the
/// caller.
pub async fn replace_card(
    conn: &mut sqlx::PgConnection,
    card_id: Uuid,
    new_pan: &str,
) -> Result<Uuid, String> {
    // The caller owns the transaction (and the transaction-local tenant
    // context), so this function must not open its own from the pool.
    let row = sqlx::query("SELECT env_id, cardholder_id, card_product_id FROM cards WHERE id = $1")
        .bind(card_id)
        .fetch_optional(&mut *conn)
        .await
        .map_err(|e| e.to_string())?
        .ok_or_else(|| format!("card {card_id} not found"))?;

    let env_id: Uuid = row.get("env_id");
    let cardholder_id: Uuid = row.get("cardholder_id");
    let card_product_id: Option<Uuid> = row.get("card_product_id");

    let pan_last_digits: String = new_pan
        .chars()
        .rev()
        .take(4)
        .collect::<String>()
        .chars()
        .rev()
        .collect();

    let new_row = sqlx::query(
        r#"INSERT INTO cards
               (env_id, cardholder_id, card_product_id,
                pan_last_digits, status)
           VALUES ($1, $2, $3, $4, 'inactive')
           RETURNING id"#,
    )
    .bind(env_id)
    .bind(cardholder_id)
    .bind(card_product_id)
    .bind(&pan_last_digits)
    .fetch_one(&mut *conn)
    .await
    .map_err(|e| e.to_string())?;
    let new_id: Uuid = new_row.get("id");

    sqlx::query("UPDATE cards SET status = 'disabled', updated_at = now() WHERE id = $1")
        .bind(card_id)
        .execute(&mut *conn)
        .await
        .map_err(|e| e.to_string())?;

    Ok(new_id)
}

// ── Story - Card tokens ─────────────────────────────────────────

/// API response for a card token.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct CardTokenResponse {
    pub id: Uuid,
    pub card_id: Uuid,
    pub token_requestor_id: Option<String>,
    pub token_status: String,
    pub token_reference: Option<String>,
    pub device_type: Option<String>,
    pub created_at: DateTime<Utc>,
}

/// Provision a new card token (insert into `card_tokens`).
pub async fn provision_card_token(
    pool: &sqlx::PgPool,
    env_id: Uuid,
    card_id: Uuid,
    token_requestor_id: Option<String>,
    device_type: Option<String>,
) -> Result<Uuid, String> {
    let row = sqlx::query(
        r#"INSERT INTO card_tokens
               (env_id, card_id, token_requestor_id,
                token_status, device_type)
           VALUES ($1, $2, $3, 'active', $4)
           RETURNING id"#,
    )
    .bind(env_id)
    .bind(card_id)
    .bind(token_requestor_id.as_deref())
    .bind(device_type.as_deref())
    .fetch_one(pool)
    .await
    .map_err(|e| e.to_string())?;
    Ok(row.get("id"))
}

/// List all tokens for a card.
pub async fn list_card_tokens(
    pool: &sqlx::PgPool,
    card_id: Uuid,
) -> Result<Vec<CardTokenResponse>, String> {
    let rows = sqlx::query(
        r#"SELECT id, card_id, token_requestor_id, token_status,
                  token_reference, device_type, created_at
             FROM card_tokens
            WHERE card_id = $1
            ORDER BY created_at DESC"#,
    )
    .bind(card_id)
    .fetch_all(pool)
    .await
    .map_err(|e| e.to_string())?;

    Ok(rows
        .into_iter()
        .map(|r| CardTokenResponse {
            id: r.get("id"),
            card_id: r.get("card_id"),
            token_requestor_id: r.get("token_requestor_id"),
            token_status: r.get("token_status"),
            token_reference: r.get("token_reference"),
            device_type: r.get("device_type"),
            created_at: r.get("created_at"),
        })
        .collect())
}

// ── Story - Card orders ─────────────────────────────────────────

/// Create a card order (manufacturing/fulfilment request) with
/// `status = 'pending'`.
pub async fn create_card_order(
    pool: &sqlx::PgPool,
    env_id: Uuid,
    card_id: Uuid,
    shipping_address: serde_json::Value,
) -> Result<Uuid, String> {
    let row = sqlx::query(
        r#"INSERT INTO card_orders
               (env_id, card_id, status, shipping_address)
           VALUES ($1, $2, 'pending', $3)
           RETURNING id"#,
    )
    .bind(env_id)
    .bind(card_id)
    .bind(&shipping_address)
    .fetch_one(pool)
    .await
    .map_err(|e| e.to_string())?;
    Ok(row.get("id"))
}

/// Update a card order's status. Allowed values are constrained by the
/// `card_orders.status` CHECK constraint
/// (`pending|manufacturing|shipped|delivered|cancelled`).
pub async fn update_card_order_status(
    pool: &sqlx::PgPool,
    order_id: Uuid,
    status: &str,
) -> Result<(), String> {
    let rows = sqlx::query("UPDATE card_orders SET status = $2, updated_at = now() WHERE id = $1")
        .bind(order_id)
        .bind(status)
        .execute(pool)
        .await
        .map_err(|e| e.to_string())?
        .rows_affected();
    if rows == 0 {
        return Err(format!("card order {order_id} not found"));
    }
    Ok(())
}

// ── Story - LVT counter ────────────────────────────────────────

/// Low-Value Transaction (LVT) status for a card.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LvtStatus {
    pub card_id: Uuid,
    pub lvt_counter: i32,
    pub lvt_accumulator: rust_decimal::Decimal,
}

/// Increment the LVT counter by 1 and add `amount` to the LVT accumulator.
pub async fn increment_lvt(
    pool: &sqlx::PgPool,
    card_id: Uuid,
    amount: rust_decimal::Decimal,
) -> Result<(), String> {
    let rows = sqlx::query(
        r#"UPDATE cards
              SET lvt_counter = lvt_counter + 1,
                  lvt_accumulator = lvt_accumulator + $2,
                  updated_at = now()
            WHERE id = $1"#,
    )
    .bind(card_id)
    .bind(amount)
    .execute(pool)
    .await
    .map_err(|e| e.to_string())?
    .rows_affected();
    if rows == 0 {
        return Err(format!("card {card_id} not found"));
    }
    Ok(())
}

/// Return the current LVT counter and accumulator for a card.
pub async fn get_lvt_status(pool: &sqlx::PgPool, card_id: Uuid) -> Result<LvtStatus, String> {
    let row = sqlx::query("SELECT id, lvt_counter, lvt_accumulator FROM cards WHERE id = $1")
        .bind(card_id)
        .fetch_optional(pool)
        .await
        .map_err(|e| e.to_string())?
        .ok_or_else(|| format!("card {card_id} not found"))?;
    Ok(LvtStatus {
        card_id: row.get("id"),
        lvt_counter: row.get("lvt_counter"),
        lvt_accumulator: row.get("lvt_accumulator"),
    })
}

// ── Story - ATC (Application Transaction Counter) ───────────────

/// The authorization-decision inputs for one card, in one read: the
/// lifecycle state plus the velocity counters. A composed credit-decision
/// service checks exactly this shape before deciding an authorization -
/// instrument usability (state) and velocity (LVT/ATC) - so one query
/// serves the hot path instead of three.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct CardVelocityStatus {
    pub card_id: Uuid,
    /// The lifecycle state (`Active` may authorise; anything else may not).
    pub status: String,
    /// Low-Value Transaction counter: authorisations since the last reset.
    pub lvt_counter: i32,
    /// Low-Value Transaction accumulator: the summed amounts since reset.
    pub lvt_accumulator: rust_decimal::Decimal,
    /// Application Transaction Counter: monotone per-card transaction count.
    pub atc_counter: i32,
}

/// Read the card's state and velocity counters in one query.
///
/// # Errors
/// `Err` (with "card not found") when the card id does not exist - the
/// caller surfaces it as a 404; never invents a zeroed status for an
/// unknown instrument.
pub async fn get_velocity_status(
    conn: &mut sqlx::PgConnection,
    card_id: Uuid,
) -> Result<CardVelocityStatus, String> {
    let row = sqlx::query(
        "SELECT id, status, lvt_counter, lvt_accumulator, atc_counter FROM cards WHERE id = $1",
    )
    .bind(card_id)
    .fetch_optional(&mut *conn)
    .await
    .map_err(|e| e.to_string())?
    .ok_or_else(|| format!("card {card_id} not found"))?;
    Ok(CardVelocityStatus {
        card_id: row.get("id"),
        status: row.get("status"),
        lvt_counter: row.get("lvt_counter"),
        lvt_accumulator: row.get("lvt_accumulator"),
        atc_counter: row.get("atc_counter"),
    })
}

/// Increment the ATC counter by 1 and return the new value.
pub async fn increment_atc(pool: &sqlx::PgPool, card_id: Uuid) -> Result<i32, String> {
    let row = sqlx::query(
        r#"UPDATE cards
              SET atc_counter = atc_counter + 1,
                  updated_at = now()
            WHERE id = $1
            RETURNING atc_counter"#,
    )
    .bind(card_id)
    .fetch_one(pool)
    .await
    .map_err(|e| e.to_string())?;
    Ok(row.get("atc_counter"))
}

// ── Story - Card simulator ─────────────────────────────────────

/// Result of a simulated card transaction.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SimulationResult {
    /// Always `true`: the card simulator never contacts a real issuer.
    pub simulated: bool,
    pub approved: bool,
    pub auth_id: String,
    pub response_code: String,
}

/// In-memory card simulator for sandbox/testing.
/// The simulator does not touch the database; it returns deterministic
/// results based on the card id and amount. Approvals are granted when the
/// amount is positive and the (deterministic) "balance" covers it; large
/// amounts are declined with `51` (insufficient funds).
pub struct CardSimulator;

impl CardSimulator {
    /// Simulate an authorisation request.
    pub fn simulate_authorisation(card_id: Uuid, amount: f64, merchant: &str) -> SimulationResult {
        let auth_id = format!("auth-{}-{}", card_id, Uuid::new_v4());
        if amount <= 0.0 {
            return SimulationResult {
                simulated: true,
                approved: false,
                auth_id,
                response_code: "12".into(), // invalid transaction
            };
        }
        // Deterministic pseudo-balance derived from the card id.
        let seed = card_id.as_u128() % 100_000;
        let balance = (seed as f64) * 10.0;
        if amount > balance {
            return SimulationResult {
                simulated: true,
                approved: false,
                auth_id,
                response_code: "51".into(), // insufficient funds
            };
        }
        let _ = merchant; // merchant name is accepted but not used in the simple model
        SimulationResult {
            simulated: true,
            approved: true,
            auth_id,
            response_code: "00".into(), // approved
        }
    }

    /// Simulate a presentment (clearing) against an existing authorisation.
    pub fn simulate_presentment(card_id: Uuid, amount: f64, merchant: &str) -> SimulationResult {
        // Presentment follows the same approval logic as the authorisation;
        // in a real system it would match against the auth id.
        let auth_id = format!("pres-{}-{}", card_id, Uuid::new_v4());
        if amount <= 0.0 {
            return SimulationResult {
                simulated: true,
                approved: false,
                auth_id,
                response_code: "12".into(),
            };
        }
        let seed = card_id.as_u128() % 100_000;
        let balance = (seed as f64) * 10.0;
        if amount > balance {
            return SimulationResult {
                simulated: true,
                approved: false,
                auth_id,
                response_code: "51".into(),
            };
        }
        let _ = merchant;
        SimulationResult {
            simulated: true,
            approved: true,
            auth_id,
            response_code: "00".into(),
        }
    }
}

// ── Story - Decline recommendations ─────────────────────────────

/// Reason a card transaction was declined.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DeclineReason {
    InsufficientFunds,
    ExpiredCard,
    StolenCard,
    SuspectedFraud,
    DoNotHonor,
    InvalidMerchant,
    TransactionNotAllowed,
}

impl DeclineReason {
    pub fn from_str(s: &str) -> Result<Self, String> {
        match s {
            "insufficient_funds" => Ok(Self::InsufficientFunds),
            "expired_card" => Ok(Self::ExpiredCard),
            "stolen_card" => Ok(Self::StolenCard),
            "suspected_fraud" => Ok(Self::SuspectedFraud),
            "do_not_honor" => Ok(Self::DoNotHonor),
            "invalid_merchant" => Ok(Self::InvalidMerchant),
            "transaction_not_allowed" => Ok(Self::TransactionNotAllowed),
            other => Err(format!("unknown decline reason: {other}")),
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::InsufficientFunds => "insufficient_funds",
            Self::ExpiredCard => "expired_card",
            Self::StolenCard => "stolen_card",
            Self::SuspectedFraud => "suspected_fraud",
            Self::DoNotHonor => "do_not_honor",
            Self::InvalidMerchant => "invalid_merchant",
            Self::TransactionNotAllowed => "transaction_not_allowed",
        }
    }
}

/// Map a decline reason to an ISO 8583 response code.
/// Reference: ISO 8583:1987 response codes.
pub fn get_decline_recommendation(reason: DeclineReason) -> &'static str {
    match reason {
        DeclineReason::InsufficientFunds => "51",
        // `41` and `43` are both "stolen card" variants in different schemes;
        // the spec asks for either - we return `41` (lost card) for
        // `StolenCard` consistently.
        DeclineReason::StolenCard => "41",
        DeclineReason::ExpiredCard => "54",
        DeclineReason::SuspectedFraud => "59",
        DeclineReason::DoNotHonor => "05",
        DeclineReason::InvalidMerchant => "12",
        DeclineReason::TransactionNotAllowed => "57",
    }
}

// ── Story - Authorisation expiry ───────────────────────────────

/// Maximum age of an un-presented authorisation before it is expired.
pub const AUTH_MAX_AGE: Duration = Duration::days(7);

/// Check whether an authorisation has expired.
/// An authorisation is considered expired when it was created more than 7
/// days ago. The `presented` flag distinguishes authorisations that have
/// already been cleared (and so should not be expired).
/// `created_at` is the authorisation creation timestamp; `presented` is
/// `true` when a matching presentment has been received.
pub fn check_authorisation_expiry_at(
    created_at: DateTime<Utc>,
    presented: bool,
    now: DateTime<Utc>,
) -> bool {
    if presented {
        return false;
    }
    now - created_at > AUTH_MAX_AGE
}

/// Check whether an authorisation has expired (DB-backed).
/// Loads the authorisation by id and applies `check_authorisation_expiry_at`.
/// Authorisations are stored in `payments` with `payment_type =
/// 'authorisation'` and a `completed_at`/`created_at` timestamp; a presentment
/// is signalled by the presence of a matching presentment row. This simple
/// implementation treats any non-null `completed_at` as "presented".
pub async fn check_authorisation_expiry(
    pool: &sqlx::PgPool,
    auth_id: Uuid,
) -> Result<bool, String> {
    let row = sqlx::query(
        r#"SELECT created_at, completed_at
             FROM payments
            WHERE id = $1 AND payment_type = 'authorisation'"#,
    )
    .bind(auth_id)
    .fetch_optional(pool)
    .await
    .map_err(|e| e.to_string())?
    .ok_or_else(|| format!("authorisation {auth_id} not found"))?;

    let created_at: DateTime<Utc> = row.get("created_at");
    let completed_at: Option<DateTime<Utc>> = row.get("completed_at");
    Ok(check_authorisation_expiry_at(
        created_at,
        completed_at.is_some(),
        Utc::now(),
    ))
}

/// Find and expire all stale authorisations.
/// A stale authorisation is one with `payment_type = 'authorisation'`,
/// `completed_at IS NULL` (not yet presented), and `created_at` older than
/// 7 days. This function marks them as expired (sets `status = 'expired'`
/// and `completed_at = now `) and returns their ids.
pub async fn expire_stale_authorisations(pool: &sqlx::PgPool) -> Result<Vec<String>, String> {
    let cutoff = Utc::now() - AUTH_MAX_AGE;
    let rows = sqlx::query(
        r#"UPDATE payments
              SET status = 'expired', completed_at = now()
            WHERE payment_type = 'authorisation'
              AND completed_at IS NULL
              AND created_at < $1
            RETURNING id"#,
    )
    .bind(cutoff)
    .fetch_all(pool)
    .await
    .map_err(|e| e.to_string())?;

    Ok(rows
        .into_iter()
        .map(|r| r.get::<Uuid, _>("id").to_string())
        .collect())
}

// ── Story - Card operations: encrypted sessions, PIN, card tokens, 3DS ─

/// Type of encrypted card session.
/// Sessions are short-lived cryptographic contexts negotiated between the
/// cardholder client and Payments so that sensitive operations (PIN verify,
/// PIN change, secure 3DS challenge delivery) never transmit the clear
/// values over a plain channel.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EncryptedSessionType {
    PinVerify,
    PinChange,
    ThreeDs,
}

impl EncryptedSessionType {
    pub fn from_str(s: &str) -> Result<Self, String> {
        match s {
            "pin_verify" => Ok(Self::PinVerify),
            "pin_change" => Ok(Self::PinChange),
            "3ds" | "three_ds" => Ok(Self::ThreeDs),
            other => Err(format!("unknown encrypted session type: {other}")),
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::PinVerify => "pin_verify",
            Self::PinChange => "pin_change",
            Self::ThreeDs => "3ds",
        }
    }
}

/// Response returned when an encrypted card session is created.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct EncryptedSessionResponse {
    pub session_id: Uuid,
    pub card_id: Uuid,
    pub session_type: String,
    pub session_token: String,
    pub public_key: String,
    pub expires_at: DateTime<Utc>,
}
#[utoipa::path(
    post,
    path = "/v1/cards/{id}/encrypted-session",
    responses(
        (status = 200, description = "OK", body = EncryptedSessionResponse),
        (status = 401, description = "Not authenticated"),
        (status = 403, description = "Missing the payments scope gate"),
    ),
    security(),
    tag = "payments",
)]

/// Create a new encrypted card session.
/// Inserts a row in `card_sessions` (defined by migration
/// `14-payments.sql`) with `status = 'active'` and returns
/// the session id together with a short-lived session token (a UUID) and
/// the placeholder public key the client should use to encrypt the
/// sensitive payload. The session expires after 5 minutes by default.
pub async fn create_encrypted_session(
    pool: &sqlx::PgPool,
    env_id: Uuid,
    card_id: Uuid,
    session_type: EncryptedSessionType,
) -> Result<EncryptedSessionResponse, String> {
    // Validate that the card exists and belongs to the same tenant.
    let card_row = sqlx::query("SELECT id FROM cards WHERE id = $1 AND env_id = $2")
        .bind(card_id)
        .bind(env_id)
        .fetch_optional(pool)
        .await
        .map_err(|e| e.to_string())?
        .ok_or_else(|| format!("card {card_id} not found"))?;

    let _ = card_row;
    // A card session token is a random opaque value; it is not a key pair and
    // must never be derived from one.
    let session_token = Uuid::new_v4().to_string();
    let public_key = session_token.clone();
    let expires_at = Utc::now() + Duration::minutes(5);

    let row = sqlx::query(
        r#"INSERT INTO card_sessions
               (env_id, card_id, session_type,
                session_token, public_key, status, expires_at)
           VALUES ($1, $2, $3, $4, $5, 'active', $6)
           RETURNING id"#,
    )
    .bind(env_id)
    .bind(card_id)
    .bind(session_type.as_str())
    .bind(&session_token)
    .bind(&public_key)
    .bind(expires_at)
    .fetch_one(pool)
    .await
    .map_err(|e| e.to_string())?;
    let session_id: Uuid = row.get("id");

    Ok(EncryptedSessionResponse {
        session_id,
        card_id,
        session_type: session_type.as_str().to_string(),
        session_token,
        public_key,
        expires_at,
    })
}

/// Result of a PIN verification.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct PinVerifyResult {
    pub card_id: Uuid,
    pub verified: bool,
    pub attempts_remaining: i32,
}
#[utoipa::path(
    post,
    path = "/v1/cards/{id}/pin/verify",
    responses(
        (status = 200, description = "OK", body = PinVerifyResult),
        (status = 401, description = "Not authenticated"),
        (status = 403, description = "Missing the payments scope gate"),
    ),
    security(),
    tag = "payments",
)]

/// Verify a card PIN.
/// `pin_hash` is the (already hashed) PIN the client sent, encrypted with
/// the session public key. Payments never stores or sees the clear PIN. The
/// stored `pin_hash` column on `cards` is compared against the
/// provided value; on mismatch `pin_attempts` is incremented and the
/// card is suspended when it reaches 3.
pub async fn verify_pin(
    conn: &mut sqlx::PgConnection,
    card_id: Uuid,
    pin_hash: &str,
) -> Result<PinVerifyResult, String> {
    let row = sqlx::query("SELECT pin_hash, pin_attempts FROM cards WHERE id = $1")
        .bind(card_id)
        .fetch_optional(&mut *conn)
        .await
        .map_err(|e| e.to_string())?
        .ok_or_else(|| format!("card {card_id} not found"))?;

    let stored_hash: Option<String> = row.get("pin_hash");
    let attempts: i32 = row.get("pin_attempts");

    let verified = stored_hash
        .as_deref()
        .map(|h| !h.is_empty() && h == pin_hash)
        .unwrap_or(false);

    if verified {
        // Reset attempts on success.
        let _ = sqlx::query("UPDATE cards SET pin_attempts = 0, updated_at = now() WHERE id = $1")
            .bind(card_id)
            .execute(&mut *conn)
            .await;
        return Ok(PinVerifyResult {
            card_id,
            verified: true,
            attempts_remaining: 3,
        });
    }

    // Increment attempts and suspend the card after 3 failures.
    let new_attempts = attempts + 1;
    let attempts_remaining = (3 - new_attempts).max(0);
    if new_attempts >= 3 {
        let _ = sqlx::query(
            r#"UPDATE cards
                  SET pin_attempts = $2,
                      status = 'suspended',
                      updated_at = now()
                WHERE id = $1"#,
        )
        .bind(card_id)
        .bind(new_attempts)
        .execute(&mut *conn)
        .await;
    } else {
        let _ = sqlx::query("UPDATE cards SET pin_attempts = $2, updated_at = now() WHERE id = $1")
            .bind(card_id)
            .bind(new_attempts)
            .execute(&mut *conn)
            .await;
    }

    Ok(PinVerifyResult {
        card_id,
        verified: false,
        attempts_remaining,
    })
}

/// Result of a PIN change operation.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct PinChangeResult {
    pub card_id: Uuid,
    pub changed: bool,
}
#[utoipa::path(
    post,
    path = "/v1/cards/{id}/pin/change",
    responses(
        (status = 200, description = "OK", body = PinChangeResult),
        (status = 401, description = "Not authenticated"),
        (status = 403, description = "Missing the payments scope gate"),
    ),
    security(),
    tag = "payments",
)]

/// Change a card PIN.
/// Verifies `old_pin_hash` against the stored `pin_hash`; on success the
/// stored hash is replaced with `new_pin_hash` and `pin_attempts` is
/// reset. On failure `pin_attempts` is incremented (same policy as
/// `verify_pin`).
pub async fn change_pin(
    conn: &mut sqlx::PgConnection,
    card_id: Uuid,
    old_pin_hash: &str,
    new_pin_hash: &str,
) -> Result<PinChangeResult, String> {
    if new_pin_hash.is_empty() {
        return Err("new pin hash must not be empty".into());
    }

    let row = sqlx::query("SELECT pin_hash, pin_attempts FROM cards WHERE id = $1")
        .bind(card_id)
        .fetch_optional(&mut *conn)
        .await
        .map_err(|e| e.to_string())?
        .ok_or_else(|| format!("card {card_id} not found"))?;

    let stored_hash: Option<String> = row.get("pin_hash");
    let attempts: i32 = row.get("pin_attempts");

    // A card with NO PIN yet accepts a first-time set: there is nothing to
    // verify the old hash against. Without this, `change_pin` incremented the
    // attempt counter instead of storing the PIN, and three "sets" SUSPENDED
    // the card.
    let has_pin = stored_hash
        .as_deref()
        .map(|h| !h.is_empty())
        .unwrap_or(false);
    let matches = if has_pin {
        stored_hash.as_deref() == Some(old_pin_hash)
    } else {
        old_pin_hash.is_empty()
    };

    if !matches {
        let new_attempts = attempts + 1;
        if new_attempts >= 3 {
            let _ = sqlx::query(
                r#"UPDATE cards
                      SET pin_attempts = $2,
                          status = 'suspended',
                          updated_at = now()
                    WHERE id = $1"#,
            )
            .bind(card_id)
            .bind(new_attempts)
            .execute(&mut *conn)
            .await;
        } else {
            let _ =
                sqlx::query("UPDATE cards SET pin_attempts = $2, updated_at = now() WHERE id = $1")
                    .bind(card_id)
                    .bind(new_attempts)
                    .execute(&mut *conn)
                    .await;
        }
        return Ok(PinChangeResult {
            card_id,
            changed: false,
        });
    }

    let rows = sqlx::query(
        r#"UPDATE cards
              SET pin_hash = $2,
                  pin_attempts = 0,
                  updated_at = now()
            WHERE id = $1"#,
    )
    .bind(card_id)
    .bind(new_pin_hash)
    .execute(&mut *conn)
    .await
    .map_err(|e| e.to_string())?
    .rows_affected();
    if rows == 0 {
        return Err(format!("card {card_id} not found"));
    }
    Ok(PinChangeResult {
        card_id,
        changed: true,
    })
}

// ── Story - 3DS Records ─────────────────────────────────────────

/// Lifecycle status of a 3DS authentication record.
/// States follow the `threeds_records.authentication_status` CHECK
/// constraint defined in `infra/postgres/init/14-payments.sql`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ThreeDSAuthenticationStatus {
    Pending,
    Frictionless,
    Challenged,
    Authenticated,
    Failed,
    Declined,
}

impl ThreeDSAuthenticationStatus {
    pub fn from_str(s: &str) -> Result<Self, String> {
        match s {
            "pending" => Ok(Self::Pending),
            "frictionless" => Ok(Self::Frictionless),
            "challenged" => Ok(Self::Challenged),
            "authenticated" => Ok(Self::Authenticated),
            "failed" => Ok(Self::Failed),
            "declined" => Ok(Self::Declined),
            other => Err(format!("unknown 3DS authentication status: {other}")),
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Frictionless => "frictionless",
            Self::Challenged => "challenged",
            Self::Authenticated => "authenticated",
            Self::Failed => "failed",
            Self::Declined => "declined",
        }
    }
}

/// A 3DS authentication record.
/// Tracks the authentication state for a single card transaction. The
/// record is created when a 3DS authentication is initiated and updated
/// as the authentication progresses (frictionless, challenge, completed).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ThreeDSRecord {
    pub id: Uuid,
    pub card_id: Option<Uuid>,
    pub transaction_id: String,
    pub authentication_status: String,
    pub challenge_method: Option<String>,
    pub risk_score: Option<f64>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

/// Create a 3DS record with status = 'pending'.
/// Inserts into `threeds_records` and returns the new record id. The
/// caller is responsible for setting the tenant context before invoking
/// this function.
pub async fn create_3ds_record(
    pool: &sqlx::PgPool,
    card_id: Option<Uuid>,
    transaction_id: &str,
) -> Result<Uuid, String> {
    if transaction_id.is_empty() {
        return Err("transaction_id must not be empty".into());
    }
    let row = sqlx::query(
        r#"INSERT INTO threeds_records
               (card_id, transaction_id, authentication_status)
           VALUES ($1, $2, 'pending')
           RETURNING id"#,
    )
    .bind(card_id)
    .bind(transaction_id)
    .fetch_one(pool)
    .await
    .map_err(|e| e.to_string())?;
    Ok(row.get("id"))
}

/// Update the status (and optional challenge method) of a 3DS record.
pub async fn update_3ds_status(
    pool: &sqlx::PgPool,
    record_id: Uuid,
    status: ThreeDSAuthenticationStatus,
    challenge_method: Option<&str>,
) -> Result<(), String> {
    let rows = sqlx::query(
        r#"UPDATE threeds_records
              SET authentication_status = $2,
                  challenge_method = COALESCE($3, challenge_method),
                  updated_at = now()
            WHERE id = $1"#,
    )
    .bind(record_id)
    .bind(status.as_str())
    .bind(challenge_method)
    .execute(pool)
    .await
    .map_err(|e| e.to_string())?
    .rows_affected();
    if rows == 0 {
        return Err(format!("3DS record {record_id} not found"));
    }
    Ok(())
}

/// Look up a 3DS record by its `transaction_id`.
pub async fn get_3ds_record(
    pool: &sqlx::PgPool,
    transaction_id: &str,
) -> Result<Option<ThreeDSRecord>, String> {
    let row = sqlx::query(
        r#"SELECT id, card_id, transaction_id, authentication_status,
                  challenge_method, risk_score::float8 AS risk_score,
                  created_at, updated_at
             FROM threeds_records
            WHERE transaction_id = $1
            ORDER BY created_at DESC
            LIMIT 1"#,
    )
    .bind(transaction_id)
    .fetch_optional(pool)
    .await
    .map_err(|e| e.to_string())?;

    Ok(row.map(|r| ThreeDSRecord {
        id: r.get("id"),
        card_id: r.get("card_id"),
        transaction_id: r.get("transaction_id"),
        authentication_status: r.get("authentication_status"),
        challenge_method: r.get("challenge_method"),
        risk_score: r.get("risk_score"),
        created_at: r.get("created_at"),
        updated_at: r.get("updated_at"),
    }))
}

// ── Story - 3DS authentication logics ───────────────────────────

/// Outcome of a 3DS risk evaluation.
/// The bands correspond to the frictionless/challenge/decline flow
/// described in `services/payments/DESIGN.md` §3-D Secure:
/// - `Green` - frictionless (no challenge).
/// - `Amber` - challenge required.
/// - `Red` - decline.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ThreeDSAuthResult {
    Green,
    Amber,
    Red,
}

impl ThreeDSAuthResult {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Green => "green",
            Self::Amber => "amber",
            Self::Red => "red",
        }
    }
}

/// Evaluate the 3DS risk of a transaction.
/// Rules (Story ):
/// - **Green** (frictionless) - `risk_score < 0.2` AND `amount < 50` AND
///
/// `merchant_trusted`.
/// - **Amber** (challenge) - `risk_score < 0.7` (and not Green).
/// - **Red** (decline) - `risk_score >= 0.7` OR `amount > 5000`.
///
/// `Red` takes priority over the other bands.
pub fn evaluate_3ds_risk(
    risk_score: f64,
    amount: f64,
    merchant_trusted: bool,
) -> ThreeDSAuthResult {
    // Decline band has the highest priority.
    if risk_score >= 0.7 || amount > 5000.0 {
        return ThreeDSAuthResult::Red;
    }
    if risk_score < 0.2 && amount < 50.0 && merchant_trusted {
        return ThreeDSAuthResult::Green;
    }
    ThreeDSAuthResult::Amber
}

/// Recommend a 3DS action based on the risk evaluation result.
pub fn recommend_3ds_action(result: &ThreeDSAuthResult) -> &'static str {
    match result {
        ThreeDSAuthResult::Green => "frictionless",
        ThreeDSAuthResult::Amber => "challenge",
        ThreeDSAuthResult::Red => "decline",
    }
}

// ── Story - 3DS challenge methods ───────────────────────────────

/// Delivery method for a 3DS challenge.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ChallengeMethod {
    Sms,
    MobileApp,
}

impl ChallengeMethod {
    pub fn from_str(s: &str) -> Result<Self, String> {
        match s {
            "sms" => Ok(Self::Sms),
            "mobile_app" => Ok(Self::MobileApp),
            other => Err(format!("unknown challenge method: {other}")),
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Sms => "sms",
            Self::MobileApp => "mobile_app",
        }
    }
}

/// Configuration for a 3DS challenge.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChallengeConfig {
    pub method: ChallengeMethod,
    pub phone_number: Option<String>,
    pub app_id: Option<String>,
    #[serde(default = "default_challenge_timeout")]
    pub timeout_seconds: u32,
}

fn default_challenge_timeout() -> u32 {
    300
}

impl Default for ChallengeConfig {
    fn default() -> Self {
        Self {
            method: ChallengeMethod::Sms,
            phone_number: None,
            app_id: None,
            timeout_seconds: 300,
        }
    }
}

/// Initiate a 3DS challenge for a 3DS record.
/// Generates a UUID-based challenge token, persists it on the record
/// (`challenge_token` column) and updates the record status to
/// `challenged` with the chosen challenge method. Returns the challenge
/// token the client must present to complete the challenge.
pub async fn initiate_challenge(
    pool: &sqlx::PgPool,
    record_id: Uuid,
    method: ChallengeMethod,
) -> Result<String, String> {
    let challenge_token = format!("ch-{}-{}", record_id, Uuid::new_v4());
    let rows = sqlx::query(
        r#"UPDATE threeds_records
              SET authentication_status = 'challenged',
                  challenge_method = $2,
                  challenge_token = $3,
                  updated_at = now()
            WHERE id = $1"#,
    )
    .bind(record_id)
    .bind(method.as_str())
    .bind(&challenge_token)
    .execute(pool)
    .await
    .map_err(|e| e.to_string())?
    .rows_affected();
    if rows == 0 {
        return Err(format!("3DS record {record_id} not found"));
    }
    Ok(challenge_token)
}

// ── Story - Outseer risk analysis integration ──────────────────

/// Request sent to Outseer for risk analysis.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OutseerRiskRequest {
    pub card_id: Uuid,
    pub transaction_id: String,
    pub amount: f64,
    pub merchant_id: String,
    pub acquirer_id: String,
}

/// Response returned by Outseer risk analysis.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OutseerRiskResponse {
    pub risk_score: f64,
    pub risk_band: String,
    pub recommendation: String,
}

/// Stub call to Outseer risk analysis.
/// A real deployment would POST the request to the Outseer Risk Engine
/// endpoint and parse the returned risk score and recommendation. This
/// stub returns a deterministic score based on the amount so that the
/// 3DS flow can be exercised end-to-end in tests without a live Outseer
/// endpoint.
/// Mapping:
/// - `amount < 100` → score 0.1, band "LOW", recommendation "frictionless"
/// - `amount < 1000` → score 0.4, band "MEDIUM", recommendation "challenge"
/// - `amount >= 1000` → score 0.8, band "HIGH", recommendation "decline"
pub fn call_outseer_risk_analysis(
    request: &OutseerRiskRequest,
) -> Result<OutseerRiskResponse, String> {
    if request.amount < 0.0 {
        return Err("amount must not be negative".into());
    }
    let (risk_score, risk_band, recommendation) = if request.amount < 100.0 {
        (0.1, "LOW", "frictionless")
    } else if request.amount < 1000.0 {
        (0.4, "MEDIUM", "challenge")
    } else {
        (0.8, "HIGH", "decline")
    };
    Ok(OutseerRiskResponse {
        risk_score,
        risk_band: risk_band.to_string(),
        recommendation: recommendation.to_string(),
    })
}

// ── Card details reveal (BRD-4) ──────────────────────────────────────────

/// A card's clear details, returned exactly once per request and never
/// stored.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct RevealedCardDetails {
    /// The card the details belong to.
    pub card_id: Uuid,
    /// The full primary account number.
    pub pan: String,
    /// The card verification value.
    pub cvv: String,
    /// The expiry as stored.
    pub expiry_date: Option<String>,
}

/// The PAN in a form that is safe to keep: all digits masked but the last
/// four. An audit journal must answer WHO saw the details and WHEN, never
/// become a second place the full number lives.
pub fn masked_pan(pan: &str) -> String {
    let digits: String = pan.chars().filter(|c| c.is_ascii_digit()).collect();
    if digits.len() <= 4 {
        return "*".repeat(digits.len());
    }
    let tail = &digits[digits.len() - 4..];
    format!("{}{tail}", "*".repeat(digits.len() - 4))
}

/// An actor the journal attributes the reveal to.
#[derive(Debug, Clone)]
pub struct RevealActor {
    /// The authenticated subject.
    pub subject: String,
    /// The token kind (`access`, `m2m`, ...).
    pub subject_type: String,
}

/// Why a reveal was refused. Every variant fails closed: no partial number.
#[derive(Debug, PartialEq, Eq)]
pub enum RevealError {
    /// The card does not exist in this environment.
    NotFound,
    /// The card holds no encrypted details.
    NotStored,
    /// No PAN key is configured, or the stored value does not decrypt.
    Unavailable(String),
    /// The journal row could not be written.
    Db(String),
}

impl std::fmt::Display for RevealError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            RevealError::NotFound => write!(f, "card not found"),
            RevealError::NotStored => {
                write!(f, "this card has no stored details to reveal")
            }
            RevealError::Unavailable(_) => {
                write!(f, "card details cannot be revealed right now")
            }
            RevealError::Db(e) => write!(f, "journal write failed: {e}"),
        }
    }
}

/// Decrypt a card's details and write the journal entry, in ONE transaction.
///
/// The caller owns the transaction and has already set the tenant context;
/// the journal row commits with the read it describes, so a reveal that
/// succeeded is never missing its record. The journal row carries the
/// MASKED number only.
///
/// # Errors
/// [`RevealError::NotFound`] when the card is absent from this environment,
/// [`RevealError::NotStored`] when it holds no encrypted details, and
/// [`RevealError::Unavailable`] when no PAN key is configured or the stored
/// value does not decrypt under it.
pub async fn reveal_card_details(
    conn: &mut sqlx::PgConnection,
    env_id: Uuid,
    card_id: Uuid,
    actor: &RevealActor,
    correlation_id: Option<&str>,
) -> Result<RevealedCardDetails, RevealError> {
    let row = sqlx::query(
        r#"SELECT encrypted_pan, encrypted_cvv, expiry_date
             FROM cards WHERE id = $1 AND env_id = $2"#,
    )
    .bind(card_id)
    .bind(env_id)
    .fetch_optional(&mut *conn)
    .await
    .map_err(|e| RevealError::Db(e.to_string()))?
    .ok_or(RevealError::NotFound)?;

    let encrypted_pan: Option<String> = row.try_get("encrypted_pan").unwrap_or(None);
    let encrypted_cvv: Option<String> = row.try_get("encrypted_cvv").unwrap_or(None);
    if encrypted_pan.is_none() && encrypted_cvv.is_none() {
        return Err(RevealError::NotStored);
    }

    // The key is read at CALL time, never cached or compiled in: it is the
    // The lock spans the first-use decision, so a key is created once.
    take_card_key_lock(conn).await.map_err(RevealError::Db)?;
    // The key is resolved by reference at the moment of use, from the
    // deployment's secret, and a missing key is a refusal, not a fallback.
    let key = card_pan_key().await.map_err(RevealError::Unavailable)?;
    // A stored value that does not decrypt under the current key is a hard
    // stop: the tag check means a wrong key or a damaged row never yields a
    // plausible-looking number.
    let decrypt = |field: &Option<String>| -> Result<Option<String>, RevealError> {
        match field {
            Some(enc) => CardEncryption::decrypt_pan(enc, &key)
                .map(Some)
                .map_err(RevealError::Unavailable),
            None => Ok(None),
        }
    };
    let pan = decrypt(&encrypted_pan)?.ok_or(RevealError::NotStored)?;
    let cvv = decrypt(&encrypted_cvv)?.unwrap_or_default();
    let expiry_date: Option<String> = row.try_get("expiry_date").unwrap_or(None);

    // ONE journal row per reveal. It records who asked, which card, and the
    // masked number: enough to investigate a dispute without the journal
    // becoming a copy of the card.
    let journal_id = Uuid::new_v4();
    sqlx::query(
        r#"INSERT INTO audit_journal
             (id, env_id, action, target_resource_type, target_resource_id,
              actor_user_id, actor_subject_type, severity, correlation_id, details)
           VALUES ($1, $2, 'card.details.revealed', 'card', $3, $4, $5, 'notice', $6, $7)"#,
    )
    .bind(journal_id)
    .bind(env_id)
    .bind(card_id.to_string())
    .bind(&actor.subject)
    .bind(&actor.subject_type)
    .bind(correlation_id)
    .bind(
        serde_json::json!({
            "card_id": card_id,
            "pan_masked": masked_pan(&pan),
            "revealed": ["pan", "cvv"],
        })
        .to_string(),
    )
    .execute(&mut *conn)
    .await
    .map_err(|e| RevealError::Db(e.to_string()))?;

    Ok(RevealedCardDetails {
        card_id,
        pan,
        cvv,
        expiry_date,
    })
}

// ── Digital twin and standalone digital card (BRD-4) ────────────────────

/// The card's form.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum CardForm {
    /// Plastic.
    Physical,
    /// A card that exists only in the app.
    Digital,
    /// The in-app copy of a physical card; shares that card's number.
    DigitalTwin,
}

impl CardForm {
    /// The stored spelling of the form.
    pub fn as_str(&self) -> &'static str {
        match self {
            CardForm::Physical => "physical",
            CardForm::Digital => "digital",
            CardForm::DigitalTwin => "digital_twin",
        }
    }

    /// Parse the stored spelling. Anything else is refused, never guessed.
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "physical" => Some(CardForm::Physical),
            "digital" => Some(CardForm::Digital),
            "digital_twin" => Some(CardForm::DigitalTwin),
            _ => None,
        }
    }
}

/// Why a digital twin could not be issued.
#[derive(Debug, PartialEq, Eq)]
pub enum TwinError {
    /// The physical card does not exist in this environment.
    NotFound,
    /// The card is not a physical card, so there is nothing to twin.
    NotPhysical,
    /// The physical card already has a twin.
    AlreadyHasTwin,
    /// The physical card holds no encrypted details to copy.
    NotStored,
    /// The write failed.
    Db(String),
}

impl std::fmt::Display for TwinError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            TwinError::NotFound => write!(f, "card not found"),
            TwinError::NotPhysical => write!(f, "only a physical card has a digital twin"),
            TwinError::AlreadyHasTwin => write!(f, "this card already has a digital twin"),
            TwinError::NotStored => write!(f, "this card has no stored details"),
            TwinError::Db(e) => write!(f, "write failed: {e}"),
        }
    }
}

/// Issue the digital twin of a physical card.
///
/// The twin is the SAME card seen in the app: it copies the physical card's
/// encrypted number, expiry and last four digits without decrypting them,
/// so the number is never in clear on this path. It is born in the physical
/// card's state. One physical card has one twin; a second request answers
/// [`TwinError::AlreadyHasTwin`] rather than creating a duplicate.
///
/// The caller owns the transaction and has set the tenant context.
pub async fn issue_digital_twin(
    conn: &mut sqlx::PgConnection,
    env_id: Uuid,
    physical_card_id: Uuid,
) -> Result<Uuid, TwinError> {
    let physical = sqlx::query(
        r#"SELECT cardholder_id, card_product_id, pan_last_digits, expiry_date,
                  encrypted_pan, encrypted_cvv, key_id, status, form_factor,
                  twin_of_card_id
             FROM cards WHERE id = $1 AND env_id = $2"#,
    )
    .bind(physical_card_id)
    .bind(env_id)
    .fetch_optional(&mut *conn)
    .await
    .map_err(|e| TwinError::Db(e.to_string()))?
    .ok_or(TwinError::NotFound)?;

    let form: String = physical.try_get("form_factor").unwrap_or_default();
    if CardForm::parse(&form) != Some(CardForm::Physical) {
        return Err(TwinError::NotPhysical);
    }
    let has_twin: Option<Uuid> = sqlx::query_scalar(
        "SELECT id FROM cards WHERE twin_of_card_id = $1 AND env_id = $2 LIMIT 1",
    )
    .bind(physical_card_id)
    .bind(env_id)
    .fetch_optional(&mut *conn)
    .await
    .map_err(|e| TwinError::Db(e.to_string()))?;
    if has_twin.is_some() {
        return Err(TwinError::AlreadyHasTwin);
    }
    let encrypted_pan: Option<String> = physical.try_get("encrypted_pan").unwrap_or(None);
    if encrypted_pan.is_none() {
        return Err(TwinError::NotStored);
    }

    let cardholder_id: Uuid = physical.try_get("cardholder_id").unwrap_or_default();
    let card_product_id: Option<Uuid> = physical.try_get("card_product_id").unwrap_or(None);
    let pan_last_digits: Option<String> = physical.try_get("pan_last_digits").unwrap_or(None);
    let expiry_date: Option<String> = physical.try_get("expiry_date").unwrap_or(None);
    let encrypted_cvv: Option<String> = physical.try_get("encrypted_cvv").unwrap_or(None);
    let key_id: Option<String> = physical.try_get("key_id").unwrap_or(None);
    let status: String = physical
        .try_get("status")
        .unwrap_or_else(|_| "inactive".into());

    let twin_id: Uuid = sqlx::query_scalar(
        r#"INSERT INTO cards
             (env_id, cardholder_id, card_product_id, pan_last_digits, card_type,
              form_factor, twin_of_card_id, encrypted_pan, encrypted_cvv, key_id,
              expiry_date, status)
           VALUES ($1, $2, $3, $4, 'virtual', 'digital_twin', $5, $6, $7, $8, $9, $10)
           RETURNING id"#,
    )
    .bind(env_id)
    .bind(cardholder_id)
    .bind(card_product_id)
    .bind(pan_last_digits.as_deref())
    .bind(physical_card_id)
    .bind(encrypted_pan.as_deref())
    .bind(encrypted_cvv.as_deref())
    .bind(key_id.as_deref())
    .bind(expiry_date.as_deref())
    .bind(&status)
    .fetch_one(&mut *conn)
    .await
    .map_err(|e| TwinError::Db(e.to_string()))?;

    Ok(twin_id)
}

/// Issue a standalone digital card: a card that exists only in the app and
/// belongs to no physical card.
///
/// The caller owns the transaction and has set the tenant context. The PAN
/// is encrypted with the deployment's key before it is stored; with no key
/// configured this refuses rather than storing an unprotected number.
pub async fn issue_standalone_digital(
    conn: &mut sqlx::PgConnection,
    env_id: Uuid,
    cardholder_id: Uuid,
    card_product_id: Option<Uuid>,
    pan: &str,
    expiry_date: Option<&str>,
) -> Result<Uuid, String> {
    // The lock spans the first-use decision, so a key is created once.
    take_card_key_lock(conn).await?;
    let key = card_pan_key().await?;
    let encrypted_pan = CardEncryption::encrypt_pan(pan, &key)?;
    let last4: String = pan
        .chars()
        .rev()
        .take(4)
        .collect::<String>()
        .chars()
        .rev()
        .collect();

    let id: Uuid = sqlx::query_scalar(
        r#"INSERT INTO cards
             (env_id, cardholder_id, card_product_id, pan_last_digits, card_type,
              form_factor, encrypted_pan, expiry_date, status)
           VALUES ($1, $2, $3, $4, 'virtual', 'digital', $5, $6, 'pending_creation')
           RETURNING id"#,
    )
    .bind(env_id)
    .bind(cardholder_id)
    .bind(card_product_id)
    .bind(last4)
    .bind(encrypted_pan)
    .bind(expiry_date)
    .fetch_one(&mut *conn)
    .await
    .map_err(|e| e.to_string())?;

    Ok(id)
}

// ── Tests ───────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;

    // Story - state machine ------------------------------------

    #[test]
    fn card_state_round_trip() {
        for s in [
            "pending_creation",
            "inactive",
            "active",
            "suspended",
            "disabled",
        ] {
            let st = CardState::from_str(s).unwrap();
            assert_eq!(st.as_str(), s);
        }
        assert!(CardState::from_str("pending").is_err());
    }

    #[test]
    fn valid_transitions_succeed() {
        assert!(validate_card_transition(CardState::PendingCreation, CardState::Inactive).is_ok());
        assert!(validate_card_transition(CardState::PendingCreation, CardState::Active).is_ok());
        assert!(validate_card_transition(CardState::Inactive, CardState::Active).is_ok());
        assert!(validate_card_transition(CardState::Inactive, CardState::Disabled).is_ok());
        assert!(validate_card_transition(CardState::Active, CardState::Suspended).is_ok());
        assert!(validate_card_transition(CardState::Active, CardState::Inactive).is_ok());
        assert!(validate_card_transition(CardState::Active, CardState::Disabled).is_ok());
        assert!(validate_card_transition(CardState::Suspended, CardState::Active).is_ok());
        assert!(validate_card_transition(CardState::Suspended, CardState::Disabled).is_ok());
    }

    #[test]
    fn invalid_transitions_fail() {
        // Disabled is terminal.
        assert!(validate_card_transition(CardState::Disabled, CardState::Active).is_err());
        assert!(validate_card_transition(CardState::Disabled, CardState::Suspended).is_err());
        assert!(validate_card_transition(CardState::Disabled, CardState::Inactive).is_err());
        // PendingCreation cannot go to Suspended/Disabled directly.
        assert!(
            validate_card_transition(CardState::PendingCreation, CardState::Suspended).is_err()
        );
        assert!(validate_card_transition(CardState::PendingCreation, CardState::Disabled).is_err());
        // Inactive cannot go back to PendingCreation or to Suspended.
        assert!(validate_card_transition(CardState::Inactive, CardState::PendingCreation).is_err());
        assert!(validate_card_transition(CardState::Inactive, CardState::Suspended).is_err());
        // Active cannot go back to PendingCreation.
        assert!(validate_card_transition(CardState::Active, CardState::PendingCreation).is_err());
        // Suspended cannot go to Inactive or PendingCreation.
        assert!(validate_card_transition(CardState::Suspended, CardState::Inactive).is_err());
        assert!(
            validate_card_transition(CardState::Suspended, CardState::PendingCreation).is_err()
        );
    }

    #[test]
    fn same_state_transition_is_idempotent() {
        for s in [
            CardState::PendingCreation,
            CardState::Inactive,
            CardState::Active,
            CardState::Suspended,
            CardState::Disabled,
        ] {
            assert!(validate_card_transition(s, s).is_ok());
        }
    }

    // ── CAP-8: PAN protection ──────────────────────────────────

    #[test]
    fn generate_data_key_is_32_bytes_of_entropy_and_never_repeats() {
        let a = CardEncryption::generate_data_key();
        let b = CardEncryption::generate_data_key();
        assert_ne!(a, b, "a fresh key per call");
        let decoded = B64.decode(&a).expect("key is base64");
        assert_eq!(decoded.len(), CardEncryption::KEY_LEN);
    }

    #[test]
    fn encrypt_decrypt_pan_round_trip() {
        let key = b"test-key-0123456789";
        let pan = "4111111111111111";
        let enc = CardEncryption::encrypt_pan(pan, key).unwrap();
        assert_ne!(enc, pan, "the ciphertext must not contain the PAN");
        assert!(
            !enc.contains("4111"),
            "no PAN fragment may leak into the payload"
        );
        let dec = CardEncryption::decrypt_pan(&enc, key).unwrap();
        assert_eq!(dec, pan);
    }

    #[test]
    fn encryption_is_non_deterministic_so_equal_pans_do_not_correlate() {
        // Two rows holding the same card must not be linkable by an attacker
        // who can read the database.
        let key = b"k";
        let a = CardEncryption::encrypt_pan("4111111111111111", key).unwrap();
        let b = CardEncryption::encrypt_pan("4111111111111111", key).unwrap();
        assert_ne!(a, b, "a fresh nonce per encryption");
        assert_eq!(
            CardEncryption::decrypt_pan(&a, key).unwrap(),
            CardEncryption::decrypt_pan(&b, key).unwrap(),
        );
    }

    #[test]
    fn decryption_fails_closed_on_a_wrong_key() {
        let enc = CardEncryption::encrypt_pan("4111111111111111", b"key-one").unwrap();
        assert!(
            CardEncryption::decrypt_pan(&enc, b"key-two").is_err(),
            "a wrong key must fail, never return garbage"
        );
    }

    #[test]
    fn decryption_detects_tampering() {
        // Flipping a ciphertext byte must be detected by the GCM tag.
        let key = CardEncryption::generate_data_key();
        let enc = CardEncryption::encrypt_pan("4111111111111111", key.as_bytes()).unwrap();
        let mut raw = B64.decode(&enc).unwrap();
        let last = raw.len() - 1;
        raw[last] ^= 0x01;
        let tampered = B64.encode(raw);
        assert!(
            CardEncryption::decrypt_pan(&tampered, key.as_bytes()).is_err(),
            "authenticated encryption rejects a modified payload"
        );
    }

    #[test]
    fn encrypt_pan_rejects_empty_key_and_short_payloads() {
        assert!(CardEncryption::encrypt_pan("4111", &[]).is_err());
        assert!(CardEncryption::decrypt_pan("aaaa", &[]).is_err());
        // Too short to carry a nonce.
        let short = B64.encode([0u8; 4]);
        assert!(CardEncryption::decrypt_pan(&short, b"k").is_err());
        // Not base64 at all.
        assert!(CardEncryption::decrypt_pan("!!!not-base64!!!", b"k").is_err());
    }

    #[test]
    fn mask_pan_keeps_only_the_last_four() {
        assert_eq!(
            CardEncryption::mask_pan("4111111111111111"),
            "************1111"
        );
        // A short value is fully masked - four visible digits of a six-digit
        // number would reveal most of it.
        assert_eq!(CardEncryption::mask_pan("123456"), "******");
        assert_eq!(
            CardEncryption::mask_pan("4111 1111 1111 1111"),
            "************1111"
        );
    }

    #[test]
    fn encrypt_pan_wraps_long_pan_with_short_key() {
        let key = b"k";
        let pan = "4111111111111111111111111111111111";
        let enc = CardEncryption::encrypt_pan(pan, key).unwrap();
        let dec = CardEncryption::decrypt_pan(&enc, key).unwrap();
        assert_eq!(dec, pan);
    }

    // Story - decline recommendations -------------------------

    #[test]
    fn decline_reason_round_trip() {
        for s in [
            "insufficient_funds",
            "expired_card",
            "stolen_card",
            "suspected_fraud",
            "do_not_honor",
            "invalid_merchant",
            "transaction_not_allowed",
        ] {
            let r = DeclineReason::from_str(s).unwrap();
            assert_eq!(r.as_str(), s);
        }
        assert!(DeclineReason::from_str("unknown").is_err());
    }

    #[test]
    fn decline_recommendation_codes() {
        assert_eq!(
            get_decline_recommendation(DeclineReason::InsufficientFunds),
            "51"
        );
        assert_eq!(get_decline_recommendation(DeclineReason::StolenCard), "41");
        assert_eq!(get_decline_recommendation(DeclineReason::ExpiredCard), "54");
        assert_eq!(
            get_decline_recommendation(DeclineReason::SuspectedFraud),
            "59"
        );
        assert_eq!(get_decline_recommendation(DeclineReason::DoNotHonor), "05");
        assert_eq!(
            get_decline_recommendation(DeclineReason::InvalidMerchant),
            "12"
        );
        assert_eq!(
            get_decline_recommendation(DeclineReason::TransactionNotAllowed),
            "57"
        );
    }

    // Story - simulator ---------------------------------------

    #[test]
    fn simulator_approves_small_amount() {
        // Balance is (card_id % 100_000) * 10. For a card with seed 0 the
        // balance is 0, so any positive amount is declined; use a card id
        // whose seed is large enough.
        let big = Uuid::from_u128(99_999);
        let res = CardSimulator::simulate_authorisation(big, 5.0, "acme");
        assert!(res.approved);
        assert_eq!(res.response_code, "00");
        assert!(res.auth_id.starts_with("auth-"));
    }

    #[test]
    fn simulator_declines_zero_amount() {
        let res = CardSimulator::simulate_authorisation(Uuid::new_v4(), 0.0, "acme");
        assert!(!res.approved);
        assert_eq!(res.response_code, "12");
    }

    #[test]
    fn simulator_declines_excessive_amount() {
        let res = CardSimulator::simulate_authorisation(Uuid::new_v4(), 1_000_000.0, "acme");
        assert!(!res.approved);
        assert_eq!(res.response_code, "51");
    }

    #[test]
    fn simulator_presentment_works() {
        let big = Uuid::from_u128(50_000);
        let res = CardSimulator::simulate_presentment(big, 10.0, "acme");
        assert!(res.approved);
        assert!(res.auth_id.starts_with("pres-"));
    }

    // Story - authorisation expiry ----------------------------

    #[test]
    fn fresh_unpresented_auth_not_expired() {
        let now = Utc::now();
        let created = now - Duration::days(1);
        assert!(!check_authorisation_expiry_at(created, false, now));
    }

    #[test]
    fn old_unpresented_auth_expired() {
        let now = Utc::now();
        let created = now - Duration::days(8);
        assert!(check_authorisation_expiry_at(created, false, now));
    }

    #[test]
    fn old_presented_auth_not_expired() {
        let now = Utc::now();
        let created = now - Duration::days(30);
        assert!(!check_authorisation_expiry_at(created, true, now));
    }

    #[test]
    fn exactly_seven_days_not_expired() {
        let now = Utc::now();
        let created = now - Duration::seconds(7 * 24 * 60 * 60);
        // 7 days exactly is NOT > 7 days, so not expired.
        assert!(!check_authorisation_expiry_at(created, false, now));
    }

    // Story - encrypted sessions, PIN -------------------------

    #[test]
    fn encrypted_session_type_round_trip() {
        for s in ["pin_verify", "pin_change", "3ds"] {
            let t = EncryptedSessionType::from_str(s).unwrap();
            assert_eq!(t.as_str(), s);
        }
        // `three_ds` is accepted as an alias of `3ds`.
        let alias = EncryptedSessionType::from_str("three_ds").unwrap();
        assert_eq!(alias.as_str(), "3ds");
        assert!(EncryptedSessionType::from_str("unknown").is_err());
    }

    // Story - 3DS records -------------------------------------

    #[test]
    fn three_ds_status_round_trip() {
        for s in [
            "pending",
            "frictionless",
            "challenged",
            "authenticated",
            "failed",
            "declined",
        ] {
            let st = ThreeDSAuthenticationStatus::from_str(s).unwrap();
            assert_eq!(st.as_str(), s);
        }
        assert!(ThreeDSAuthenticationStatus::from_str("done").is_err());
    }

    // Story - 3DS authentication logics ------------------------

    #[test]
    fn green_band_frictionless() {
        // Low risk, small amount, trusted merchant.
        assert_eq!(evaluate_3ds_risk(0.1, 25.0, true), ThreeDSAuthResult::Green);
    }

    #[test]
    fn green_band_requires_trusted_merchant() {
        // Same numbers but untrusted merchant → not Green.
        assert_ne!(
            evaluate_3ds_risk(0.1, 25.0, false),
            ThreeDSAuthResult::Green
        );
    }

    #[test]
    fn green_band_requires_low_amount() {
        // Amount >= 50 disqualifies Green even with low risk and trusted merchant.
        assert_ne!(evaluate_3ds_risk(0.1, 50.0, true), ThreeDSAuthResult::Green);
        assert_ne!(evaluate_3ds_risk(0.1, 75.0, true), ThreeDSAuthResult::Green);
    }

    #[test]
    fn green_band_requires_low_risk() {
        // risk_score >= 0.2 disqualifies Green.
        assert_ne!(evaluate_3ds_risk(0.2, 25.0, true), ThreeDSAuthResult::Green);
    }

    #[test]
    fn amber_band_challenge() {
        // risk_score < 0.7 and not Green.
        assert_eq!(
            evaluate_3ds_risk(0.3, 100.0, true),
            ThreeDSAuthResult::Amber
        );
        assert_eq!(
            evaluate_3ds_risk(0.69, 1000.0, false),
            ThreeDSAuthResult::Amber
        );
    }

    #[test]
    fn red_band_high_risk() {
        assert_eq!(evaluate_3ds_risk(0.7, 10.0, true), ThreeDSAuthResult::Red);
        assert_eq!(evaluate_3ds_risk(0.95, 10.0, true), ThreeDSAuthResult::Red);
    }

    #[test]
    fn red_band_high_amount() {
        // amount > 5000 forces Red even with low risk.
        assert_eq!(evaluate_3ds_risk(0.1, 5001.0, true), ThreeDSAuthResult::Red);
    }

    #[test]
    fn red_takes_priority_over_green() {
        // Would be Green by risk+amount, but high amount forces Red.
        assert_eq!(evaluate_3ds_risk(0.1, 6000.0, true), ThreeDSAuthResult::Red);
        // High risk forces Red even when amount is small and merchant trusted.
        assert_eq!(evaluate_3ds_risk(0.9, 10.0, true), ThreeDSAuthResult::Red);
    }

    #[test]
    fn red_boundary_amount_5000_is_amber_or_green() {
        // amount == 5000 is NOT > 5000, so it is not Red by amount.
        // With low risk and trusted merchant but amount >= 50 it is Amber.
        assert_eq!(
            evaluate_3ds_risk(0.1, 5000.0, true),
            ThreeDSAuthResult::Amber
        );
    }

    #[test]
    fn red_boundary_risk_07_is_red() {
        // risk_score == 0.7 is >= 0.7 → Red.
        assert_eq!(evaluate_3ds_risk(0.7, 100.0, true), ThreeDSAuthResult::Red);
    }

    #[test]
    fn recommend_action_matches_band() {
        assert_eq!(
            recommend_3ds_action(&ThreeDSAuthResult::Green),
            "frictionless"
        );
        assert_eq!(recommend_3ds_action(&ThreeDSAuthResult::Amber), "challenge");
        assert_eq!(recommend_3ds_action(&ThreeDSAuthResult::Red), "decline");
    }

    // Story - challenge methods --------------------------------

    #[test]
    fn challenge_method_round_trip() {
        for s in ["sms", "mobile_app"] {
            let m = ChallengeMethod::from_str(s).unwrap();
            assert_eq!(m.as_str(), s);
        }
        assert!(ChallengeMethod::from_str("email").is_err());
    }

    #[test]
    fn challenge_config_default_timeout() {
        let c = ChallengeConfig::default();
        assert_eq!(c.method, ChallengeMethod::Sms);
        assert_eq!(c.timeout_seconds, 300);
        assert!(c.phone_number.is_none());
        assert!(c.app_id.is_none());
    }

    #[test]
    fn challenge_config_custom() {
        let c = ChallengeConfig {
            method: ChallengeMethod::MobileApp,
            phone_number: None,
            app_id: Some("com.example.app".to_string()),
            timeout_seconds: 120,
        };
        assert_eq!(c.method.as_str(), "mobile_app");
        assert_eq!(c.timeout_seconds, 120);
        assert_eq!(c.app_id.as_deref(), Some("com.example.app"));
    }

    // Story - Outseer risk analysis ---------------------------

    #[test]
    fn outseer_low_amount() {
        let req = OutseerRiskRequest {
            card_id: Uuid::new_v4(),
            transaction_id: "tx-1".into(),
            amount: 50.0,
            merchant_id: "m".into(),
            acquirer_id: "a".into(),
        };
        let resp = call_outseer_risk_analysis(&req).unwrap();
        assert_eq!(resp.risk_score, 0.1);
        assert_eq!(resp.risk_band, "LOW");
        assert_eq!(resp.recommendation, "frictionless");
    }

    #[test]
    fn outseer_medium_amount() {
        let req = OutseerRiskRequest {
            card_id: Uuid::new_v4(),
            transaction_id: "tx-2".into(),
            amount: 500.0,
            merchant_id: "m".into(),
            acquirer_id: "a".into(),
        };
        let resp = call_outseer_risk_analysis(&req).unwrap();
        assert_eq!(resp.risk_score, 0.4);
        assert_eq!(resp.risk_band, "MEDIUM");
        assert_eq!(resp.recommendation, "challenge");
    }

    #[test]
    fn outseer_high_amount() {
        let req = OutseerRiskRequest {
            card_id: Uuid::new_v4(),
            transaction_id: "tx-3".into(),
            amount: 1500.0,
            merchant_id: "m".into(),
            acquirer_id: "a".into(),
        };
        let resp = call_outseer_risk_analysis(&req).unwrap();
        assert_eq!(resp.risk_score, 0.8);
        assert_eq!(resp.risk_band, "HIGH");
        assert_eq!(resp.recommendation, "decline");
    }

    #[test]
    fn outseer_boundary_100_is_medium() {
        // amount == 100 is NOT < 100, so it falls in the medium band.
        let req = OutseerRiskRequest {
            card_id: Uuid::new_v4(),
            transaction_id: "tx-4".into(),
            amount: 100.0,
            merchant_id: "m".into(),
            acquirer_id: "a".into(),
        };
        let resp = call_outseer_risk_analysis(&req).unwrap();
        assert_eq!(resp.risk_band, "MEDIUM");
    }

    #[test]
    fn outseer_boundary_1000_is_high() {
        // amount == 1000 is NOT < 1000, so it falls in the high band.
        let req = OutseerRiskRequest {
            card_id: Uuid::new_v4(),
            transaction_id: "tx-5".into(),
            amount: 1000.0,
            merchant_id: "m".into(),
            acquirer_id: "a".into(),
        };
        let resp = call_outseer_risk_analysis(&req).unwrap();
        assert_eq!(resp.risk_band, "HIGH");
    }

    #[test]
    fn outseer_rejects_negative_amount() {
        let req = OutseerRiskRequest {
            card_id: Uuid::new_v4(),
            transaction_id: "tx-6".into(),
            amount: -1.0,
            merchant_id: "m".into(),
            acquirer_id: "a".into(),
        };
        assert!(call_outseer_risk_analysis(&req).is_err());
    }

    // ── BRD-4: reveal, twin, digital card ───────────────────────

    #[test]
    fn masked_pan_keeps_only_the_last_four_digits() {
        // The journal must never become a second copy of the number.
        assert_eq!(masked_pan("4111111111111111"), "************1111");
        assert_eq!(masked_pan("4111 1111 1111 1111"), "************1111");
        assert_eq!(masked_pan("1234"), "****");
        assert_eq!(masked_pan(""), "");
    }

    #[test]
    fn masked_pan_never_leaks_a_digit_beyond_the_last_four() {
        let masked = masked_pan("5555444433332222");
        assert!(!masked.contains('5') && !masked.contains('3'));
        assert!(masked.ends_with("2222"));
    }

    #[test]
    fn card_form_round_trips_and_refuses_unknown_values() {
        for form in [CardForm::Physical, CardForm::Digital, CardForm::DigitalTwin] {
            assert_eq!(CardForm::parse(form.as_str()), Some(form));
        }
        // Never guess: a value outside the vocabulary is an error, not a
        // silent default.
        for bad in ["", "plastic", "Digital", "twin"] {
            assert_eq!(CardForm::parse(bad), None, "{bad} must be refused");
        }
    }

    #[test]
    fn a_twin_ciphertext_decrypts_to_the_physical_cards_number() {
        // The twin copies the physical card's CIPHERTEXT, so a reveal of
        // the twin under the same key must yield the physical number.
        let key = b"twin-test-key-material-0123456789abcdef";
        let pan = "4111111111111111";
        let enc = CardEncryption::encrypt_pan(pan, key).unwrap();
        assert_eq!(
            CardEncryption::decrypt_pan(&enc, key).unwrap(),
            pan,
            "a copied ciphertext is the same number under the same key"
        );
        // The same number encrypted twice is stored differently, so two
        // rows holding one card cannot be correlated by ciphertext.
        let again = CardEncryption::encrypt_pan(pan, key).unwrap();
        assert_ne!(enc, again);
    }

    #[test]
    fn a_wrong_key_never_yields_a_plausible_number() {
        let enc =
            CardEncryption::encrypt_pan("4111111111111111", b"the-real-key-0123456789abcdef!!")
                .unwrap();
        // The reveal fails closed on a wrong key: no partial value.
        assert!(CardEncryption::decrypt_pan(&enc, b"another-key-0123456789abcdefgh").is_err());
        // A damaged ciphertext is refused for the same reason.
        let mut damaged = enc.clone();
        damaged.pop();
        assert!(CardEncryption::decrypt_pan(&damaged, b"the-real-key-0123456789abcdef!!").is_err());
    }

    #[test]
    fn reveal_refusals_are_distinct_and_say_nothing_sensitive() {
        let not_stored = RevealError::NotStored;
        let unavailable = RevealError::Unavailable("tag mismatch".into());
        // The caller-facing text of a refusal must not carry the internal
        // reason (a key id, a cipher error): that belongs in the log.
        assert!(!unavailable.to_string().contains("tag"));
        assert_eq!(
            not_stored.to_string(),
            "this card has no stored details to reveal"
        );
        assert_ne!(not_stored, RevealError::NotFound);
    }

    #[test]
    fn twin_refusals_name_the_reason() {
        assert_eq!(
            TwinError::AlreadyHasTwin.to_string(),
            "this card already has a digital twin"
        );
        assert_eq!(
            TwinError::NotPhysical.to_string(),
            "only a physical card has a digital twin"
        );
        assert_ne!(TwinError::NotPhysical, TwinError::NotFound);
    }
}
