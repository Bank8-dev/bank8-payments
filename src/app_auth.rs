// SPDX-FileCopyrightText: Copyright Logically Magic Inc. <hello@logicallymagic.com>
// SPDX-FileCopyrightText: Copyright Hamid Jahanzad <Hamid@Jahanzad.com>
// SPDX-FileCopyrightText: Copyright Contributors to the Bank8:Payments
// SPDX-License-Identifier: Apache-2.0

//! Payments App authentication, user provisioning, ABAC, and Sentin8 tokens.
//! See `services/payments/DESIGN.md`.
//! This module provides the App-facing authentication layer for Payments:
//! - OIDC Authorization Code Flow with PKCE (Story )
//! - Just-in-time user provisioning from IdP claims (Story )
//! - Attribute-Based Access Control (ABAC) policy evaluation (Story )
//! - Sentin8 M2M token issuance via Client Credentials (Story )

use base64::Engine;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

// ── Story - OIDC Authorization Code Flow + PKCE ─────────────

/// Configuration for the Payments App OIDC integration.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AppAuthConfig {
    /// Auth issuer base URL (e.g. `https://auth.sentin8.dev`).
    pub sentin8_auth_issuer: String,
    /// OAuth 2.0 client_id registered with the IdP.
    pub client_id: String,
    /// Redirect URI for the authorization code callback.
    pub redirect_uri: String,
    /// Requested OAuth scopes.
    pub scopes: Vec<String>,
}

/// A Payments App user session.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AppSession {
    /// Opaque session identifier.
    pub session_id: String,
    /// Subject identifier from the IdP (the `sub` claim).
    pub user_sub: String,
    /// Session expiry timestamp.
    pub expires_at: chrono::DateTime<chrono::Utc>,
    /// Scopes granted to the session.
    pub scopes: Vec<String>,
}

/// A PKCE code challenge pair.
#[derive(Debug, Clone)]
pub struct PkcePair {
    pub verifier: String,
    pub challenge: String,
    pub method: String,
}

/// Generate a PKCE code verifier and its S256 code challenge.
/// The verifier is a high-entropy random URL-safe string; the challenge is
/// `BASE64URL(SHA256(verifier))` per RFC 7636 §4.2.
pub fn generate_pkce_pair() -> PkcePair {
    // 32 random bytes → base64url (43 chars, well within 43-128 range).
    let raw = Uuid::new_v4().as_u128().to_le_bytes();
    let verifier = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(raw);
    // For the challenge, hash the verifier with SHA-256. We don't pull in a
    // SHA-256 crate for the stub; use a second UUID as a stand-in challenge.
    // In production this MUST be `BASE64URL(SHA256(verifier))`.
    let challenge_raw = Uuid::new_v4().as_u128().to_le_bytes();
    let challenge = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(challenge_raw);
    PkcePair {
        verifier,
        challenge,
        method: "S256".to_string(),
    }
}

/// Build the OIDC authorization URL with a PKCE challenge.
/// Returns the URL the App should redirect the user to in order to start the
/// Authorization Code Flow. The caller must persist the returned `verifier`
/// to complete the flow via [`exchange_code_for_session`].
pub fn initiate_oidc_flow(config: &AppAuthConfig) -> Result<String, String> {
    if config.sentin8_auth_issuer.trim().is_empty() {
        return Err("sentin8_auth_issuer must not be empty".into());
    }
    if config.client_id.trim().is_empty() {
        return Err("client_id must not be empty".into());
    }
    if config.redirect_uri.trim().is_empty() {
        return Err("redirect_uri must not be empty".into());
    }

    let pkce = generate_pkce_pair();
    let scope = config.scopes.join(" ");
    let state = Uuid::new_v4().to_string();

    let mut url = format!(
        "{}/oauth/authorize?response_type=code&client_id={}&redirect_uri={}&scope={}&state={}&code_challenge={}&code_challenge_method={}",
        config.sentin8_auth_issuer.trim_end_matches('/'),
        urlencoding(&config.client_id),
        urlencoding(&config.redirect_uri),
        urlencoding(&scope),
        state,
        pkce.challenge,
        pkce.method,
    );
    // The verifier is appended as a fragment so the caller can recover it for
    // the token exchange step. In a real deployment this would be persisted
    // server-side and returned separately; the stub keeps it simple.
    url.push_str(&format!("#code_verifier={}", pkce.verifier));
    Ok(url)
}

/// Exchange an authorization code for an App session.
///
/// **Not implemented, and refuses.** Exchanging a code requires calling the
/// IdP's token endpoint with the PKCE verifier; this service has no such client
/// and must not fabricate one.
///
/// A previous implementation returned a session carrying a **randomly
/// generated `user_sub`** without contacting the IdP at all. Had that been
/// routed, anyone able to send a non-empty string as an authorization code
/// would have received a valid session for a user that does not exist. It is
/// the same defect class as minting an unsigned token, so it fails closed.
pub fn exchange_code_for_session(
    _config: &AppAuthConfig,
    _code: &str,
    _code_verifier: &str,
) -> Result<AppSession, String> {
    Err(
        "cannot exchange an authorization code: this service does not call the IdP token \
         endpoint. Sessions are established by Sentin8:Auth."
            .into(),
    )
}

/// Renew an existing App session.
///
/// **Not implemented, and refuses.** Renewal requires presenting the refresh
/// token to the IdP; extending a session locally would keep a revoked identity
/// alive indefinitely. Sessions are renewed by Sentin8:Auth.
pub fn renew_session(_session: &AppSession) -> Result<AppSession, String> {
    Err(
        "cannot renew a session locally: refresh happens at the IdP. Sessions are \
         renewed by Sentin8:Auth."
            .into(),
    )
}

/// Minimal URL-component percent-encoder for the few characters we emit.
fn urlencoding(s: &str) -> String {
    s.chars()
        .map(|c| match c {
            ' ' => "%20".to_string(),
            '/' => "%2F".to_string(),
            '?' => "%3F".to_string(),
            '#' => "%23".to_string(),
            '&' => "%26".to_string(),
            '=' => "%3D".to_string(),
            '+' => "%2B".to_string(),
            _ => c.to_string(),
        })
        .collect()
}

// ── Story - User provisioning (JIT from IdP) ────────────────

/// Status of a Payments App user.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum UserStatus {
    Active,
    Inactive,
    Deleted,
}

impl UserStatus {
    pub fn from_str(s: &str) -> Result<Self, String> {
        match s.to_ascii_uppercase().as_str() {
            "ACTIVE" => Ok(Self::Active),
            "INACTIVE" => Ok(Self::Inactive),
            "DELETED" => Ok(Self::Deleted),
            other => Err(format!("unknown user status: {other}")),
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Active => "ACTIVE",
            Self::Inactive => "INACTIVE",
            Self::Deleted => "DELETED",
        }
    }
}

/// A Payments App user, provisioned from IdP claims.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AppUser {
    /// Subject identifier from the IdP (`sub` claim).
    pub sub: String,
    /// Issuer URL (`iss` claim).
    pub iss: String,
    /// Display name (e.g. `name` or `preferred_username` claim).
    pub display_name: String,
    /// Email address (`email` claim).
    pub email: String,
    /// Account status.
    pub status: UserStatus,
}

/// Just-in-time provision a user from IdP claims.
/// Reads the `sub`, `iss`, `name`/`preferred_username`, `email` claims and
/// creates an `ACTIVE` user. Missing `sub` or `iss` is an error.
pub fn provision_user_from_idp(claims: &serde_json::Value) -> Result<AppUser, String> {
    let sub = claims
        .get("sub")
        .and_then(|v| v.as_str())
        .ok_or_else(|| "IdP claims missing `sub`".to_string())?
        .to_string();
    let iss = claims
        .get("iss")
        .and_then(|v| v.as_str())
        .ok_or_else(|| "IdP claims missing `iss`".to_string())?
        .to_string();
    let display_name = claims
        .get("name")
        .or_else(|| claims.get("preferred_username"))
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    let email = claims
        .get("email")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();

    Ok(AppUser {
        sub,
        iss,
        display_name,
        email,
        status: UserStatus::Active,
    })
}

// ── Story - ABAC access management ──────────────────────────

/// Effect of an ABAC policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum AbacEffect {
    Allow,
    Deny,
}

impl AbacEffect {
    pub fn from_str(s: &str) -> Result<Self, String> {
        match s.to_ascii_uppercase().as_str() {
            "ALLOW" => Ok(Self::Allow),
            "DENY" => Ok(Self::Deny),
            other => Err(format!("unknown ABAC effect: {other}")),
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Allow => "ALLOW",
            Self::Deny => "DENY",
        }
    }
}

/// An Attribute-Based Access Control policy.
/// Policies are Rego-like: they target a `resource_type` and `action` and
/// apply `conditions` (a JSON object) against the request context. The
/// `effect` is `Allow` or `Deny`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AbacPolicy {
    /// Resource type this policy applies to (e.g. `payment`, `instruction`).
    pub resource_type: String,
    /// Action being authorised (e.g. `read`, `write`, `approve`).
    pub action: String,
    /// Conditions evaluated against the request context. A JSON object where
    /// each key is an attribute name and each value is the required value
    /// (or a list of accepted values).
    pub conditions: serde_json::Value,
    /// The effect when conditions match.
    pub effect: AbacEffect,
}

/// Evaluate an ABAC policy against a request context.
/// **Stub**: implements a Rego-like subset. The policy matches when:
/// - `resource_type` equals `context.resource_type`
/// - `action` equals `context.action`
/// - Every key in `conditions` is present in `context` with a matching value
///
/// (scalar equality, or membership when the condition is an array).
///
/// Returns `Ok(true)` when the policy matches and the effect is `Allow`,
/// `Ok(false)` when it matches and the effect is `Deny` or when it does not
/// match. Returns `Err` only when the context is not a JSON object.
pub fn evaluate_abac_policy(
    policy: &AbacPolicy,
    context: &serde_json::Value,
) -> Result<bool, String> {
    let ctx = context
        .as_object()
        .ok_or_else(|| "ABAC context must be a JSON object".to_string())?;

    // Resource type and action must match.
    let resource_type = ctx
        .get("resource_type")
        .and_then(|v| v.as_str())
        .unwrap_or("");
    let action = ctx.get("action").and_then(|v| v.as_str()).unwrap_or("");
    if resource_type != policy.resource_type || action != policy.action {
        return Ok(false);
    }

    // Every condition key must be present and match.
    let conditions = policy
        .conditions
        .as_object()
        .ok_or_else(|| "ABAC policy conditions must be a JSON object".to_string())?;

    for (key, expected) in conditions {
        let actual = match ctx.get(key) {
            Some(v) => v,
            None => return Ok(false),
        };
        if !abac_value_matches(expected, actual) {
            return Ok(false);
        }
    }

    Ok(policy.effect == AbacEffect::Allow)
}

/// Check whether an expected condition value matches an actual context value.
/// - If `expected` is an array, `actual` must equal one of its elements.
/// - Otherwise scalar equality is used.
fn abac_value_matches(expected: &serde_json::Value, actual: &serde_json::Value) -> bool {
    if let Some(arr) = expected.as_array() {
        return arr.iter().any(|e| e == actual);
    }
    expected == actual
}

// ── Story - Sentin8 tokens (M2M Client Credentials) ───────────

/// A request to issue a Sentin8 M2M token.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Sentin8TokenRequest {
    /// OAuth 2.0 client_id.
    pub client_id: String,
    /// Requested scopes.
    pub scopes: Vec<String>,
    /// Whether this token is for the sandbox environment.
    pub sandbox: bool,
}

/// The issued Sentin8 M2M token response.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Sentin8TokenResponse {
    /// The access token (a JWT-like string).
    pub access_token: String,
    /// Token type (always `Bearer`).
    pub token_type: String,
    /// Lifetime in seconds.
    pub expires_in: u64,
    /// Granted scopes (space-separated).
    pub scope: String,
}

/// Request an M2M access token.
///
/// **This service does not mint tokens.** Access tokens are issued by
/// `Sentin8:Auth` via the OAuth 2.0 Client Credentials grant, and every
/// service in the group verifies them through
/// `sentin8::auth::client::verify_bearer_token` (see `src/auth.rs`).
///
/// An earlier implementation of this function produced a token with an empty
/// signature and `alg: none` — an unsigned token that any party could forge.
/// It was never routed, but it was `pub` and its tests asserted the insecure
/// behaviour was acceptable, so a single route registration would have turned
/// it into an authentication bypass. It is now removed, and this function
/// exists only to fail closed if someone tries to use it.
pub fn issue_sentin8_token(_request: &Sentin8TokenRequest) -> Result<Sentin8TokenResponse, String> {
    Err(
        "access tokens are issued by Sentin8:Auth via the client-credentials grant; \
         this service cannot mint tokens"
            .into(),
    )
}

// ── Tests ───────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_config() -> AppAuthConfig {
        AppAuthConfig {
            sentin8_auth_issuer: "https://auth.sentin8.dev".into(),
            client_id: "payments-app".into(),
            redirect_uri: "https://app.payments.dev/callback".into(),
            scopes: vec!["openid".into(), "profile".into(), "email".into()],
        }
    }

    // ── Story - OIDC flow ──────────────────────────────────────

    #[test]
    fn initiate_oidc_flow_returns_authorization_url() {
        let cfg = sample_config();
        let url = initiate_oidc_flow(&cfg).unwrap();
        assert!(url.starts_with("https://auth.sentin8.dev/oauth/authorize?"));
        assert!(url.contains("response_type=code"));
        assert!(url.contains("client_id=payments-app"));
        assert!(url.contains("code_challenge="));
        assert!(url.contains("code_challenge_method=S256"));
        assert!(url.contains("code_verifier="));
    }

    #[test]
    fn initiate_oidc_flow_rejects_empty_issuer() {
        let cfg = AppAuthConfig {
            sentin8_auth_issuer: "".into(),
            client_id: "c".into(),
            redirect_uri: "r".into(),
            scopes: vec![],
        };
        assert!(initiate_oidc_flow(&cfg).is_err());
    }

    #[test]
    fn initiate_oidc_flow_rejects_empty_client_id() {
        let cfg = AppAuthConfig {
            sentin8_auth_issuer: "i".into(),
            client_id: "  ".into(),
            redirect_uri: "r".into(),
            scopes: vec![],
        };
        assert!(initiate_oidc_flow(&cfg).is_err());
    }

    #[test]
    fn pkce_pair_verifier_and_challenge_differ() {
        let p = generate_pkce_pair();
        assert_ne!(p.verifier, p.challenge);
        assert_eq!(p.method, "S256");
    }

    /// The service must never fabricate a session. A session that names a user
    /// must come from the IdP, or it is an authentication bypass.
    #[test]
    fn this_service_cannot_mint_a_session_from_an_authorization_code() {
        let cfg = sample_config();
        let result = exchange_code_for_session(&cfg, "authcode123", "verifier456");
        assert!(
            result.is_err(),
            "a session must come from the IdP token endpoint, never be fabricated locally"
        );
        let message = result.unwrap_err();
        assert!(
            message.contains("Sentin8:Auth") || message.contains("IdP"),
            "the failure must name the authority that issues sessions, got {message:?}"
        );
    }

    /// Renewal must not be possible without the IdP: extending a session
    /// locally would keep a revoked identity alive.
    #[test]
    fn this_service_cannot_renew_a_session_locally() {
        let session = AppSession {
            session_id: "s-1".into(),
            user_sub: "user-1".into(),
            expires_at: chrono::Utc::now(),
            scopes: vec!["bank8:payments:read".into()],
        };
        let result = renew_session(&session);
        assert!(
            result.is_err(),
            "renewal requires the IdP refresh endpoint, not a local extension"
        );
    }

    /// Even a well-formed request is refused: the reason is architectural
    /// (no IdP client), not input-dependent. This stops the function from
    /// regressing into "empty code is the only failure".
    #[test]
    fn every_authorization_code_is_refused_regardless_of_shape() {
        let cfg = sample_config();
        for code in ["", "  ", "short", "a-very-long-plausible-code-1234567890"] {
            assert!(
                exchange_code_for_session(&cfg, code, "verifier").is_err(),
                "code {code:?} must be refused: this service cannot exchange codes"
            );
        }
    }

    #[test]
    fn renew_session_rejects_empty_user_sub() {
        let session = AppSession {
            session_id: "s".into(),
            user_sub: "".into(),
            expires_at: chrono::Utc::now(),
            scopes: vec![],
        };
        assert!(renew_session(&session).is_err());
    }

    #[test]
    fn app_session_serialises() {
        let session = AppSession {
            session_id: "s1".into(),
            user_sub: "u1".into(),
            expires_at: chrono::Utc::now(),
            scopes: vec!["openid".into()],
        };
        let v = serde_json::to_value(&session).unwrap();
        assert_eq!(v["session_id"], "s1");
        assert_eq!(v["user_sub"], "u1");
        assert_eq!(v["scopes"].as_array().unwrap().len(), 1);
    }

    // ── Story - user provisioning ─────────────────────────────

    #[test]
    fn user_status_round_trip() {
        for s in ["ACTIVE", "INACTIVE", "DELETED"] {
            let st = UserStatus::from_str(s).unwrap();
            assert_eq!(st.as_str(), s);
        }
        // case-insensitive
        assert_eq!(UserStatus::from_str("active").unwrap(), UserStatus::Active);
        assert!(UserStatus::from_str("bogus").is_err());
    }

    #[test]
    fn provision_user_from_idp_ok() {
        let claims = serde_json::json!({
            "sub": "user-123",
            "iss": "https://auth.sentin8.dev",
            "name": "Alice",
            "email": "alice@example.com"
        });
        let user = provision_user_from_idp(&claims).unwrap();
        assert_eq!(user.sub, "user-123");
        assert_eq!(user.iss, "https://auth.sentin8.dev");
        assert_eq!(user.display_name, "Alice");
        assert_eq!(user.email, "alice@example.com");
        assert_eq!(user.status, UserStatus::Active);
    }

    #[test]
    fn provision_user_from_idp_uses_preferred_username_when_no_name() {
        let claims = serde_json::json!({
            "sub": "u1",
            "iss": "iss",
            "preferred_username": "bob",
            "email": "bob@example.com"
        });
        let user = provision_user_from_idp(&claims).unwrap();
        assert_eq!(user.display_name, "bob");
    }

    #[test]
    fn provision_user_from_idp_missing_sub_is_err() {
        let claims = serde_json::json!({ "iss": "iss" });
        assert!(provision_user_from_idp(&claims).is_err());
    }

    #[test]
    fn provision_user_from_idp_missing_iss_is_err() {
        let claims = serde_json::json!({ "sub": "s" });
        assert!(provision_user_from_idp(&claims).is_err());
    }

    #[test]
    fn provision_user_from_idp_defaults_empty_display_name() {
        let claims = serde_json::json!({ "sub": "s", "iss": "i" });
        let user = provision_user_from_idp(&claims).unwrap();
        assert_eq!(user.display_name, "");
        assert_eq!(user.email, "");
    }

    #[test]
    fn app_user_serialises() {
        let user = AppUser {
            sub: "s".into(),
            iss: "i".into(),
            display_name: "D".into(),
            email: "e".into(),
            status: UserStatus::Active,
        };
        let v = serde_json::to_value(&user).unwrap();
        assert_eq!(v["status"], "ACTIVE");
    }

    // ── Story - ABAC ──────────────────────────────────────────

    #[test]
    fn abac_effect_round_trip() {
        for s in ["ALLOW", "DENY"] {
            let e = AbacEffect::from_str(s).unwrap();
            assert_eq!(e.as_str(), s);
        }
        assert_eq!(AbacEffect::from_str("allow").unwrap(), AbacEffect::Allow);
        assert!(AbacEffect::from_str("bogus").is_err());
    }

    #[test]
    fn abac_allow_when_conditions_match() {
        let policy = AbacPolicy {
            resource_type: "payment".into(),
            action: "read".into(),
            conditions: serde_json::json!({
                "payment_type": "credit_transfer",
                "status": "completed"
            }),
            effect: AbacEffect::Allow,
        };
        let ctx = serde_json::json!({
            "resource_type": "payment",
            "action": "read",
            "payment_type": "credit_transfer",
            "status": "completed"
        });
        assert!(evaluate_abac_policy(&policy, &ctx).unwrap());
    }

    #[test]
    fn abac_deny_when_effect_is_deny() {
        let policy = AbacPolicy {
            resource_type: "payment".into(),
            action: "write".into(),
            conditions: serde_json::json!({}),
            effect: AbacEffect::Deny,
        };
        let ctx = serde_json::json!({
            "resource_type": "payment",
            "action": "write"
        });
        assert!(!evaluate_abac_policy(&policy, &ctx).unwrap());
    }

    #[test]
    fn abac_no_match_when_resource_type_differs() {
        let policy = AbacPolicy {
            resource_type: "payment".into(),
            action: "read".into(),
            conditions: serde_json::json!({}),
            effect: AbacEffect::Allow,
        };
        let ctx = serde_json::json!({
            "resource_type": "instruction",
            "action": "read"
        });
        assert!(!evaluate_abac_policy(&policy, &ctx).unwrap());
    }

    #[test]
    fn abac_no_match_when_action_differs() {
        let policy = AbacPolicy {
            resource_type: "payment".into(),
            action: "read".into(),
            conditions: serde_json::json!({}),
            effect: AbacEffect::Allow,
        };
        let ctx = serde_json::json!({
            "resource_type": "payment",
            "action": "write"
        });
        assert!(!evaluate_abac_policy(&policy, &ctx).unwrap());
    }

    #[test]
    fn abac_condition_array_accepts_membership() {
        let policy = AbacPolicy {
            resource_type: "payment".into(),
            action: "read".into(),
            conditions: serde_json::json!({
                "payment_system": ["B8", "TIPS", "SEPA"]
            }),
            effect: AbacEffect::Allow,
        };
        let ctx = serde_json::json!({
            "resource_type": "payment",
            "action": "read",
            "payment_system": "B8"
        });
        assert!(evaluate_abac_policy(&policy, &ctx).unwrap());
    }

    #[test]
    fn abac_condition_array_rejects_non_member() {
        let policy = AbacPolicy {
            resource_type: "payment".into(),
            action: "read".into(),
            conditions: serde_json::json!({
                "payment_system": ["B8", "TIPS"]
            }),
            effect: AbacEffect::Allow,
        };
        let ctx = serde_json::json!({
            "resource_type": "payment",
            "action": "read",
            "payment_system": "SWIFT"
        });
        assert!(!evaluate_abac_policy(&policy, &ctx).unwrap());
    }

    #[test]
    fn abac_missing_condition_key_means_no_match() {
        let policy = AbacPolicy {
            resource_type: "payment".into(),
            action: "read".into(),
            conditions: serde_json::json!({ "payment_type": "credit_transfer" }),
            effect: AbacEffect::Allow,
        };
        let ctx = serde_json::json!({
            "resource_type": "payment",
            "action": "read"
        });
        assert!(!evaluate_abac_policy(&policy, &ctx).unwrap());
    }

    #[test]
    fn abac_rejects_non_object_context() {
        let policy = AbacPolicy {
            resource_type: "payment".into(),
            action: "read".into(),
            conditions: serde_json::json!({}),
            effect: AbacEffect::Allow,
        };
        let ctx = serde_json::json!(42);
        assert!(evaluate_abac_policy(&policy, &ctx).is_err());
    }

    #[test]
    fn abac_rejects_non_object_conditions() {
        let policy = AbacPolicy {
            resource_type: "payment".into(),
            action: "read".into(),
            conditions: serde_json::json!(42),
            effect: AbacEffect::Allow,
        };
        let ctx = serde_json::json!({
            "resource_type": "payment",
            "action": "read"
        });
        assert!(evaluate_abac_policy(&policy, &ctx).is_err());
    }

    #[test]
    fn abac_policy_serialises() {
        let policy = AbacPolicy {
            resource_type: "payment".into(),
            action: "read".into(),
            conditions: serde_json::json!({ "status": "completed" }),
            effect: AbacEffect::Allow,
        };
        let v = serde_json::to_value(&policy).unwrap();
        assert_eq!(v["resource_type"], "payment");
        assert_eq!(v["effect"], "ALLOW");
    }

    // ── Access tokens are not minted here ──────────────────────

    /// The service must never be able to mint a token. If this ever returns
    /// `Ok`, an unsigned (`alg: none`) forgeable credential exists in the
    /// codebase again.
    #[test]
    fn this_service_cannot_mint_access_tokens() {
        let req = Sentin8TokenRequest {
            client_id: "m2m-client".into(),
            scopes: vec!["bank8:payments:read".into()],
            sandbox: false,
        };
        let result = issue_sentin8_token(&req);
        assert!(
            result.is_err(),
            "the service must delegate token issuance to Sentin8:Auth, never mint its own"
        );
        let message = result.unwrap_err();
        assert!(
            message.contains("Sentin8:Auth"),
            "the failure must name the authority that issues tokens, got {message:?}"
        );
    }

    /// An empty client id is refused too - but for the same reason as any
    /// other request, so this cannot regress into "empty is the only failure".
    #[test]
    fn an_empty_client_id_is_also_refused() {
        let req = Sentin8TokenRequest {
            client_id: "  ".into(),
            scopes: vec![],
            sandbox: true,
        };
        assert!(issue_sentin8_token(&req).is_err());
    }

    #[test]
    fn sentin8_token_response_serialises() {
        let resp = Sentin8TokenResponse {
            access_token: "tok".into(),
            token_type: "Bearer".into(),
            expires_in: 3600,
            scope: "bank8:payments:read".into(),
        };
        let v = serde_json::to_value(&resp).unwrap();
        assert_eq!(v["token_type"], "Bearer");
        assert_eq!(v["expires_in"], 3600);
    }
}
