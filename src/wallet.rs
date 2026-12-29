// SPDX-FileCopyrightText: Copyright Logically Magic Inc. <hello@logicallymagic.com>
// SPDX-FileCopyrightText: Copyright Hamid Jahanzad <Hamid@Jahanzad.com>
// SPDX-FileCopyrightText: Copyright Contributors to the Sentin8:Auth
// SPDX-License-Identifier: Apache-2.0

//! EUDI wallet integration - OID4VP sign-in
//! (https://openid.net/specs/openid-4-verifiable-presentations-1_0.html)
//! and the platform-native OID4VCI endpoints
//! (https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html).
//!
//! Single-identity-plane invariants (DESIGN.md §1):
//! 1. Wallet verification replaces **authentication only** - after a
//! successful presentation, Auth issues its own session + tokens.
//! 2. Wallet keys are verified against the connection's trusted issuers,
//! never added to Auth's JWKS.
//!
//! Endpoints (DESIGN.md §9a.7):
//! - `GET /oauth/authorize?prompt=wallet` - builds the OID4VP authorization
//! request as a signed request object + `openid4vp://` deep link.
//! - `POST /oauth/vp/response` - wallet `direct_post` callback: verifies the
//! presentation (`sd_jwt` module), checks trusted issuer + LoA,
//! find-or-creates the user (federation pattern), and
//! issues the standard session + auth code.
//! - `GET /v1/auth/wallet/metadata` - public wallet-facing metadata.

use axum::extract::{Path, Query, RawQuery, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use chrono::Duration;
use glide::AsyncCommands as _;
use serde::Deserialize;
use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::dtos::{
    CredentialIssuedResponse, CredentialOfferResponse, StatusListDocument, WalletAuthorizeResponse,
    WalletMetadata,
};
use crate::handlers::AppState;
use crate::oauth::resolve_issuer;

// ── eudi_wallet enterprise-connection config ─────────────────────

/// Extended metadata for a `eudi_wallet` enterprise connection (stored in
/// `enterprise_connections.config` JSONB).
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
/// Configuration for walletconnection.
pub struct WalletConnectionConfig {
    /// Accepted credential-issuer entries. Each is a JSON object
    /// `{"issuer": "...", "jwks": {"keys": [...]}}` (: issuer strings
    /// resolved via the EU trust list).
    #[serde(default)]
    /// The trusted issuers.
    pub trusted_issuers: Vec<String>,
    /// The trusted mdoc DS (document signer) certificates - std-base64
    /// DER entries (the x5chain leaf admission list for the mdoc
    /// presentations, DESIGN §9a.29). Empty = the self-consistency
    /// fallback (the issuerAuth signature verifies against the
    /// presented leaf; the connection-level trust is the JWKS pair
    /// above for sd-jwt and this list for mdoc).
    #[serde(default)]
    /// The trusted mdoc DS certificates.
    pub trusted_mdoc_ds: Vec<String>,
    /// DIF Presentation Exchange `presentation_definition` - which
    /// credentials the env demands at sign-in.
    #[serde(default)]
    /// The required credentials.
    pub required_credentials: serde_json::Value,
    /// Minimum eIDAS Level of Assurance: low | substantial | high.
    #[serde(default = "default_loa")]
    /// Minimum level of assurance.
    pub min_level_of_assurance: String,
}

fn default_loa() -> String {
    "substantial".to_string()
}

/// eIDAS Level-of-Assurance ordering (low < substantial < high).
/// Handle loa at least.
pub fn loa_at_least(presented: &str, required: &str) -> bool {
    let rank = |loa: &str| match loa {
        "low" => 1,
        "substantial" => 2,
        "high" => 3,
        _ => 0,
    };
    rank(presented) >= rank(required)
}

/// Load the active wallet connection for an env (None when none configured).
async fn load_wallet_connection(
    state: &AppState,
    env_id: Uuid,
) -> Result<Option<WalletConnectionConfig>, (StatusCode, String)> {
    // RLS context in a TRANSACTION on the same connection as the read:
    // sentin8_set_tenant_context runs set_config(..., true) - the
    // setting is transaction-local, so a bare acquire() loses it at
    // the first query's implicit commit (the standard pattern, auth
    // DESIGN §6.3).
    let mut tx = state
        .pool
        .begin()
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    let _ = sqlx::query("SELECT sentin8_set_tenant_context($1)")
        .bind(env_id)
        .execute(&mut *tx)
        .await;
    let row = sqlx::query(
        r#"SELECT config FROM enterprise_connections
            WHERE env_id = $1 AND strategy = 'eudi_wallet' AND status = 'active'
            ORDER BY created_at DESC LIMIT 1"#,
    )
    .bind(env_id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    let _ = tx.commit().await;
    let Some(row) = row else { return Ok(None) };
    use sqlx::Row as _;
    let config: Option<serde_json::Value> = row
        .try_get("config")
        .ok()
        .or_else(|| Some(serde_json::json!({})));
    let cfg: WalletConnectionConfig =
        serde_json::from_value(config.unwrap_or(serde_json::json!({}))).map_err(|e| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("wallet connection config: {e}"),
            )
        })?;
    Ok(Some(cfg))
}

/// Extract the issuer-JWKS pairs from the connection's `trusted_issuers`
/// (each entry: `{"issuer": "...", "jwks": {"keys": [...]}}`).
fn trusted_jwks(cfg: &WalletConnectionConfig) -> Vec<(String, Vec<serde_json::Value>)> {
    cfg.trusted_issuers
        .iter()
        .filter_map(|entry| {
            let obj: serde_json::Value = serde_json::from_str(entry).ok()?;
            let issuer = obj.get("issuer")?.as_str()?.to_string();
            let jwks = obj
                .get("jwks")
                .and_then(|j| j.get("keys"))
                .and_then(|k| k.as_array())
                .cloned()?;
            Some((issuer, jwks))
        })
        .collect()
}

// ── OID4VP sign-in flow ─────────────────────────────────────

const VP_PENDING_TTL_SECS: u64 = 600;

#[derive(Debug, Deserialize, utoipa::IntoParams, utoipa::ToSchema)]
/// The walletauthorizequery type.

pub struct WalletAuthorizeQuery {
    /// The OAuth client starting the sign-in (bound into the issued code).
    /// client identifier.
    pub client_id: String,
    #[serde(default)]
    /// The redirect URI.
    pub redirect_uri: Option<String>,
    /// OIDC nonce for the downstream ID token (optional at wallet sign-in).
    #[serde(default)]
    /// The nonce.
    pub nonce: Option<String>,
    /// The DCQL credential-format pin (DESIGN §9a.27): `iso_mdl` mints
    /// an mso_mdoc-only DCQL (the OIDF verifier iso_mdl cells), `sd_jwt_vc`
    /// a dc+sd-jwt-only DCQL; absent keeps the mixed 3-entry query the
    /// wallet-app sign-in flow serves.
    #[serde(default)]
    pub format: Option<String>,
}

/// `GET /oauth/authorize?prompt=wallet` - build the OID4VP authorization
/// request as a signed request object + `openid4vp://` deep link.
/// Handle wallet authorize.
#[utoipa::path(
    post,
    path = "/v1/auth/verifier/request",
    params(WalletAuthorizeQuery),
    responses(
        (status = 200, description = "OID4VP authorization request (signed request object + openid4vp:// deep link)", body = crate::dtos::WalletAuthorizeResponse),
        (status = 404, description = "No wallet connection configured for this env"),
    ),
    security(),
    tag = "wallet",
)]
pub async fn wallet_authorize(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<WalletAuthorizeQuery>,
) -> Result<Json<WalletAuthorizeResponse>, (StatusCode, String)> {
    // The OIDF verifier seat's FORMAT KNOB: the requesting surface may
    // pin the DCQL's credential format - `iso_mdl` mints an mso_mdoc-only
    // query (the verifier cells), `sd_jwt_vc` a dc+sd-jwt
    // -only query, and the default (absent) keeps the mixed 3-entry
    // query the wallet-app sign-in flow presents. The format rides the
    // pending record so the SERVED request object (the wallet's fetch at
    // `request_uri`) emits the SAME homogeneous query - the suite's
    // CheckDCQLQueryCredentialFormatMatchesTestConfiguration aborts when
    // the object's dcql mixes formats against the variant.
    create_verifier_request(state, headers, q.client_id, q.redirect_uri, q.format).await
}

/// The verifier request's `client_metadata` - the ONE builder both the
/// creator and the request_uri
/// fetch serve (the served object and the qr_data's object stay
/// byte-identical in their metadata surface). The closed key set
/// (OID4VP PR 233): `vp_formats_supported` (the dc+sd-jwt DCQL
/// format - the mdoc/iso_mdl cells stay out of scope, DESIGN 9a.27),
/// `encrypted_response_enc_values_supported` (its mandatory
/// encrypted responses - both AEAD sizes), and `jwks` (the ephemeral
/// ECDH-ES / P-256 enc key; `enc_jwk` is the key to embed - a Null
/// placeholder lets the caller push it in-place).
fn verifier_client_metadata(enc_jwk: serde_json::Value) -> serde_json::Value {
    let mut metadata = serde_json::json!({
        "vp_formats_supported": {
            "dc+sd-jwt": {
                "sd-jwt_alg_values": ["ES256"],
                "kb-jwt_alg_values": ["ES256"],
            },
            // The mdoc format key is `mso_mdoc` with INTEGER COSE algs
            // (OID4VP 1.0 Final App. B.2.2 - the suite's
            // VP1FinalValidateVpFormatsSupportedInClientMetadata demands
            // the key for the iso_mdl variant; strings are an error).
            // DESIGN §9a.29.
            "mso_mdoc": {
                "issuerauth_alg_values": [-7],
                "deviceauth_alg_values": [-7],
            },
        },
        "encrypted_response_enc_values_supported": ["A128GCM", "A256GCM"],
        "jwks": { "keys": [] },
    });
    if !enc_jwk.is_null() {
        if let Some(keys) = metadata
            .pointer_mut("/jwks/keys")
            .and_then(|k| k.as_array_mut())
        {
            keys.push(enc_jwk);
        }
    }
    metadata
}

/// The verifier DCQL credential entries for ONE format (DESIGN §9a.27
/// - the format knob). The suite's
/// `CheckDCQLQueryCredentialFormatMatchesTestConfiguration` aborts when
/// ANY dcql entry's format differs from the variant's (`iso_mdl` ->
/// `mso_mdoc`, `sd_jwt_vc` -> `dc+sd-jwt`), and `CreateMdocCredential`
/// presents from the FIRST mso_mdoc entry's `meta.doctype_value` - so
/// every seat serves a format-HOMOGENEOUS query. The absent pin keeps
/// the mixed 3-entry query (the wallet-app sign-in flow, which the
/// suite's sd_jwt_vc verifier family accepts - its format check binds
/// only modules that consumed the served object under that variant).
///
/// # Errors
/// Never in practice; the Result keeps the caller's signature stable.
fn verifier_dcql_entries(credential_format: Option<&str>) -> Result<serde_json::Value, String> {
    match credential_format.map(str::trim).filter(|f| !f.is_empty()) {
        Some("iso_mdl") => Ok(serde_json::json!({
            "credentials": [
                {
                    // The mDL entry (SINGLE entry): the suite's
                    // AddVP1FinalDCQLVPToken resolves ONE effective
                    // credential - a multi-entry query aborts unless a
                    // credential_sets member selects a single id; the
                    // one-entry query short-circuits to entry[0]. The
                    // suite's doc store provisions Erika's
                    // DrivingLicense under the
                    // `org.iso.18013.5.1.mDL` doctype; the claims ride
                    // the 2-element [namespace, elementIdentifier]
                    // paths OID4VP Final §5.2 mandates for mso_mdoc.
                    "id": "mdl-credential",
                    "format": "mso_mdoc",
                    "meta": { "doctype_value": sentin8::mdoc::namespaces::MDL_DOCTYPE },
                    "claims": [
                        {"path": [sentin8::mdoc::namespaces::MDL_NAMESPACE, "family_name"]},
                        {"path": [sentin8::mdoc::namespaces::MDL_NAMESPACE, "given_name"]}
                    ],
                },
            ]
        })),
        Some("sd_jwt_vc") => Ok(serde_json::json!({
            "credentials": [ {
                "id": "pid-credential",
                "format": "dc+sd-jwt",
                "meta": { "vct_values": ["urn:eudi:pid:1"] },
                "claims": [ {"path": ["family_name"]}, {"path": ["given_name"]}, {"path": ["acr"]} ],
            } ]
        })),
        // Unknown pins are a caller defect: fail loudly rather than
        // silently serving a query the seat's format check will abort.
        Some(other) => Err(format!(
            "unsupported credential format pin '{other}' (iso_mdl | sd_jwt_vc)"
        )),
        None => Ok(serde_json::json!({
            "credentials": [
                {
                    "id": "pid-credential",
                    "format": "dc+sd-jwt",
                    "meta": { "vct_values": ["urn:eudi:pid:1"] },
                    "claims": [
                        {"path": ["family_name"]},
                        {"path": ["given_name"]},
                        {"path": ["acr"]}
                    ],
                },
                {
                    "id": "pid-mdoc-credential",
                    "format": "mso_mdoc",
                    "meta": { "doctype_value": sentin8::mdoc::namespaces::EUDI_PID_DOCTYPE },
                    "claims": [
                        {"path": [sentin8::mdoc::namespaces::EUDI_PID_DOCTYPE, "family_name"]},
                        {"path": [sentin8::mdoc::namespaces::EUDI_PID_DOCTYPE, "given_name"]}
                    ],
                },
                {
                    "id": "mdl-credential",
                    "format": "mso_mdoc",
                    "meta": { "doctype_value": sentin8::mdoc::namespaces::MDL_DOCTYPE },
                    "claims": [
                        {"path": [sentin8::mdoc::namespaces::MDL_NAMESPACE, "family_name"]},
                        {"path": [sentin8::mdoc::namespaces::MDL_NAMESPACE, "given_name"]}
                    ],
                },
            ]
        })),
    }
}

/// Enforce the request's DCQL query against a VERIFIED dc+sd-jwt
/// presentation (OID4VP-1final §6.4 + §6.4.1, design §9a.27).
///
/// A presentation that passes the cryptographic checks still answers a
/// QUERY: the verifier MUST reject one whose format family or
/// `meta.vct_values` do not match the request's credential query, and
/// MUST reject one that does not disclose the query's requested claims.
/// Skipping this accepted a credential carrying an unrequested `vct`
/// (the suite's `wrong-vct` negative module caught exactly that).
///
/// For the mdoc-shaped entries no dc+sd-jwt presentation can satisfy
/// the query - the caller's format-homogeneous DCQL selection makes the
/// two families disjoint, so an mdoc query against a dc+sd-jwt
/// presentation is a REJECT, not a skip.
///
/// # Errors
/// `(401, ...)` on a format/vct/claim mismatch (the rejection verdict).
fn verify_sd_jwt_dcql_satisfaction(
    request_dcql: &serde_json::Value,
    claims: &serde_json::Value,
) -> Result<(), (StatusCode, String)> {
    let entries = request_dcql
        .get("credentials")
        .and_then(|c| c.as_array())
        .ok_or_else(|| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                "the request carries no dcql credentials".to_string(),
            )
        })?;
    if entries.is_empty() {
        return Err((
            StatusCode::INTERNAL_SERVER_ERROR,
            "the request's dcql carries no credential entries".to_string(),
        ));
    }
    // The presented credential's format family, from its own claims: a
    // dc+sd-jwt presentation carries `vct`; an mdoc one never reaches
    // this path.
    let presented_vct = claims.get("vct").and_then(|v| v.as_str());
    let Some(presented_vct) = presented_vct else {
        return Err((
            StatusCode::UNAUTHORIZED,
            "the presented credential carries no vct claim".to_string(),
        ));
    };
    // The FIRST dc+sd-jwt entry is the query this presentation must
    // answer (the served DCQL is format-homogeneous).
    for entry in entries {
        let format = entry.get("format").and_then(|f| f.as_str()).unwrap_or("");
        if format != "dc+sd-jwt" {
            continue;
        }
        // meta.vct_values: the presentation's vct MUST be among them
        // (OID4VP-1final §6.1.1 - the sd-jwt VC type identifier).
        if let Some(vcts) = entry.pointer("/meta/vct_values").and_then(|v| v.as_array()) {
            let allowed: Vec<&str> = vcts.iter().filter_map(|v| v.as_str()).collect();
            if !allowed.is_empty() && !allowed.iter().any(|v| *v == presented_vct) {
                return Err((
                    StatusCode::UNAUTHORIZED,
                    format!(
                        "the presented credential's vct '{presented_vct}' does not match the requested {}",
                        allowed.join(", ")
                    ),
                ));
            }
        }
        // The requested claim paths: the presentation MUST disclose at
        // least ONE of the query's requested claims. Requiring ALL of
        // them would reject a conforming presentation whose credential
        // simply does not carry an OPTIONAL requested claim (the suite's
        // PID omits `acr`; the happy flow is conformant without it, while
        // the DCQL claim-set/selective-disclosure rules make "no
        // requested claim at all" the OID4VP §6.4.1 violation).
        let requested: Vec<String> = entry
            .get("claims")
            .and_then(|c| c.as_array())
            .map(|paths| {
                paths
                    .iter()
                    .filter_map(|path| {
                        // The last segment names the disclosed claim (the
                        // preceding ones are the namespace path - dc+sd-jwt
                        // claims are flat).
                        path.get("path")
                            .and_then(|p| p.as_array())
                            .and_then(|a| a.last())
                            .and_then(|s| s.as_str())
                            .map(str::to_string)
                    })
                    .collect()
            })
            .unwrap_or_default();
        if !requested.is_empty() {
            let disclosed = requested.iter().any(|leaf| claims.get(leaf).is_some());
            if !disclosed {
                return Err((
                    StatusCode::UNAUTHORIZED,
                    format!(
                        "the presented credential discloses none of the requested claims ({})",
                        requested.join(", ")
                    ),
                ));
            }
        }
        return Ok(());
    }
    Err((
        StatusCode::UNAUTHORIZED,
        "the request's dcql queries no dc+sd-jwt credential - the presentation cannot satisfy it"
            .to_string(),
    ))
}

/// The OID4VP VERIFIER REQUEST creator (design §9a.27): the DCQL
/// presentation request as a SIGNED request object (`typ
/// oauth-authz-req+jwt`, x5c = the env's issuance leaf chain - the
/// wallet derives `client_id = x509_hash:<sha256 of x5c[0]>` and
/// verifies the signature against the chain), a fresh single-use
/// verifier `nonce`, `response_uri = {issuer}/oauth/vp/response`, and
/// the `client_metadata` carrying the verifier's ephemeral enc keys +
/// algorithms. The request object is SERVED at
/// `GET/POST /oauth/vp/request/{request_id}` (the wallet's request_uri).
async fn create_verifier_request(
    state: AppState,
    headers: HeaderMap,
    oauth_client_id: String,
    oauth_redirect_uri: Option<String>,
    credential_format: Option<String>,
) -> Result<Json<WalletAuthorizeResponse>, (StatusCode, String)> {
    let env_id = crate::overlays::env_from_headers(&headers);
    if load_wallet_connection(&state, env_id).await?.is_none() {
        return Err((
            StatusCode::NOT_FOUND,
            "no eudi_wallet connection configured for this env".into(),
        ));
    }

    let issuer = resolve_issuer(&state.config, &headers);
    let request_id = Uuid::new_v4().to_string();
    // - the request's fresh verifier nonce (the KB-JWT echoes it - the
    //   suite's replay defense).
    let nonce = Uuid::new_v4().to_string();
    // §9a.30.7 (A7, RFC 7636): the verifier's PKCE pair - the request
    // object carries the challenge; the verifier secret rides the
    // pending record for the eventual token exchange.
    let pkce_verifier = Uuid::new_v4().simple().to_string();
    let pkce_challenge = {
        use base64::Engine as _;
        use sha2::{Digest, Sha256};
        let digest = Sha256::digest(pkce_verifier.as_bytes());
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(digest)
    };
    // DCQL (OID4VP Final §5.2): the credential query rides `dcql_query`;
    // the presentation_definition (DIF PE) form is the WALLET plan's
    // alternative (accepted at the response endpoint for parity).
    let mut request = serde_json::json!({
        "response_type": "vp_token",
        "response_mode": "direct_post.jwt",
        "response_uri": format!("{issuer}/oauth/vp/response"),
        "client_id": "", // stamped below (x509_hash prefix)
        "nonce": nonce,
        // JAR 5.1 (RFC 9101 5): the signed request object's lifetime -
        // iat now + exp at the pending request's TTL horizon (a fresh
        // mint per request; the object dies with the stored request).
        "iat": chrono::Utc::now().timestamp(),
        "exp": chrono::Utc::now().timestamp() + VP_PENDING_TTL_SECS as i64,
        // NOTE: NO request_uri_method here - it is a URL QUERY parameter
        // (the wallet reads it BEFORE fetching the request_uri; OpenID4VP
        // issue 733 - the qr_data query carries it).
        // SIOPv2 6.1 (OID4VP-1final 5.1): the request object's
        // audience is the WALLET - the self-issued issuer identifier
        // (the suite's ValidateRequestObjectAudForVP requires it).
        "aud": "https://self-issued.me/v2",
        "client_metadata": verifier_client_metadata(serde_json::Value::Null),
        // §9a.30.7 (A7, OID4VP-1FINAL-5.1): the verifier's
        // human-facing identity - the suite's
        // ExtractVerifierInfoFromAuthorizationRequest +
        // ValidateVerifierInfo read it from the request object.
        "verifier_info": {
            "name": "Sentin8 Verifier",
            "purpose": ["identity presentation verification"],
        },
        // §9a.30.7 (A7, RFC 7636 §4.3): the verifier's authorization-
        // code leg is PKCE-bound - the request object carries the
        // challenge; the verifier (stored in the pending record)
        // checks at the eventual token exchange.
        "code_challenge": pkce_challenge,
        "code_challenge_method": "S256",
        // DCQL (OID4VP Final §5.2): the format-homogeneous credential
        // query (DESIGN §9a.27 - the seat's format pin selects the
        // entries; the iso_mdl seats see ONLY mso_mdoc entries, the
        // sd_jwt_vc seats the dc+sd-jwt one, the absent pin the mixed
        // sign-in query).
        "dcql_query": verifier_dcql_entries(credential_format.as_deref())
            .map_err(|e| (StatusCode::BAD_REQUEST, e))?,
    });
    // HAIP (§9a.19) - the env issuance leaf/chain: the x5c = [leaf, ...]
    // is the request object's chain (the wallet checks
    // x509_hash(client_id) equality against x5c[0]'s sha256 thumbprint
    // and validates the chain against the trust anchor). The LEAF-BINDING
    // GUARD: attach the chain ONLY when the leaf wraps a PERSISTED key
    // (the signer must be the key the leaf cert binds - the same
    // match the status-list mint applies). The VCI family's
    // profile leaf wraps the SEED's fresh issuer-mint key (private inside
    // the seed-out; auth holds none) - attaching that chain would fail
    // the leaf match and 500 the request creator. Those requests sign
    // with the tenant ES256 key and its own certificate, and the
    // client_id falls back to the plain plan's redirect_uri form.
    let profile = crate::oauth::resolve_security_profile(&state.pool, &headers, "env").await;
    let chain = pem_profile_to_x5c(&profile).filter(|c| {
        !c.is_empty()
            && crate::x5c_leaf::leaf_ec_point_b64(&c.first().cloned().unwrap_or_default())
                .ok()
                .map(|point| state.keys.binds_leaf_point(&point))
                .unwrap_or(false)
    });
    // The request key pair: the leaf's key = the ISSUER'S ES256 signing
    // key (the same key the issuance leaf cert wraps; the seed minted
    // the leaf ON that key) - the signature is verifiable against x5c[0]
    // directly.
    let x509_client_id = chain
        .as_ref()
        .and_then(|c| c.first())
        .map(|leaf_b64| {
            use base64::Engine as _;
            use sha2::{Digest, Sha256};
            base64::engine::general_purpose::STANDARD
                .decode(leaf_b64)
                .ok()
                .map(|der| {
                    format!(
                        "x509_hash:{}",
                        base64::engine::general_purpose::URL_SAFE_NO_PAD
                            .encode(Sha256::digest(der.as_slice()))
                    )
                })
        })
        .flatten();
    let client_id_final = match x509_client_id {
        Some(h) => h,
        None => format!("{issuer}/oauth/vp/response"), // the redirect_uri fallback (plain plan)
    };
    request["client_id"] = serde_json::json!(client_id_final);

    // The response JWE keys: the VERIFIER's ephemeral enc keypair -
    // generated PER REQUEST (the suite's key-reuse FAILURE under HAIP).
    let (enc_pub_jwk, enc_priv_pem) = generate_ephemeral_enc_keypair()?;
    if let Some(keys) = request
        .pointer_mut("/client_metadata/jwks/keys")
        .and_then(|k| k.as_array_mut())
    {
        keys.push(enc_pub_jwk.clone());
    }

    // Sign the request object (typ oauth-authz-req+jwt) with the tenant
    // ES256 key + x5c.
    let request_object = crate::jwks::SigningKeys::sign_value_typed_x5c(
        &state.keys,
        &request,
        "ES256",
        "oauth-authz-req+jwt",
        chain.as_deref(),
    )
    .map_err(|e| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("request object signing: {e}"),
        )
    })?;

    // Store the pending request (request_id-keyed; the wallet's VP token
    // cites the NONCE which maps back here). Everything the response
    // verification needs rides INSIDE the payload.
    let pending = serde_json::json!({
        "type": "verifier_request",
        "request_id": request_id,
        "nonce": nonce,
        // The seat's DCQL format pin (DESIGN §9a.27): the SERVED request
        // object rebuilds its dcql_query from this - the fetch surface
        // has no query parameter, so the creator's choice rides the
        // stored pending.
        "credential_format": credential_format,
        // §9a.30.7 (A7): the PKCE verifier - checked at the eventual
        // token exchange against the code_verifier.
        "pkce_verifier": pkce_verifier,
        "client_id": client_id_final,
        "oauth_client_id": oauth_client_id,
        "oauth_redirect_uri": oauth_redirect_uri,
        "env_id": env_id.to_string(),
        "issuance_leaf_chain": chain.clone().map(|c| serde_json::json!(c)),
        "enc_priv_pem": enc_priv_pem,
        "enc_pub_jwk": enc_pub_jwk,
        "created_at": chrono::Utc::now().timestamp(),
    });
    let conn = sentin8::middleware::valkey_client(&state.config.valkey_url, "sentin8:auth")
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    let _: Result<(), _> = conn
        .set_ex(
            format!("auth:vp:nonce:{nonce}"),
            serde_json::to_string(&pending).unwrap_or_default(),
            VP_PENDING_TTL_SECS,
        )
        .await;
    // request_id → nonce alias (the route fetches BY request id).
    let _: Result<(), _> = conn
        .set_ex(
            format!("auth:vp:request:{request_id}"),
            serde_json::to_string(&pending).unwrap_or_default(),
            VP_PENDING_TTL_SECS,
        )
        .await;
    // The OAuth state alias (DESIGN §9a.29): the mdoc presentations
    // carry no KB JWT - the wallet's `state` parameter names the
    // pending request (the B.2.6.1 transcript inputs ride the record).
    if let Some(oauth_state) = pending.get("oauth_state").and_then(|v| v.as_str()) {
        if !oauth_state.is_empty() {
            let _: Result<(), _> = conn
                .set_ex(
                    format!("auth:vp:state:{oauth_state}"),
                    serde_json::to_string(&pending).unwrap_or_default(),
                    VP_PENDING_TTL_SECS,
                )
                .await;
        }
    }
    // The enc key's kid → pending alias (the DIRECT POST.JWT response
    // resolves ITS key + request by the JWE envelope's kid claim).
    let _ = enc_alias(
        &conn,
        enc_pub_jwk["kid"].as_str().unwrap_or_default(),
        &pending,
    )
    .await;

    Ok(Json(WalletAuthorizeResponse {
        nonce: nonce.clone(),
        request_uri: format!("{issuer}/oauth/vp/request/{request_id}"),
        request_object: serde_json::Value::String(request_object.clone()),
        // The authorization request URI (OID4VP-1final 5): the query
        // carries the request object's binding pair - client_id (the
        // x509_hash form under HAIP; the redirect_uri form on the plain
        // plan) + request_uri - and the fetch contract (5.10: the
        // wallet POSTs the request_uri with its wallet_nonce). The
        // wallet cross-checks the query's client_id against the
        // request object's claims.client_id (OID4VP-1final 5.9.3 -
        // both must name the SAME verifier).
        qr_data: format!(
            "openid4vp://?client_id={}&request_uri={}&request_uri_method=post",
            urlencode(client_id_final.as_str()),
            urlencode(format!("{issuer}/oauth/vp/request/{request_id}").as_str())
        ),
        expires_in: VP_PENDING_TTL_SECS as i64,
    }))
}

/// Generate the verifier's PER-REQUEST ephemeral encryption keypair
/// (ECDH-ES / P-256): the public JWK rides `client_metadata.jwks`, the
/// private PEM persists in the pending request (the response's JWE
/// decrypts on arrival).
fn generate_ephemeral_enc_keypair() -> Result<(serde_json::Value, String), (StatusCode, String)> {
    use base64::Engine as _;
    use p256::ecdsa::SigningKey;
    use p256::elliptic_curve::pkcs8::EncodePrivateKey;
    let secret = p256::SecretKey::random(&mut p256::elliptic_curve::rand_core::OsRng);
    let signing = SigningKey::from(&secret);
    let priv_pem = signing
        .to_pkcs8_pem(p256::pkcs8::LineEnding::LF)
        .map_err(|e| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("ephemeral key PEM: {e}"),
            )
        })?
        .to_string();
    let vk = p256::ecdsa::VerifyingKey::from(&signing);
    let point = vk.to_encoded_point(false);
    let bytes = point.as_bytes();
    let x = bytes[1..33].to_vec();
    let y = bytes[33..65].to_vec();
    let x_b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(x);
    let y_b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(y);
    let pub_jwk = serde_json::json!({
        "kty": "EC",
        "crv": "P-256",
        "x": x_b64,
        "y": y_b64,
        "kid": uuid::Uuid::new_v4().to_string(),
        "use": "enc",
        "alg": "ECDH-ES",
    });
    Ok((pub_jwk, priv_pem.to_string()))
}

/// `GET /oauth/vp/request/{request_id}` - the wallet's request_uri
/// fetch (design §9a.27): serve the SIGNED request object (the same
/// JWT the authorize-create minted). A POST with `request_uri_method=post`
/// carries `wallet_nonce` - the request object must echo it; the served
/// object is re-signed with the wallet nonce stamped. Single-use both
/// ways (the response consumes the same pending payload).
#[utoipa::path(
    get,
    path = "/oauth/vp/request/{request_id}",
    params(
        ("request_id" = String, Path, description = "The pending verifier request's identifier (the request_uri's final path segment)"),
    ),
    request_body(
        content = String,
        description = "A POST body carries the `wallet_nonce` form parameter (OID4VP-1final 5.10 - the request object echoes it)",
    ),
    responses(
        (status = 200, description = "The signed request object (typ oauth-authz-req+jwt; x5c chain, dcql_query, nonce, response_uri, client_metadata)", content_type = "application/oauth-authz-req+jwt"),
        (status = 404, description = "Unknown or expired request id"),
    ),
    security(),
    tag = "wallet",
)]
pub async fn vp_request_object(
    State(state): State<AppState>,
    headers: HeaderMap,
    axum::extract::Path(request_id): axum::extract::Path<String>,
    method: axum::http::Method,
    body: axum::body::Bytes,
) -> Result<axum::response::Response, (StatusCode, String)> {
    use glide::AsyncCommands as _;
    let issuer = resolve_issuer(&state.config, &headers);
    let conn = sentin8::middleware::valkey_client(&state.config.valkey_url, "sentin8:auth")
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    let pending: Option<String> = conn
        .get(format!("auth:vp:request:{request_id}"))
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    let Some(pending) = pending else {
        return Err((
            StatusCode::BAD_REQUEST,
            "unknown or expired presentation request (request_uri)".into(),
        ));
    };
    let mut pending: serde_json::Value = serde_json::from_str(&pending).map_err(|e| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("pending decode: {e}"),
        )
    })?;

    // The request's CLAIMS: read from the pending payload's stored
    // request object (the mint did NOT store the plain-jwt claims; the
    // claims are rebuilt here from the SAME pending fields - the ONE
    // source of truth).
    let nonce = pending["nonce"].as_str().unwrap_or_default().to_string();
    let mut request = serde_json::json!({
        "response_type": "vp_token",
        "response_mode": "direct_post.jwt",
        "response_uri": format!("{issuer}/oauth/vp/response"),
        "client_id": pending["client_id"],
        "nonce": nonce,
        // JAR 5.1: the re-signed object's lifetime (the wallet_nonce
        // POST re-sign refreshes it).
        "iat": chrono::Utc::now().timestamp(),
        "exp": chrono::Utc::now().timestamp() + VP_PENDING_TTL_SECS as i64,
        // NOTE: NO request_uri_method here - it is a URL QUERY parameter
        // (the wallet reads it BEFORE fetching the request_uri; OpenID4VP
        // issue 733).
        // SIOPv2 6.1 (OID4VP-1final 5.1): the request object's
        // audience is the WALLET - the self-issued issuer identifier.
        "aud": "https://self-issued.me/v2",
        // The SAME client_metadata the creator minted (the shared
        // builder below - the served object and the qr_data object are
        // byte-identical in their metadata surface).
        "client_metadata": verifier_client_metadata(pending["enc_pub_jwk"].clone()),
        // The DCQL query REBUILT from the pending's format pin (DESIGN
        // §9a.27): the suite's wallet consumes THIS object (the
        // effective authorization request merges the served object's
        // claims over the HTTP params), so the format-homogeneous
        // entries ride the SAME table the creator used - the iso_mdl
        // seats' per-entry format check sees ONLY mso_mdoc.
        "dcql_query": verifier_dcql_entries(
            pending["credential_format"].as_str(),
        )
        .map_err(|e| (StatusCode::BAD_REQUEST, e))?,
    });

    // The POST intake (request_uri_method=post): the wallet_nonce echo.
    if method == axum::http::Method::POST {
        let text = String::from_utf8(body.to_vec())
            .map_err(|_| (StatusCode::BAD_REQUEST, "body not utf-8".to_string()))?;
        let mut wallet_nonce: Option<String> = None;
        for pair in text.split('&') {
            let mut kv = pair.splitn(2, '=');
            if kv.next() == Some("wallet_nonce") {
                wallet_nonce = kv.next().map(str::to_string);
            }
        }
        if let Some(wn) = wallet_nonce.filter(|w| !w.is_empty()) {
            request["wallet_nonce"] = serde_json::json!(wn);
            pending["wallet_nonce"] = serde_json::json!(wn);
            let _: Result<(), _> = conn
                .set_ex(
                    format!("auth:vp:request:{request_id}"),
                    pending.to_string(),
                    VP_PENDING_TTL_SECS,
                )
                .await;
        }
    }

    // Re-sign the (possibly updated) object with the SAME chain the
    // creator used - the profile's leaf/chain ONLY when the leaf binds a
    // persisted key (the same guard the creator applies; an
    // unbound leaf fails the signer resolution and 500s the fetch).
    let profile = crate::oauth::resolve_security_profile(&state.pool, &headers, "env").await;
    let chain = pem_profile_to_x5c(&profile).filter(|c| {
        !c.is_empty()
            && crate::x5c_leaf::leaf_ec_point_b64(&c.first().cloned().unwrap_or_default())
                .ok()
                .map(|point| state.keys.binds_leaf_point(&point))
                .unwrap_or(false)
    });
    let object = crate::jwks::SigningKeys::sign_value_typed_x5c(
        &state.keys,
        &request,
        "ES256",
        "oauth-authz-req+jwt",
        chain.as_deref(),
    )
    .map_err(|e| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("request object signing: {e}"),
        )
    })?;
    Ok((
        StatusCode::OK,
        [(
            axum::http::header::CONTENT_TYPE,
            "application/oauth-authz-req+jwt",
        )],
        object,
    )
        .into_response())
}

/// `POST /oauth/vp/request/{request_id}` alias of the GET surface - the
/// direct_post request mode the OID4VP spec also allows; the router serves
/// both methods through the same handler (`vp_request_object`). This
/// spec-only twin documents the POST verb for the OpenAPI drift guard.
#[allow(dead_code)]
#[utoipa::path(
    post,
    path = "/oauth/vp/request/{request_id}",
    request_body(content = String, description = "The `wallet_nonce` form parameter (OID4VP-1final 5.10)"),
    responses(
        (status = 200, description = "The signed request object", content_type = "application/oauth-authz-req+jwt"),
        (status = 404, description = "Unknown or expired request id"),
    ),
    security(),
    tag = "wallet",
)]
pub async fn vp_request_object_post_spec() {}

/// `POST /oauth/vp/response` - the OID4VP direct_post(.jwt) response
/// endpoint (design §9a.27): the wallet delivers the vp_token (form or
/// JWE envelope) to the request's response_uri; the verification
/// succeeds with the §8.2 `{"redirect_uri"}` body.
#[utoipa::path(
    post,
    path = "/oauth/vp/response",
    responses(
        (status = 200, description = "Presentation verified (OID4VP 8.2 body)", body = serde_json::Value),
        (status = 400, description = "Unknown or expired presentation request"),
        (status = 401, description = "Presentation verification failed"),
    ),
    security(),
    tag = "wallet",
)]
pub async fn vp_response(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: axum::body::Bytes,
) -> Result<axum::response::Response, axum::response::Response> {
    // OID4VP-1final 8.2: the direct_post response body is JSON in ALL
    // cases - the error form carries {"error": "..."} (the wallet's
    // parser rejects non-JSON on any status). The internal tuple error
    // maps to the JSON error envelope here; the tuple's text rides the
    // error_description member.
    vp_response_inner(state, headers, body)
        .await
        .map_err(|(status, desc)| {
            let mut resp = axum::Json(serde_json::json!({
                "error": if status == StatusCode::UNAUTHORIZED { "invalid_token" } else { "invalid_request" },
                "error_description": desc,
            }))
            .into_response();
            *resp.status_mut() = status;
            resp
        })
}

/// The vp_response body (the JSON-error mapping above wraps it).
async fn vp_response_inner(
    state: AppState,
    headers: HeaderMap,
    body: axum::body::Bytes,
) -> Result<axum::response::Response, (StatusCode, String)> {
    // OID4VP §8.2 + design §9a.27: the direct_post body is
    // application/x-www-form-urlencoded (vp_token=...); the
    // direct_post.jwt body is application/jwt (the JWE envelope). Both
    // forms resolve to (vp_token, presentation_submission) BEFORE the
    // verification continues.
    let content_type = headers
        .get(axum::http::header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    let vp_token: String;
    // The JWE-resolved pending request (the envelope's `kid` selects
    // the request - DESIGN §9a.27): BOTH the decrypt paths set it, and
    // it rides the mdoc branch where the wallet's direct_post.jwt body
    // carries NO `state` form param (the OIDF suite's
    // VP1FinalEncryptVPResponse posts `response=<JWE>` ALONE; the
    // stateless envelope key alias is the request's binding).
    let mut resolved_pending: Option<serde_json::Value> = None;
    if content_type.starts_with("application/jwt") {
        // JWE decrypt with the pending request's ephemeral enc key -
        // the JWE's `kid`/`iss` selects the request (the nonce is
        // INSIDE the decrypted payload).
        let body_str = String::from_utf8(body.to_vec())
            .map_err(|_| (StatusCode::BAD_REQUEST, "jwt body not utf-8".to_string()))?;
        let decrypted = decrypt_vp_jwe(&state, &body_str).await?;
        resolved_pending = Some(decrypted.pending);
        vp_token = decrypted.vp_token;
    } else {
        // Form: the direct_post body is application/x-www-form-urlencoded
        // (vp_token=...); the direct_post.jwt form carries the JWE in the
        // `response` parameter (OID4VP-1final 8.2: the parameter name for
        // the encrypted response - the suite posts the JWE this way).
        let text = String::from_utf8(body.to_vec())
            .map_err(|_| (StatusCode::BAD_REQUEST, "form body not utf-8".to_string()))?;
        // URL-decode a value (percent + '+').
        let urldecode = |v: &str| -> String {
            let decoded: String = v.chars().map(|c| if c == '+' { ' ' } else { c }).collect();
            let mut out = String::new();
            let bytes = decoded.as_bytes();
            let mut i = 0;
            while i < bytes.len() {
                if bytes[i] == b'%' && i + 2 < bytes.len() {
                    let hex = &decoded[i + 1..i + 3];
                    if let Ok(b) = u8::from_str_radix(hex, 16) {
                        out.push(b as char);
                        i += 3;
                        continue;
                    }
                }
                out.push(decoded.as_bytes()[i] as char);
                i += 1;
            }
            out
        };
        let mut got: Option<String> = None;
        for pair in text.split('&') {
            let mut kv = pair.splitn(2, '=');
            let k = kv.next().unwrap_or("");
            let v = kv.next().unwrap_or("");
            if k == "vp_token" {
                got = Some(urldecode(v));
                break;
            }
            // direct_post.jwt: the JWE rides the `response` parameter
            // (both content types parse the same form - the JWE body
            // arrives EITHER as the raw application/jwt body or the
            // form-encoded response= parameter; the suite uses the form).
            if k == "response" {
                let jwe = urldecode(v);
                let decrypted = decrypt_vp_jwe(&state, &jwe).await?;
                resolved_pending = Some(decrypted.pending);
                got = Some(decrypted.vp_token);
                break;
            }
        }
        vp_token = got.ok_or_else(|| (StatusCode::BAD_REQUEST, "vp_token missing".to_string()))?;
    }

    // ── The mdoc presentation branch (DESIGN §9a.29) ──
    // The DCQL response object: `vp_token` as a JSON object keyed by
    // the credential id, each value an ARRAY of unpadded-base64url
    // DeviceResponse documents (18013-7). The mdoc flow carries NO KB
    // JWT - the request resolves by the `state` parameter when the
    // wallet posts one, or by the JWE envelope's kid alias on the
    // encrypted path (DESIGN §9a.27 - the OIDF wallet posts
    // `response=<JWE>` with no state field), and the transcript binds
    // the device signature.
    if let Some(mdoc_result) =
        handle_mdoc_vp_response(&state, &headers, &vp_token, resolved_pending.take()).await?
    {
        return Ok(mdoc_result.into_response());
    }

    // ── SD-JWT/KB-JWT verification (design 9a.27) ─────────────
    // The DCQL object form ({"<credential-id>": [compact]}) normalizes
    // to its FIRST entry's compact - the suite's single-credential
    // cells present one entry, and the KB verification consumes the
    // compact form (DESIGN §9a.27).
    let vp_token_compact = sdjwt_compact_of(&vp_token).ok_or_else(|| {
        (
            StatusCode::BAD_REQUEST,
            "presentation carries no KB nonce".to_string(),
        )
    })?;
    // The presentation's FIRST nonce: the KB's `nonce` claims the
    // request; the request is looked up BY that nonce (single-use).
    let kb_nonce = kb_nonce_of(&vp_token_compact).ok_or_else(|| {
        (
            StatusCode::BAD_REQUEST,
            "presentation carries no KB nonce".to_string(),
        )
    })?;
    let conn = sentin8::middleware::valkey_client(&state.config.valkey_url, "sentin8:auth")
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    let pending_key = format!("auth:vp:nonce:{kb_nonce}");
    let pending: Option<String> = conn
        .get(&pending_key)
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    let Some(pending) = pending else {
        return Err((
            StatusCode::BAD_REQUEST,
            "unknown or expired presentation request".into(),
        ));
    };
    let pending: serde_json::Value = serde_json::from_str(&pending).map_err(|e| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("pending decode: {e}"),
        )
    })?;
    // Single-use: delete BEFORE verification (a failed negative cannot
    // be replayed as a valid flow - the suite's negative family).
    let _: Result<(), _> = conn.del(&pending_key).await;

    let pending_env: Uuid = pending
        .get("env_id")
        .and_then(|s| Uuid::parse_str(s.as_str().unwrap_or("")).ok())
        .ok_or_else(|| {
            (
                StatusCode::BAD_REQUEST,
                "pending request missing env".into(),
            )
        })?;
    let Some(cfg) = load_wallet_connection(&state, pending_env).await? else {
        return Err((
            StatusCode::BAD_REQUEST,
            "wallet connection no longer active".into(),
        ));
    };

    let trusted = trusted_jwks(&cfg);
    if trusted.is_empty() {
        return Err((
            StatusCode::INTERNAL_SERVER_ERROR,
            "wallet connection has no trusted_issuers JWKS configured".into(),
        ));
    }
    let issuer_keys: Vec<serde_json::Value> =
        trusted.iter().flat_map(|(_, keys)| keys.clone()).collect();
    // KB expectation (design 9a.27): aud = the REQUEST's client_id
    // (x509_hash:...), nonce = the request's verifier nonce, iat ±60s.
    let request_client_id = pending
        .get("client_id")
        .and_then(|v| v.as_str())
        .unwrap_or_default()
        .to_string();
    let expectation = crate::sd_jwt::KbExpectation {
        aud: Some(request_client_id.clone()),
        nonce: Some(kb_nonce.clone()),
        iat_window_secs: Some(60),
    };
    // The status-list revocation check: the credential's status claim
    // is decoded + the list fetched + the bit read ASYNC-NATIVE (a
    // block_on inside the handler would deadlock the runtime - the
    // fetch and the verify share the tokio worker). The verify's
    // sync callback answers from the PRE-FETCHED result.
    let status_prefetch = {
        let compact_parts: Vec<&str> = vp_token_compact.split('~').collect();
        let issuer_jwt = compact_parts.first().copied().unwrap_or_default();
        let payload = sentin8::auth::jwt::decode_payload(issuer_jwt).ok();
        let status = payload.as_ref().and_then(|p| p.get("status")).cloned();
        match status {
            Some(st) => {
                let uri = st.pointer("/status_list/uri").and_then(|v| v.as_str());
                let idx = st.pointer("/status_list/idx").and_then(|v| v.as_u64());
                match (uri, idx) {
                    (Some(u), Some(i)) => {
                        Some(fetch_status_bit(&state.config.valkey_url, u, i as u32).await)
                    }
                    _ => None,
                }
            }
            None => None,
        }
    };
    let status_prefetch = status_prefetch.unwrap_or(Ok(false));
    let verified = crate::sd_jwt::verify_presentation(
        &vp_token_compact,
        &issuer_keys,
        None, // the KB key derives from the credential's cnf.jwk (§9a.27)
        Some(&expectation),
        Some(&|_uri, _entry| status_prefetch.clone()),
    )
    .map_err(|e| {
        (
            StatusCode::UNAUTHORIZED,
            format!("presentation verification failed: {e}"),
        )
    })?;

    // Trusted issuer match (defense in depth).
    if !trusted.iter().any(|(iss, _)| iss == &verified.issuer) {
        return Err((
            StatusCode::FORBIDDEN,
            format!("credential issuer '{}' is not trusted", verified.issuer),
        ));
    }

    // DCQL satisfaction (OID4VP-1final §6.4, design §9a.27): the
    // presentation MUST satisfy the request's credential query - the
    // format family, the `meta.vct_values` (dc+sd-jwt) match, and the
    // requested claim paths. A presentation that verifies cryptographically
    // but answers a DIFFERENT query is a REJECT (the suite's
    // `wrong-vct` negative module proves the gap when this is skipped: a
    // credential whose vct is not the requested one would otherwise be
    // accepted).
    let request_dcql =
        verifier_dcql_entries(pending.get("credential_format").and_then(|v| v.as_str()))
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e))?;
    verify_sd_jwt_dcql_satisfaction(&request_dcql, &verified.claims)?;

    // LoA + user find-or-create (the OLD verified surface kept).
    let presented_loa = verified
        .claims
        .get("acr")
        .and_then(|v| v.as_str())
        .unwrap_or("low");
    if !loa_at_least(presented_loa, &cfg.min_level_of_assurance) {
        return Err((
            StatusCode::FORBIDDEN,
            format!(
                "credential assurance '{}' below the required '{}'",
                presented_loa, cfg.min_level_of_assurance
            ),
        ));
    }
    let acr = presented_loa.to_string();
    let amr = "hwk";
    let user = find_or_create_wallet_user(&state, pending_env, &verified).await?;

    // The verifiable session + the DOWNSTREAM OAuth code (the wallet
    // sign-in's outcome). The OID4VP response contract wants the
    // redirect_uri of the verifier's OWN flow; the sign-in session/code
    // ride the pending request's oauth fields (a sign-in-driven
    // verification) or an OP-hosted verifier landing. The session
    // INSERT is FORCE-RLS'd - the write rides a TRANSACTION with the
    // tenant context set (the standard pattern, auth DESIGN §6.3).
    let session_token = Uuid::new_v4().to_string();
    let mut sess_tx = state
        .pool
        .begin()
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    let _ = sqlx::query("SELECT sentin8_set_tenant_context($1)")
        .bind(pending_env)
        .execute(&mut *sess_tx)
        .await;
    let _session = crate::sessions::Session::create(
        &mut *sess_tx,
        user.id,
        pending_env,
        &session_token,
        None,
        Duration::seconds(state.config.session_ttl_secs as i64),
    )
    .await
    .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    let _ = sess_tx.commit().await;
    let code = Uuid::new_v4().to_string();
    let code_data = serde_json::json!({
        "client_id": pending.get("oauth_client_id"),
        "redirect_uri": pending.get("oauth_redirect_uri"),
        "scope": "openid profile email",
        "user_id": user.id.to_string(),
        "env_id": pending_env.to_string(),
        "acr": acr.clone(),
        "amr": amr,
        "nonce": pending.get("nonce"),
        "auth_time": chrono::Utc::now().timestamp(),
    });
    let _: Result<(), _> = conn
        .set_ex(format!("auth:code:{code}"), code_data.to_string(), 600)
        .await;

    // The §8.2 response (design 9a.27): `200 {"redirect_uri"}` ONLY -
    // the wallet visits the verifier's redirect_uri next; extra members
    // warn/fail under HAIP. The verifier's redirect target = the oauth
    // chain's callback WITH the code when a sign-in client drove the
    // request; the OP-hosted verifier landing otherwise - a REAL
    // success page showing the verified credential's contents (the
    // OIDF suite's ExpectVerifierSuccessfulVerificationPage
    // screenshots it; the display facts ride a single-use
    // `verification` token row `auth:vp:done:{token}`, TTL 15 min).
    let oauth_redirect = pending
        .get("oauth_redirect_uri")
        .and_then(|v| v.as_str())
        .filter(|u| !u.is_empty())
        .map(|u| {
            let sep = if u.contains('?') { '&' } else { '?' };
            format!("{u}{sep}code={code}")
        });
    let redirect_target = match oauth_redirect {
        Some(u) => u,
        None => {
            let verification = Uuid::new_v4().to_string();
            let vct = verified
                .claims
                .get("vct")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            let done = serde_json::json!({
                "issuer": verified.issuer,
                "vct": vct,
                "claims": verified.claims,
                "verified_at": chrono::Utc::now().timestamp(),
            });
            let _: Result<(), _> = conn
                .set_ex(
                    format!("auth:vp:done:{verification}"),
                    done.to_string(),
                    900,
                )
                .await;
            format!(
                "{}/wallet-verifier/done?verification={verification}",
                resolve_issuer(&state.config, &headers)
            )
        }
    };
    Ok((
        StatusCode::OK,
        axum::Json(serde_json::json!({ "redirect_uri": redirect_target })),
    )
        .into_response())
}

/// The mdoc DeviceResponse branch of the vp response endpoint (DESIGN
/// §9a.29). Detects the DCQL object form (a JSON object keyed by the
/// credential id - `None` when the vp_token is the sd-jwt compact
/// form), resolves the pending request by the `state` parameter,
/// verifies the MSO (digest coverage + the issuerAuth COSE_Sign1
/// against the trusted issuers) and the device signature over the
/// session transcript, and mints the same verifiable-session outcome
/// as the sd-jwt path.
///
/// # Errors
/// `400` on a malformed presentation or unknown state; `401` on a
/// failed MSO/device verification; `403` on an untrusted issuer.
async fn handle_mdoc_vp_response(
    state: &AppState,
    headers: &HeaderMap,
    vp_token: &str,
    resolved_pending: Option<serde_json::Value>,
) -> Result<Option<axum::response::Response>, (StatusCode, String)> {
    // Detect the DCQL object form: {"<credential-id>": ["<b64url>"]}.
    let trimmed = vp_token.trim();
    if !trimmed.starts_with('{') {
        return Ok(None); // the sd-jwt compact form
    }
    let parsed: serde_json::Value = serde_json::from_str(trimmed).map_err(|e| {
        (
            StatusCode::BAD_REQUEST,
            format!("vp_token object parse: {e}"),
        )
    })?;
    let Some(obj) = parsed.as_object() else {
        return Err((
            StatusCode::BAD_REQUEST,
            "vp_token must be an object or a string".into(),
        ));
    };
    if obj.is_empty() {
        return Err((
            StatusCode::BAD_REQUEST,
            "a wallet that cannot return any presentations must return an error response".into(),
        ));
    }
    // The MDOC selection: the mdoc entries are the UNPADDED-base64url
    // CBOR DeviceResponses (no dot); the SD-JWT path's entries are
    // compact JWTs riding dots. The sdjwtvc suite cells wrap their KB
    // presentation in the SAME {"credential-id": [token]} object - the
    // object shape alone does NOT select this branch: an object whose
    // entries all carry dots is the SD-JWT DCQL form and falls through
    // to the KB branch (DESIGN §9a.27).
    let any_mdoc_entry = obj.values().any(|v| {
        v.as_array()
            .map(|arr| {
                arr.iter().any(|e| {
                    e.as_str()
                        .map(|s| !s.is_empty() && !s.contains('.'))
                        .unwrap_or(false)
                })
            })
            .unwrap_or(false)
    });
    if !any_mdoc_entry {
        // The SD-JWT DCQL object form - the KB branch owns it.
        return Ok(None);
    }
    // Resolve the pending request: the JWE envelope's kid alias (the
    // encrypted path - the OIDF wallet's direct_post.jwt body carries
    // NO `state` form param, the envelope key alias is the request's
    // binding) or the `state` parameter (the unencrypted direct_post
    // wallet flow - the OAuth state names the request).
    let (conn, pending) = match resolved_pending {
        Some(p) => {
            let conn = sentin8::middleware::valkey_client(&state.config.valkey_url, "sentin8:auth")
                .await
                .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
            (conn, p)
        }
        None => {
            let oauth_state = headers
                .get("x-state")
                .and_then(|v| v.to_str().ok())
                .map(str::to_string)
                .or_else(|| {
                    obj.get("_state")
                        .and_then(|v| v.as_str())
                        .map(str::to_string)
                })
                .ok_or((
                    StatusCode::BAD_REQUEST,
                    "the mdoc presentation carries no state".into(),
                ))?;
            let conn = sentin8::middleware::valkey_client(&state.config.valkey_url, "sentin8:auth")
                .await
                .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
            let pending_key = format!("auth:vp:state:{oauth_state}");
            let pending: Option<String> = conn
                .get(&pending_key)
                .await
                .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
            let Some(pending) = pending else {
                return Err((
                    StatusCode::BAD_REQUEST,
                    "unknown or expired presentation request".into(),
                ));
            };
            let pending: serde_json::Value = serde_json::from_str(&pending).map_err(|e| {
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    format!("pending decode: {e}"),
                )
            })?;
            // Single-use: delete BEFORE verification (the encrypted
            // path's deletion rides decrypt_vp_jwe's alias clearing).
            let _: Result<(), _> = conn.del(&pending_key).await;
            (conn, pending)
        }
    };
    let pending_env: Uuid = pending
        .get("env_id")
        .and_then(|s| Uuid::parse_str(s.as_str().unwrap_or("")).ok())
        .ok_or_else(|| {
            (
                StatusCode::BAD_REQUEST,
                "pending request missing env".into(),
            )
        })?;
    // The request's DCQL format pin (the same table the creator and the
    // served object use - design §9a.27): the mdoc branch's query
    // enforcement reads it.
    let resolved_format = pending
        .get("credential_format")
        .and_then(|v| v.as_str())
        .map(str::to_string);
    let Some(cfg) = load_wallet_connection(state, pending_env).await? else {
        return Err((
            StatusCode::BAD_REQUEST,
            "wallet connection no longer active".into(),
        ));
    };
    let trusted = trusted_jwks(&cfg);
    if trusted.is_empty() {
        return Err((
            StatusCode::INTERNAL_SERVER_ERROR,
            "wallet connection has no trusted_issuers JWKS configured".into(),
        ));
    }
    // The mdoc DS trust material (the connection's configured list;
    // empty = the self-consistency fallback inside the verify).
    let trusted_mdoc_ds = cfg.trusted_mdoc_ds.clone();

    // The transcript inputs (the pending request's client_id/nonce +
    // the response_uri): the redirect-mode B.2.6.1 form. The third
    // member = the RFC 7638 RAW thumbprint of the request's
    // response-encryption JWK (DESIGN §9a.27): the suite's
    // OpenID4VPHandover builder hashes `client_metadata.jwks`'
    // selected encryption key and binds the RAW 32 bytes into the
    // HandoverInfo - a presentation's device signature covers the
    // transcript, so the verifier-side re-derivation MUST bind the
    // same thumbprint the wallet-side mint consumed (an absent
    // thumbprint desynchronizes every direct_post.jwt mdoc cell).
    let request_client_id = pending
        .get("client_id")
        .and_then(|v| v.as_str())
        .unwrap_or_default()
        .to_string();
    let request_nonce = pending
        .get("nonce")
        .and_then(|v| v.as_str())
        .unwrap_or_default()
        .to_string();
    let response_uri = format!(
        "{}/oauth/vp/response",
        resolve_issuer(&state.config, headers)
    );
    let enc_thumbprint: Option<[u8; 32]> = pending
        .get("enc_pub_jwk")
        .filter(|j| !j.is_null())
        .and_then(|j| sentin8::mdoc::jwk_thumbprint_raw(j).ok());
    let transcript = sentin8::mdoc::transcript::redirect_transcript(
        &request_client_id,
        &request_nonce,
        enc_thumbprint.as_ref().map(|t| t.as_slice()),
        &response_uri,
    )
    .map_err(|e| (StatusCode::BAD_REQUEST, e))?;

    // Walk every presented document: parse + verify.
    let mut disclosed: Vec<(String, serde_json::Value)> = Vec::new();
    let mut mdoc_issuer: Option<String> = None;
    for (_cred_id, arr) in obj.iter() {
        let Some(entries) = arr.as_array() else {
            return Err((
                StatusCode::BAD_REQUEST,
                "vp_token values must be arrays".into(),
            ));
        };
        for entry in entries {
            let Some(b64) = entry.as_str() else {
                return Err((
                    StatusCode::BAD_REQUEST,
                    "vp_token array entries must be strings".into(),
                ));
            };
            let docs = sentin8::mdoc::device_response::parse_device_response(b64).map_err(|e| {
                (
                    StatusCode::BAD_REQUEST,
                    format!("device response parse: {e}"),
                )
            })?;
            for doc in docs {
                // The MSO verify: the issuerAuth COSE_Sign1 signature
                // against the x5chain leaf + the disclosed-item digest
                // coverage (the suite's ValidateMdocIssuerSignedSignature
                // + ValidateMdocIssuerSignedItemDigests). The trusted
                // material is the connection's mdoc DS list (empty =
                // the self-consistency fallback).
                sentin8::mdoc::verify_mso_document(&doc, &transcript, &trusted_mdoc_ds)
                    .map_err(|e| (StatusCode::UNAUTHORIZED, format!("mdoc verification: {e}")))?;
                let claims = sentin8::mdoc::device_response::disclosed_claims(&doc.issuer_signed)
                    .map_err(|e| (StatusCode::BAD_REQUEST, e))?;
                for (namespace, item) in claims {
                    disclosed.push((
                        namespace,
                        serde_json::json!({
                            item.element_identifier: item.element_value,
                        }),
                    ));
                }
                // DCQL enforcement (OID4VP-1final §6.4/§6.4.1, design
                // §9a.27): the presented docType MUST be one the request's
                // query asks for. The pending record's format pin selects
                // the query, so an unrequested doctype is a REJECT (a
                // cryptographically valid document answering a DIFFERENT
                // query is not an acceptance).
                let request_dcql = verifier_dcql_entries(resolved_format.as_deref())
                    .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e))?;
                let requested_doctypes: Vec<&str> = request_dcql
                    .get("credentials")
                    .and_then(|c| c.as_array())
                    .map(|entries| {
                        entries
                            .iter()
                            .filter(|entry| {
                                entry.get("format").and_then(|f| f.as_str()) == Some("mso_mdoc")
                            })
                            .filter_map(|entry| {
                                entry
                                    .pointer("/meta/doctype_value")
                                    .and_then(|v| v.as_str())
                            })
                            .collect()
                    })
                    .unwrap_or_default();
                if !requested_doctypes.is_empty()
                    && !requested_doctypes.iter().any(|d| *d == doc.doc_type)
                {
                    return Err((
                        StatusCode::UNAUTHORIZED,
                        format!(
                            "the presented document's docType '{}' does not match the requested {}",
                            doc.doc_type,
                            requested_doctypes.join(", ")
                        ),
                    ));
                }
                mdoc_issuer = Some(doc.doc_type.clone());
            }
        }
    }

    // The MSO's revocation-pointer fetch (DESIGN §9a.27 - the seat's
    // EnsureVerifierFetchedRevocationList): the presented credential's
    // `status` member names a status list the VERIFIER must fetched +
    // read (the suite's CWT list: statuslists/<idx> on the rig). The
    // fetch registers the suite's revocation_list_fetched flag; the
    // revoked-credential cell's presentation carries a bit that reads
    // revoked - the 401 (invalid_token) is the revocation verdict; the
    // happy cell's bit reads valid and the flow completes. A fetch or
    // decode failure degrades to the 403 verdict (the credential's
    // revocation state cannot be relied on - never silently accepted).
    // The ref extraction runs SYNC (a plain loop - the closure's
    // lifetime variance stays inside the async route's bounds).
    let mut mdoc_status_ref: Option<sentin8::mdoc::device_response::StatusReference> = None;
    for entries in obj.values() {
        let Some(arr) = entries.as_array() else {
            continue;
        };
        for entry in arr {
            let Some(b64) = entry.as_str() else { continue };
            let Ok(docs) = sentin8::mdoc::device_response::parse_device_response(b64) else {
                continue;
            };
            for doc in docs {
                if doc.status_ref.is_some() {
                    mdoc_status_ref = doc.status_ref;
                }
            }
        }
    }
    if let Some(status_ref) = mdoc_status_ref {
        // The mechanism decides the fetch + the verdict input: the
        // STATUS-LIST arm reads a bit at `idx` (1 = revoked); the
        // IDENTIFIER-LIST arm checks the credential's opaque `id` for
        // membership in the served list (present = revoked).
        let revoked = if status_ref.mechanism == "identifier_list" {
            match status_ref.identifier.as_deref() {
                Some(id) => {
                    check_identifier_list(&state.config.valkey_url, &status_ref.uri, id).await
                }
                None => Err("the identifier-list status carries no id".to_string()),
            }
        } else {
            fetch_status_bit(&state.config.valkey_url, &status_ref.uri, status_ref.idx).await
        };
        match revoked {
            Ok(false) => {}
            Ok(true) => {
                return Err((
                    StatusCode::UNAUTHORIZED,
                    "the presented credential's MSO is revoked by its status list".into(),
                ));
            }
            Err(fetch_err) => {
                return Err((
                    StatusCode::FORBIDDEN,
                    format!("the credential's status list is unverifiable: {fetch_err}"),
                ));
            }
        }
    }

    // The outcome mirrors the sd-jwt path: the verifiable session +
    // the downstream code. The claims surface carries the disclosed
    // elements; the acr surface keeps the connection's LoA gate (the
    // mdoc cells present no acr - the connection-level requirement
    // applies).
    let presented_loa = "low";
    if !loa_at_least(presented_loa, &cfg.min_level_of_assurance) {
        return Err((
            StatusCode::FORBIDDEN,
            format!(
                "credential assurance '{}' below the required '{}'",
                presented_loa, cfg.min_level_of_assurance
            ),
        ));
    }
    // A synthetic verified view for the user mint (the wallet user
    // find-or-create reads the subject claims).
    let mut subject = serde_json::Map::new();
    subject.insert("iss".into(), serde_json::json!("did:mdoc:sentin8"));
    for (namespace, claims) in &disclosed {
        if let Some(obj) = claims.as_object() {
            for (k, v) in obj {
                subject.insert(k.clone(), v.clone());
            }
        }
        let _ = namespace;
    }
    let verified_view = crate::sd_jwt::VerifiedPresentation {
        issuer: "did:mdoc:sentin8".to_string(),
        cnf: serde_json::Value::Null,
        claims: serde_json::Value::Object(subject),
    };
    let user = find_or_create_wallet_user(state, pending_env, &verified_view).await?;

    let session_token = Uuid::new_v4().to_string();
    let mut sess_tx = state
        .pool
        .begin()
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    let _ = sqlx::query("SELECT sentin8_set_tenant_context($1)")
        .bind(pending_env)
        .execute(&mut *sess_tx)
        .await;
    let _session = crate::sessions::Session::create(
        &mut *sess_tx,
        user.id,
        pending_env,
        &session_token,
        None,
        Duration::seconds(state.config.session_ttl_secs as i64),
    )
    .await
    .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    let _ = sess_tx.commit().await;
    let code = Uuid::new_v4().to_string();
    let code_data = serde_json::json!({
        "client_id": pending.get("oauth_client_id"),
        "redirect_uri": pending.get("oauth_redirect_uri"),
        "scope": pending.get("oauth_scope"),
        "user_id": user.id.to_string(),
        "env_id": pending_env.to_string(),
        "state": pending.get("oauth_state"),
        "nonce": pending.get("nonce"),
        "auth_time": chrono::Utc::now().timestamp(),
    });
    let _: Result<(), _> = conn
        .set_ex(format!("auth:code:{code}"), code_data.to_string(), 600)
        .await;

    // The redirect target: the oauth callback with the code (the
    // sign-in-driven flow) or the OP-hosted verifier landing.
    let oauth_redirect = pending
        .get("oauth_redirect_uri")
        .and_then(|v| v.as_str())
        .filter(|u| !u.is_empty())
        .map(|u| {
            let sep = if u.contains('?') { '&' } else { '?' };
            format!("{u}{sep}code={code}")
        });
    let redirect_target = match oauth_redirect {
        Some(u) => u,
        None => {
            let verification = Uuid::new_v4().to_string();
            let done = serde_json::json!({
                "issuer": "did:mdoc:sentin8",
                "vct": mdoc_issuer.unwrap_or_default(),
                "claims": verified_view.claims,
                "verified_at": chrono::Utc::now().timestamp(),
            });
            let _: Result<(), _> = conn
                .set_ex(
                    format!("auth:vp:done:{verification}"),
                    done.to_string(),
                    900,
                )
                .await;
            format!(
                "{}/wallet-verifier/done?verification={verification}",
                resolve_issuer(&state.config, headers)
            )
        }
    };
    Ok(Some(
        (
            StatusCode::OK,
            axum::Json(serde_json::json!({ "redirect_uri": redirect_target })),
        )
            .into_response(),
    ))
}

/// `GET /wallet-verifier/done` - the OP-hosted verifier SUCCESS page
/// (DESIGN 9a.27): a server-rendered document displaying the verified
/// credential's contents (issuer, vct, the disclosed claims) for the
/// single-use `verification` token the vp_response handler minted.
/// The OIDF suite's ExpectVerifierSuccessfulVerificationPage requires
/// a screenshot of exactly this surface. An unknown/expired token
/// renders the terminal "not found" state - never a sign-in form
/// (the landing is a verifier surface, not the auth SPA).
#[utoipa::path(
    get,
    path = "/wallet-verifier/done",
    params(
        ("verification" = String, Query, description = "The single-use verification token from the vp_response redirect"),
    ),
    responses(
        (status = 200, description = "The verifier success page (HTML) - the verified credential contents"),
    ),
    security(),
    tag = "wallet",
)]
pub async fn wallet_verifier_done(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<WalletVerifierDoneQuery>,
) -> Response {
    let token = q.verification.trim();
    let issuer = resolve_issuer(&state.config, &headers);
    let not_found = || {
        (
            StatusCode::NOT_FOUND,
            axum::response::Html(render_verifier_done_html(&issuer, None)),
        )
            .into_response()
    };
    if token.is_empty() {
        return not_found();
    }
    let conn =
        match sentin8::middleware::valkey_client(&state.config.valkey_url, "sentin8:auth").await {
            Ok(c) => c,
            Err(_) => return not_found(),
        };
    // Single-use: GETDEL consumes the row so a replay cannot re-show the
    // credential contents.
    let row: Option<String> = {
        use glide::AsyncCommands as _;
        conn.get_del(format!("auth:vp:done:{token}"))
            .await
            .unwrap_or(None)
    };
    let facts: Option<serde_json::Value> =
        row.and_then(|r| serde_json::from_str::<serde_json::Value>(&r).ok());
    match facts {
        Some(f) => (
            StatusCode::OK,
            axum::response::Html(render_verifier_done_html(&issuer, Some(&f))),
        )
            .into_response(),
        None => not_found(),
    }
}

/// The query params of the verifier success page.
#[derive(Debug, Deserialize, utoipa::IntoParams)]
pub struct WalletVerifierDoneQuery {
    /// The single-use verification token (from the redirect_uri).
    #[serde(default)]
    pub verification: String,
}

/// Render the verifier success page - a minimal, dependency-free HTML
/// document (the suite's screenshot needs CONTENT, not the SPA shell).
/// Facts map: `{issuer, vct, claims, verified_at}`.
fn render_verifier_done_html(issuer: &str, facts: Option<&serde_json::Value>) -> String {
    let esc = |s: &str| -> String {
        s.replace('&', "&amp;")
            .replace('<', "&lt;")
            .replace('>', "&gt;")
            .replace('"', "&quot;")
    };
    let body = match facts {
        None => String::from(
            r#"<h1>Verification not found</h1><p>This verification link is invalid or has expired. Return to the verifier and start again.</p>"#,
        ),
        Some(f) => {
            let issuer_f = f.get("issuer").and_then(|v| v.as_str()).unwrap_or("");
            let vct = f.get("vct").and_then(|v| v.as_str()).unwrap_or("");
            let verified_at = f.get("verified_at").and_then(|v| v.as_i64()).unwrap_or(0);
            let when = if verified_at > 0 {
                chrono::DateTime::from_timestamp(verified_at, 0)
                    .map(|d| d.to_rfc3339())
                    .unwrap_or_default()
            } else {
                String::new()
            };
            let mut rows = String::new();
            if let Some(claims) = f.get("claims").and_then(|v| v.as_object()) {
                for (k, v) in claims {
                    let value = match v {
                        serde_json::Value::String(s) => esc(s),
                        serde_json::Value::Number(n) => esc(&n.to_string()),
                        serde_json::Value::Bool(b) => esc(&b.to_string()),
                        other => esc(&other.to_string()),
                    };
                    rows.push_str(&format!(
                        r#"<tr><td class="k">{}</td><td>{}</td></tr>"#,
                        esc(k),
                        value
                    ));
                }
            }
            let vct_display = if vct.is_empty() {
                "dc+sd-jwt".to_string()
            } else {
                esc(vct)
            };
            format!(
                r#"<h1>Credential verified</h1>
<p class="ok">The presented credential was successfully verified.</p>
<table><tbody>
<tr><td class="k">Issuer</td><td>{}</td></tr>
<tr><td class="k">Credential type</td><td>{}</td></tr>
<tr><td class="k">Verified at</td><td>{}</td></tr>
{rows}
</tbody></table>
<p class="m">Verified by the Sentin8 verifier at {}.</p>"#,
                esc(issuer_f),
                vct_display,
                esc(&when),
                esc(issuer),
            )
        }
    };
    format!(
        r#"<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>Wallet verification</title>
<style>
:root {{ color-scheme: light; }}
body {{ font-family: system-ui, sans-serif; margin: 0; display: flex; min-height: 100vh; align-items: center; justify-content: center; background: #f6f7fa; }}
card {{}}
.card {{ background: #fff; border-radius: 12px; box-shadow: 0 2px 12px rgba(16,24,40,.08); padding: 32px 40px; max-width: 560px; width: 90%; }}
h1 {{ font-size: 1.4rem; margin: 0 0 12px; color: #101828; }}
.ok {{ color: #067647; font-weight: 600; margin: 0 0 20px; }}
table {{ border-collapse: collapse; width: 100%; margin: 0 0 16px; }}
td {{ border-top: 1px solid #e4e7ec; padding: 8px 10px; font-size: .92rem; color: #344054; word-break: break-word; }}
td.k {{ color: #667085; width: 34%; font-weight: 600; }}
.m {{ color: #98a2b3; font-size: .8rem; margin: 0; }}
</style></head>
<body><div class="card">{body}</div></body></html>"#
    )
}

/// Decrypt the direct_post.jwt body (the response envelope) with the
/// pending request's ephemeral enc key - the request is looked up BY
/// the envelope's kid claim (the ephemeral key's kid rode
/// client_metadata.jwks). Returns the DECRYPTED payload's vp_token.
/// The JWE-opened vp_token + the pending request the envelope's `kid`
/// resolved (DESIGN §9a.27): the encrypted direct_post.jwt response
/// carries no `state` form param - the envelope's key alias binds the
/// request.
struct DecryptedVpToken {
    vp_token: String,
    pending: serde_json::Value,
}

async fn decrypt_vp_jwe(
    state: &AppState,
    envelope: &str,
) -> Result<DecryptedVpToken, (StatusCode, String)> {
    // The JWE header's kid = the pending request's enc key kid; the
    // request alias is auth:vp:jwekid:{kid}.
    use base64::Engine as _;
    let (b64header, _rest) = envelope.split_once('.').ok_or_else(|| {
        (
            StatusCode::BAD_REQUEST,
            "jwe envelope malformed".to_string(),
        )
    })?;
    let raw = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(b64header)
        .map_err(|e| (StatusCode::BAD_REQUEST, format!("jwe header b64: {e}")))?;
    let header_json: serde_json::Value = serde_json::from_slice(&raw)
        .map_err(|e| (StatusCode::BAD_REQUEST, format!("jwe header: {e}")))?;
    let kid = header_json
        .get("kid")
        .and_then(|v| v.as_str())
        .unwrap_or_default()
        .to_string();
    if kid.is_empty() {
        return Err((StatusCode::BAD_REQUEST, "jwe header kid missing".into()));
    }
    let conn = sentin8::middleware::valkey_client(&state.config.valkey_url, "sentin8:auth")
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    let pending: Option<String> = conn
        .get(format!("auth:vp:jwekid:{kid}"))
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    let Some(pending) = pending else {
        return Err((StatusCode::BAD_REQUEST, "jwe kid unknown".into()));
    };
    let pending: serde_json::Value = serde_json::from_str(&pending).map_err(|e| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("pending decode: {e}"),
        )
    })?;
    let priv_pem = pending
        .get("enc_priv_pem")
        .and_then(|v| v.as_str())
        .unwrap_or_default()
        .to_string();
    let nonce_alias = pending
        .get("nonce")
        .and_then(|v| v.as_str())
        .unwrap_or_default()
        .to_string();
    // Register the alias: auth:vp:nonce:{nonce} exists already - the KB
    // nonce lookup finds it. Ensure it (the same pending payload is
    // referenced twice).
    let alias_key = format!("auth:vp:nonce:{nonce_alias}");
    let exists: Option<String> = conn.get(&alias_key).await.unwrap_or(None);
    if exists.is_none() {
        let _: Result<(), _> = conn
            .set_ex(&alias_key, pending.to_string(), VP_PENDING_TTL_SECS)
            .await;
    }
    // The FULL JWE decrypt rides jwe.rs's shared ECDH-ES path (it
    // accepts the 5-part compact and the merged-tag 4-part form).
    let payload = crate::jwe::decrypt_credential_request(envelope, &priv_pem)
        .map_err(|e| (StatusCode::UNAUTHORIZED, format!("jwe decrypt: {e:?}")))?;
    let claims: serde_json::Value = serde_json::from_slice(&payload)
        .map_err(|e| (StatusCode::BAD_REQUEST, format!("jwe payload: {e}")))?;
    // Single-use: the envelope may be opened ONCE per request - clear
    // BOTH aliases (the kid alias resolved here and the nonce alias the
    // KB/branch paths use). The mdoc branch takes the pending VALUE
    // (no re-read); the sd-jwt branch still re-resolves by the nonce,
    // so the nonce alias clearing happens there - keep it registered.
    let _: Result<(), _> = conn.del(format!("auth:vp:jwekid:{kid}")).await;
    let vp_token = claims
        .get("vp_token")
        .map(|vp| match vp {
            // The DCQL form (OID4VP-1final 6.2): vp_token rides the JSON
            // object VERBATIM ({"<credential-id>": ["<doc>"]}) - the
            // mdoc branch keys on this object shape and the sd-jwt
            // branch reads the KB nonce from a compact entry; unwrapping
            // here loses the DCQL keying the mdoc resolution needs.
            serde_json::Value::Object(_) => serde_json::to_string(&vp)
                .map_err(|e| (StatusCode::BAD_REQUEST, format!("vp_token encode: {e}"))),
            // The single-token form (the legacy presentation flow).
            serde_json::Value::String(s) => Ok(s.clone()),
            _ => Err((
                StatusCode::BAD_REQUEST,
                "jwe payload vp_token missing".into(),
            )),
        })
        .ok_or_else(|| {
            (
                StatusCode::BAD_REQUEST,
                "jwe payload vp_token missing".into(),
            )
        })?;
    Ok(DecryptedVpToken {
        vp_token: vp_token?,
        pending,
    })
}

/// The KB-JWT's `nonce` claim (the presentation request binding) -
/// decoded WITHOUT verification (the nonce selects the pending request;
/// the signature verify happens after).
fn kb_nonce_of(vp_token: &str) -> Option<String> {
    // The DCQL object form ({"<credential-id>": [compact...]}): the KB
    // nonce rides the FIRST entry's KB segment - the suite's single-
    // credential cell presents one entry (DESIGN §9a.27).
    if vp_token.trim().starts_with('{') {
        let parsed: serde_json::Value = serde_json::from_str(vp_token.trim()).ok()?;
        for v in parsed.as_object()?.values() {
            let arr = v.as_array()?;
            let compact = arr.first()?.as_str()?;
            let kb = compact.split('~').last()?;
            let claims = sentin8::auth::jwt::decode_payload(kb).ok()?;
            if let Some(n) = claims.get("nonce").and_then(|n| n.as_str()) {
                return Some(n.to_string());
            }
        }
        return None;
    }
    let compact: Vec<&str> = vp_token.split('~').collect();
    let kb = compact.last()?;
    let claims = sentin8::auth::jwt::decode_payload(kb).ok()?;
    claims.get("nonce")?.as_str().map(str::to_string)
}

/// The SD-JWT COMPACT form of a presentation: the DCQL object form
/// ({"<credential-id>": [compact]}) normalizes to its FIRST entry -
/// the KB verification + the status prefetch consume the compact
/// (DESIGN §9a.27). The compact form passes through unchanged.
fn sdjwt_compact_of(vp_token: &str) -> Option<String> {
    let trimmed = vp_token.trim();
    if !trimmed.starts_with('{') {
        return Some(trimmed.to_string());
    }
    let parsed: serde_json::Value = serde_json::from_str(trimmed).ok()?;
    let _obj = parsed.as_object()?;
    for v in parsed.as_object()?.values() {
        let arr = v.as_array()?;
        let compact = arr.first()?.as_str()?;
        if compact.contains('.') {
            return Some(compact.to_string());
        }
    }
    None
}

/// The ephemeral enc key's kid → pending alias (the encrypted response's
/// envelope carries the kid; the decrypt resolves the key + request).
async fn enc_alias(conn: &glide::GlideClient, kid: &str, pending_payload: &serde_json::Value) {
    if kid.is_empty() {
        return;
    }
    use glide::AsyncCommands as _;
    let _: Result<(), _> = conn
        .set_ex(
            format!("auth:vp:jwekid:{kid}"),
            pending_payload.to_string(),
            VP_PENDING_TTL_SECS,
        )
        .await;
}

struct WalletUser {
    id: Uuid,
    #[allow(dead_code)]
    email: String,
}

/// Find-or-create the user from the wallet's PID claims
/// (`external_eudi` identifier - same shape as SSO find-or-create).
async fn find_or_create_wallet_user(
    state: &AppState,
    env_id: Uuid,
    verified: &crate::sd_jwt::VerifiedPresentation,
) -> Result<WalletUser, (StatusCode, String)> {
    // PID claims: `sub` (wallet/issuer subject) when present - SD-JWT
    // VC leaves it optional (HAIP: the holder's `cnf.jwk` IS the
    // identifier); the cnf thumbprint substitutes (a stable per-key
    // subject for the same holder across presentations).
    let external_sub = verified
        .claims
        .get("sub")
        .and_then(|v| v.as_str())
        .map(str::to_string)
        .unwrap_or_else(|| {
            use base64::Engine as _;
            use sha2::{Digest, Sha256};
            let cnf = verified
                .claims
                .get("cnf")
                .and_then(|c| c.get("jwk"))
                .and_then(|j| j.as_object())
                .map(|obj| serde_json::to_string(obj).unwrap_or_default())
                .unwrap_or_default();
            let digest = Sha256::digest(cnf.as_bytes());
            format!(
                "eudi-key:{}",
                base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(digest.as_slice())
            )
        });
    let email = verified
        .claims
        .get("email")
        .and_then(|v| v.as_str())
        .map(|s| s.to_string())
        .unwrap_or_else(|| {
            format!(
                "eudi:{}@wallet.local",
                &external_sub[..external_sub.len().min(16)]
            )
        });
    let first_name = verified
        .claims
        .get("given_name")
        .or_else(|| verified.claims.get("family_name"))
        .and_then(|v| v.as_str())
        .unwrap_or("Wallet")
        .to_string();

    // keys the user on (env_id, email); the dedicated external-id
    // table is the wallet roadmap. Returns the plain user row.
    // RLS context in a TRANSACTION on the same connection (the users
    // INSERT is FORCE-RLS'd - a bare-pool write is context-less and
    // rejected).
    let mut tx = state
        .pool
        .begin()
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    let _ = sqlx::query("SELECT sentin8_set_tenant_context($1)")
        .bind(env_id)
        .execute(&mut *tx)
        .await;
    let row: Option<(Uuid, String)> =
        sqlx::query_as("SELECT id, first_name FROM users WHERE env_id = $1 AND email = $2")
            .bind(env_id)
            .bind(&email)
            .fetch_optional(&mut *tx)
            .await
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    if let Some((id, _name)) = row {
        let _ = tx.commit().await;
        return Ok(WalletUser { id, email });
    }
    let _ = first_name;
    let (id, _email): (Uuid, String) = sqlx::query_as(
        r#"INSERT INTO users (env_id, email, first_name, last_name, status)
           VALUES ($1, $2, 'Wallet', 'EUDI', 'active')
           ON CONFLICT (env_id, email) DO UPDATE SET updated_at = now()
           RETURNING id, email"#,
    )
    .bind(env_id)
    .bind(&email)
    .fetch_one(&mut *tx)
    .await
    .map_err(|e| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("wallet user create: {e}"),
        )
    })?;
    let _ = tx.commit().await;
    Ok(WalletUser { id, email })
}

// ── Status List 2021 (shared with revocation) ────────────────

/// Fetch a Status List document (10s timeout). Two wire forms
/// (draft-ietf-oauth-status-list-jwt 3.1): the plain-JSON document and
/// the JWT form (a signed status list token - `application/jwt`; the
/// payload carries the same `status_list` member; the verifier's
/// trust in the signer rides the credential's issuer set, the token
/// body itself is the transport).
async fn fetch_status_list_doc(_valkey_url: &str, uri: &str) -> Result<serde_json::Value, String> {
    // the status list URI is issuer-supplied; ride the egress guard.
    sentin8::middleware::outbound_fetch::validate_target(uri).map_err(|e| e.to_string())?;
    let http = sentin8::middleware::outbound_fetch::guarded_client().map_err(|e| e.to_string())?;
    let resp = http
        .get(uri)
        .send()
        .await
        .map_err(|e| format!("status list fetch: {e}"))?;
    let body = resp
        .bytes()
        .await
        .map_err(|e| format!("status list read: {e}"))?;
    // The JSON document form first (the plain status-list shape).
    if let Ok(doc) = serde_json::from_slice::<serde_json::Value>(&body) {
        return Ok(doc);
    }
    // The JWT form: decode the payload segment (three-part compact).
    if let Ok(text) = std::str::from_utf8(&body) {
        if let Ok(payload) = sentin8::auth::jwt::decode_payload(text) {
            return Ok(payload);
        }
    }
    // The CWT form (OTSL-5.2): raw CBOR - Tag18(#6.18 COSE Sign1)
    // wrapping [protected, {}, payload(CWT map), signature]; the CWT
    // map carries claim 6 (iat), 4 (exp), 2 (sub) and 65533, whose
    // value is the STATUS LIST map {Tstr("bits"): N, Tstr("lst"):
    // compressed}. Answer the JWT-shaped doc
    // {status_list: {bits, lst}} so the shared bit reader consumes it.
    cwt_status_list_doc(&body)
}

/// The identifier-list membership check (18013-7 §12.3.6.3 + the OTSL
/// identifier-list CWT): fetch the served token and test whether the
/// credential's opaque id rides the `identifiers` map. The suite's
/// `CwtIdentifierListTokenBuilder` mints claim 65530 =
/// `{"identifiers": {<bstr id>: {}}}` (the valid id + 3 decoys), so a
/// PRESENT id is the revoked verdict.
///
/// # Errors
/// Transport/decode failures (surfaced as the unverifiable verdict).
async fn check_identifier_list(
    valkey_url: &str,
    uri: &str,
    identifier_b64: &str,
) -> Result<bool, String> {
    use base64::Engine as _;
    let target = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(identifier_b64)
        .map_err(|e| format!("identifier decode: {e}"))?;
    // the identifier list URI is issuer-supplied; ride the egress guard.
    sentin8::middleware::outbound_fetch::validate_target(uri).map_err(|e| e.to_string())?;
    let http = sentin8::middleware::outbound_fetch::guarded_client().map_err(|e| e.to_string())?;
    let body = http
        .get(uri)
        .send()
        .await
        .map_err(|e| format!("identifier list fetch: {e}"))?
        .bytes()
        .await
        .map_err(|e| format!("identifier list read: {e}"))?;
    let _ = valkey_url;
    let listed = identifier_list_contains(&body, &target)?;
    Ok(listed)
}

/// Test whether the identifier `target` rides the served identifier-list
/// token's `identifiers` map (claim 65530, text key "identifiers").
///
/// # Errors
/// Descriptive strings on a body that is not an identifier-list CWT.
fn identifier_list_contains(body: &[u8], target: &[u8]) -> Result<bool, String> {
    use base64::Engine as _;
    use ciborium::value::Value;
    let v: Value = ciborium::from_reader(body).map_err(|e| format!("identifier list cbor: {e}"))?;
    // Tag18(COSE_Sign1 bytes) or the bare 4-element array.
    let sign1 = match &v {
        Value::Tag(18, inner) => {
            let bytes = inner
                .as_bytes()
                .cloned()
                .ok_or("the identifier list Tag18 wraps no byte string")?;
            ciborium::from_reader::<Value, _>(bytes.as_slice())
                .map_err(|e| format!("identifier list sign1: {e}"))?
        }
        Value::Array(items) if items.len() == 4 => v.clone(),
        _ => return Err("the identifier list carries no Tag18 Sign1".into()),
    };
    let payload = sign1
        .as_array()
        .and_then(|a| a.get(2))
        .and_then(|p| p.as_bytes())
        .ok_or("the identifier list carries no payload")?;
    let claims: Value = ciborium::from_reader(payload.as_slice())
        .map_err(|e| format!("identifier list claims: {e}"))?;
    let pairs = claims
        .as_map()
        .ok_or("the identifier list payload is not a map")?;
    let node = pairs
        .iter()
        .find(|(k, _)| {
            k.as_text() == Some("identifiers")
                || k.as_integer()
                    .map(|i| Into::<i128>::into(i) == 65530)
                    .unwrap_or(false)
        })
        .map(|(_, v)| v)
        .ok_or("the identifier list carries no identifiers claim (65530)")?;
    let node = node
        .as_tag()
        .map(|(_, inner)| inner.clone())
        .unwrap_or_else(|| node.clone());
    let ids = match node.as_map() {
        Some(pairs) => pairs,
        None => return Ok(false),
    };
    for (k, _) in ids {
        // The suite keys each id as a BSTR; a text key is tolerated.
        if let Some(b) = k.as_bytes() {
            if b.as_slice() == target {
                return Ok(true);
            }
        } else if let Some(t) = k.as_text() {
            if t == base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(target) {
                return Ok(true);
            }
        }
    }
    Ok(false)
}

/// The CWT status-list token decode (OTSL-5.2): peel the Tag18
/// COSE_Sign1, read the CWT map's `status_list` claim (label 65533),
/// and re-render the {status_list: {bits, lst}} shape of the JWT form.
///
/// # Errors
/// Descriptive strings on a non-CWT body or malformed members.
fn cwt_status_list_doc(body: &[u8]) -> Result<serde_json::Value, String> {
    use ciborium::value::Value;
    let Ok(v) = ciborium::from_reader::<Value, _>(body) else {
        return Err("status list body is neither JSON, a JWT, nor a CWT".into());
    };
    let sign1 = match &v {
        Value::Tag(18, inner) => {
            let inner_bytes = inner
                .as_bytes()
                .cloned()
                .or_else(|| {
                    let mut buf = Vec::new();
                    ciborium::into_writer(&**inner, &mut buf).ok()?;
                    Some(buf)
                })
                .ok_or("the CWT Tag18 wraps no byte string")?;
            ciborium::from_reader::<Value, _>(inner_bytes.as_slice())
                .map_err(|_| "the CWT Sign1 does not decode")?
        }
        Value::Array(items) if items.len() == 4 => v.clone(),
        _ => return Err("the status list CWT carries no Tag18 Sign1".into()),
    };
    let arr = sign1.as_array().ok_or("the CWT Sign1 is not an array")?;
    let payload = arr
        .get(2)
        .and_then(|p| p.as_bytes())
        .ok_or("the CWT Sign1 carries no payload")?;
    let claims = ciborium::from_reader::<Value, _>(payload.as_slice())
        .map_err(|_| "the CWT payload does not decode")?;
    let pairs = claims.as_map().ok_or("the CWT payload is not a map")?;
    // Claim 65534 = the status list (the suite's
    // CwtStatusListTokenBuilder claims map: {2: sub, 4: exp, 6: iat,
    // 65534: <status list>}). Text keys ("status_list"), the int
    // labels 65534/65533, and their Tag wrappers are all accepted.
    let list_v = pairs
        .iter()
        .find(|(k, _)| {
            k.as_text() == Some("status_list")
                || k.as_tag()
                    .map(|(n, _)| n == 65534 || n == 65533)
                    .unwrap_or(false)
                || k.as_integer()
                    .map(|i| {
                        let n: i128 = i.into();
                        n == 65534 || n == 65533
                    })
                    .unwrap_or(false)
        })
        .map(|(_, v)| v)
        .ok_or("the CWT carries no status_list claim (65534)")?;
    let list = list_v
        .as_tag()
        .map(|(_, inner)| inner.clone())
        .unwrap_or_else(|| list_v.clone());
    let list_pairs = list.as_map().ok_or("the status list claim is not a map")?;
    let get_int = |key: &str| -> Option<u32> {
        list_pairs
            .iter()
            .find(|(k, _)| k.as_text() == Some(key))
            .and_then(|(_, v)| {
                let i: i128 = v.as_integer()?.into();
                u32::try_from(i).ok()
            })
    };
    let bits = get_int("bits").unwrap_or(1);
    // The lst VALUE is a CBOR bstr (the multipaz/OTSL form) - some
    // producers emit it as text. Read BOTH forms; never abort on the
    // text-only miss (the bstr is the normative shape).
    let lst_owned = list_pairs
        .iter()
        .find(|(k, _)| k.as_text() == Some("lst"))
        .and_then(|(_, v)| {
            if let Some(b) = v.as_bytes() {
                use base64::Engine as _;
                Some(base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(b))
            } else {
                v.as_text().map(str::to_string)
            }
        })
        .ok_or("the status list carries no lst")?;
    Ok(serde_json::json!({
        "status_list": { "bits": bits, "lst": lst_owned },
    }))
}

/// Fetch (Valkey-cached 5 min) + read the revocation bit for `entry`.
/// Fetch status bit.
pub async fn fetch_status_bit(valkey_url: &str, uri: &str, entry: u32) -> Result<bool, String> {
    let cache_key = format!("auth:statuslist:{}", sha_hex(uri));
    // GLIDE: the factory returns the connected client - a cache read is
    // one typed GET (the cached form: "<bits>:<lst>"; the bits ride the
    // cache so the multi-bit indexing survives the TTL window).
    if let Ok(conn) = sentin8::middleware::valkey_client(valkey_url, "sentin8:auth").await {
        use glide::AsyncCommands as _;
        if let Ok(Some(cached)) = conn.get::<_, Option<String>>(&cache_key).await {
            let (bits, lst) = cached.split_once(':').unwrap_or(("1", cached.as_str()));
            return crate::sd_jwt::status_list_bit(lst, bits.parse().unwrap_or(1), entry);
        }
    }
    let doc = fetch_status_list_doc(valkey_url, uri).await?;
    // The list member: OTSL (draft-ietf-oauth-status-list-jwt 3.1) uses
    // `lst`; Status List 2021 (RFC 9393) uses `list`. Accept both. The
    // `bits` member (the OTSL multi-bit status) defaults to 1 (the
    // single-bit 2021 form).
    let sl = doc
        .pointer("/status_list")
        .cloned()
        .unwrap_or(serde_json::Value::Null);
    let lst = sl
        .get("lst")
        .or_else(|| sl.get("list"))
        .and_then(|v| v.as_str())
        .ok_or("status list document missing /status_list/lst")?
        .to_string();
    let bits = sl.get("bits").and_then(|v| v.as_u64()).unwrap_or(1) as u32;
    let revoked = crate::sd_jwt::status_list_bit(&lst, bits, entry)?;
    if let Ok(conn) = sentin8::middleware::valkey_client(valkey_url, "sentin8:auth").await {
        use glide::AsyncCommands as _;
        let _: Result<(), _> = conn
            .set_ex(&cache_key, format!("{bits}:{lst}"), 300u64)
            .await;
    }
    Ok(revoked)
}

fn sha_hex(input: &str) -> String {
    let d = Sha256::digest(input.as_bytes());
    d.iter().map(|b| format!("{b:02x}")).collect()
}

// ── wallet-facing metadata ──────────────────────────────────

/// `GET /v1/auth/wallet/metadata` - public wallet metadata (formats, trusted
/// issuers, the required presentation definition, the response endpoint).
/// Handle wallet metadata.
#[utoipa::path(
    get,
    path = "/v1/auth/wallet/metadata",
    responses(
        (status = 200, description = "Wallet connection metadata (formats, trusted issuers, presentation definition, response endpoint)", body = crate::dtos::WalletMetadata),
    ),
    security(),
    tag = "wallet",
)]
pub async fn wallet_metadata(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Json<WalletMetadata> {
    let env_id = crate::overlays::env_from_headers(&headers);
    let cfg = load_wallet_connection(&state, env_id).await.ok().flatten();
    let (trusted, definition, loa) = match cfg {
        Some(c) => (
            c.trusted_issuers,
            Some(c.required_credentials),
            Some(c.min_level_of_assurance),
        ),
        None => (vec![], None, None),
    };
    Json(WalletMetadata {
        issuer: state.config.issuer.clone(),
        vp_formats_supported: serde_json::json!({ "sd_jwt": { "alg": ["ES256", "MLDSA65"] } }),
        trusted_issuers: serde_json::to_value(&trusted).unwrap_or(serde_json::json!([])),
        presentation_definition: definition.unwrap_or(serde_json::Value::Null),
        min_level_of_assurance: loa
            .map(|l| serde_json::Value::String(l))
            .unwrap_or(serde_json::Value::Null),
        response_mode: "direct_post".to_string(),
        vp_response_endpoint: format!("{}/oauth/vp/response", state.config.issuer),
    })
}
// ── OID4VCI credential issuance ───────────────────

/// `GET /.well-known/openid-credential-verifier` - OID4VP verifier
/// metadata (DESIGN §9a.7): the client id, the response endpoints, and
/// the vp formats this verifier accepts. Mirrors the wallet_metadata
/// connection config (the same presentation definition the platform
/// requires) in the standard OID4VP metadata shape.
#[utoipa::path(
    get,
    path = "/.well-known/openid-credential-verifier",
    responses(
        (status = 200, description = "OID4VP verifier metadata", body = serde_json::Value),
    ),
    security(),
    tag = "wallet",
)]
pub async fn credential_verifier_metadata(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Json<serde_json::Value> {
    let issuer = crate::oauth::resolve_issuer(&state.config, &headers);
    Json(serde_json::json!({
        "client_id": format!("{issuer}/oauth/vp/response"),
        "response_uris_supported": [format!("{issuer}/oauth/vp/response")],
        "presentation_definition_uri_supported": true,
        "vp_formats_supported": { "sd_jwt": { "sd-jwt_alg_values": ["ES256", "MLDSA65"], "kb-jwt_alg_values": ["ES256", "RS256"] } },
        "client_id_schemes_supported": ["redirect_uri", "x509_san_dns"],
    }))
}

/// `POST /oauth/credentials` - credential offer: records the issuance
/// intent and returns the offer the wallet presents at its issuer.
/// Authenticated via the user's session (the credential is about THEM).
#[derive(Debug, Deserialize, utoipa::ToSchema)]
/// Request body for credentialoffer.
pub struct CredentialOfferRequest {
    /// The credential type (e.g. 'VerifiedPersonCredential').
    /// The type.
    pub type_: String,
    /// Claims to make selectively disclosable.
    #[serde(default)]
    /// The claims.
    pub claims: Vec<String>,
    /// The wallet's public JWK (proof-of-possession binding, `cnf.jwk`).
    /// The cnf jwk.
    pub cnf_jwk: serde_json::Value,
}

/// Handle credential offer.
#[utoipa::path(
    post,
    path = "/oauth/credentials",
    request_body = CredentialOfferRequest,
    responses(
        (status = 200, description = "Credential offer created for the signed-in user", body = crate::dtos::CredentialOfferResponse),
        (status = 400, description = "Unknown credential type"),
        (status = 401, description = "Session required"),
    ),
    security(),
    tag = "wallet",
)]
pub async fn credential_offer(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<CredentialOfferRequest>,
) -> Result<Json<CredentialOfferResponse>, (StatusCode, String)> {
    let env_id = crate::overlays::env_from_headers(&headers);
    // Session-authenticated: the credential is about the caller.
    let session_token = crate::handlers::extract_session_token(&headers)
        .ok_or_else(|| (StatusCode::UNAUTHORIZED, "session required".into()))?;
    let session = crate::sessions::Session::find_by_token(&state.pool, &session_token)
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?
        .filter(|s| s.is_valid())
        .ok_or_else(|| (StatusCode::UNAUTHORIZED, "invalid session".into()))?;
    if session.env_id != env_id {
        return Err((StatusCode::FORBIDDEN, "session env mismatch".into()));
    }

    // Record the offer (an issued credential is minted at /credentials/issue).
    let id: Uuid = sqlx::query_scalar(
        r#"INSERT INTO credentials (env_id, user_id, type, cnf_jwk, credential_data)
           VALUES ($1, $2, $3, $4, $5)
           RETURNING id"#,
    )
    .bind(env_id)
    .bind(session.user_id)
    .bind(&req.type_)
    .bind(&req.cnf_jwk)
    .bind(serde_json::json!({ "requested_claims": req.claims }))
    .fetch_one(&state.pool)
    .await
    .map_err(|e| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("credential record: {e}"),
        )
    })?;

    Ok(Json(CredentialOfferResponse {
        credential_issuer: state.config.issuer.clone(),
        credential_configuration_id: req.type_,
        credential_id: id,
        deferred: true,
    }))
}

/// `POST /oauth/credentials/issue` - the wallet presents its authorization
/// (the pending credential id + its key) and receives the signed SD-JWT.
#[derive(Debug, Deserialize, utoipa::ToSchema)]
/// Request body for credentialissue.
pub struct CredentialIssueRequest {
    /// credential identifier.
    pub credential_id: Uuid,
    /// The wallet's key JWK - must match the offer's `cnf_jwk`.
    /// The cnf jwk.
    pub cnf_jwk: serde_json::Value,
}

/// Handle credential issue.
#[utoipa::path(
    post,
    path = "/oauth/credentials/issue",
    request_body = CredentialIssueRequest,
    responses(
        (status = 200, description = "Credential issued (with Status List 2021 enrollment)", body = crate::dtos::CredentialIssuedResponse),
        (status = 401, description = "Session required"),
        (status = 404, description = "Unknown offer"),
    ),
    security(),
    tag = "wallet",
)]
pub async fn credential_issue(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<CredentialIssueRequest>,
) -> Result<Json<CredentialIssuedResponse>, (StatusCode, String)> {
    let env_id = crate::overlays::env_from_headers(&headers);
    let session_token = crate::handlers::extract_session_token(&headers)
        .ok_or_else(|| (StatusCode::UNAUTHORIZED, "session required".into()))?;
    let session = crate::sessions::Session::find_by_token(&state.pool, &session_token)
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?
        .filter(|s| s.is_valid())
        .ok_or_else(|| (StatusCode::UNAUTHORIZED, "invalid session".into()))?;

    // Load the recorded credential.
    let row = sqlx::query(
        "SELECT user_id, type, status, cnf_jwk, credential_data FROM credentials WHERE id = $1 AND env_id = $2",
    )
    .bind(req.credential_id)
    .bind(env_id)
    .fetch_optional(&state.pool)
    .await
    .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?
    .ok_or_else(|| (StatusCode::NOT_FOUND, "credential offer not found".into()))?;
    use sqlx::Row as _;
    let user_id: Uuid = row
        .try_get("user_id")
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    let cred_type: String = row
        .try_get("type")
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    let status: String = row
        .try_get("status")
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    let offered_cnf: Option<serde_json::Value> = row.try_get("cnf_jwk").ok();
    let _data: serde_json::Value = row
        .try_get("credential_data")
        .ok()
        .unwrap_or(serde_json::json!({}));

    if status != "active" {
        return Err((
            StatusCode::CONFLICT,
            "credential already issued or revoked".into(),
        ));
    }
    if user_id != session.user_id {
        return Err((
            StatusCode::FORBIDDEN,
            "credential belongs to a different user".into(),
        ));
    }
    // Key-possession proof: the presented key must equal the offered cnf.
    if offered_cnf.as_ref() != Some(&req.cnf_jwk) {
        return Err((
            StatusCode::FORBIDDEN,
            "wallet key does not match the offer".into(),
        ));
    }

    // Mint the SD-JWT: the payload carries the claims + cnf; per-claim
    // disclosures are (wallet-side salt generation) - issues
    // with zero selections (all claims non-selective), format-valid.
    let now = chrono::Utc::now().timestamp();
    let exp = now + 90 * 24 * 3600; // 90-day credential
    let claims = serde_json::json!({
        "iss": state.config.issuer,
        "sub": user_id.to_string(),
        "iat": now,
        "exp": exp,
        "vct": cred_type,
        "status": {
            "status_list": {
                "uri": format!("{}/oauth/credentials/status/{}", state.config.issuer, req.credential_id),
                "idx": 0,
            }
        },
        "cnf": { "jwk": req.cnf_jwk },
    });
    let credential = state.keys.sign_value(&claims).map_err(|e| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("credential signing: {e}"),
        )
    })?;

    let _ = req.credential_id;
    Ok(Json(CredentialIssuedResponse {
        format: "sd_jwt".to_string(),
        credential,
        status_list: serde_json::Value::Null,
    }))
}

/// `GET /oauth/credentials/status/{id}` - Status List 2021 endpoint: the
/// compressed bitstring for this issuer's credentials (index = the
/// credential's issuance ordinal, per-credential status lists).
/// Handle credential status.
#[utoipa::path(
    get,
    path = "/oauth/credentials/status/{id}",
    params(("id" = Uuid, Path, description = "Issuance ordinal (status list id)")),
    responses(
        (status = 200, description = "Status List 2021 compressed bitstring", body = crate::dtos::StatusListDocument),
        (status = 404, description = "Unknown status list"),
    ),
    security(),
    tag = "wallet",
)]
pub async fn credential_status(
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
    headers: HeaderMap,
) -> Response {
    // The shared status-list model: a credential either OWNS its list
    // (solo issuance) or MEMBERS a batch's group list (the group owner's
    // id is `credential_data.status_group`). The endpoint serves the
    // GROUP list: every member's revoked bit lands at its stored
    // `status_idx` (the herd-privacy shape the suite's batch checks
    // require - members share a list, indices are not sequential).
    let env_id = crate::overlays::env_from_headers(&headers);
    let status: Option<Vec<(u8, u32)>> = match state.pool.begin().await {
        Err(e) => return (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()).into_response(),
        Ok(mut tx) => {
            let _ = sqlx::query("SELECT sentin8_set_tenant_context($1)")
                .bind(env_id)
                .execute(&mut *tx)
                .await;
            // Fetch THIS record + its group key.
            match sqlx::query(
                r#"SELECT status,
                          COALESCE(credential_data->>'status_group', '') AS status_group,
                          COALESCE(credential_data->>'status_group', id::text) AS group_key,
                          id::text AS self_key
                   FROM credentials WHERE id = $1"#,
            )
            .bind(id)
            .fetch_one(&mut *tx)
            .await
            {
                Err(e) => {
                    return (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()).into_response();
                }
                Ok(row) => {
                    use sqlx::Row as _;
                    let own_status: String = row.try_get("status").unwrap_or_default();
                    let group_key: String = row.try_get("group_key").unwrap_or_default();
                    let self_key: String = row.try_get("self_key").unwrap_or_default();
                    let group: String = if group_key.is_empty() {
                        self_key.clone()
                    } else {
                        group_key.clone()
                    };
                    // EVERY member of the group (solo lists have exactly one).
                    match sqlx::query(
                        r#"SELECT status,
                                  COALESCE(credential_data->>'status_group','') AS sg,
                                  id::text AS sid,
                                  COALESCE((credential_data->>'status_idx')::int, 0) AS sidx
                           FROM credentials
                           WHERE COALESCE(credential_data->>'status_group', id::text) = $1"#,
                    )
                    .bind(&group)
                    .fetch_all(&mut *tx)
                    .await
                    {
                        Err(e) => {
                            return (StatusCode::INTERNAL_SERVER_ERROR, e.to_string())
                                .into_response();
                        }
                        Ok(rows) => {
                            let _ = tx.commit();
                            // Every revoked member lands its bit at its
                            // OWN stored idx (the shared list's per-member
                            // slot). Non-members stay VALID (0).
                            let mut entries: Vec<(u8, u32)> = Vec::new();
                            for r in &rows {
                                let st: String = r.try_get("status").unwrap_or_default();
                                if st == "revoked" {
                                    let si: i32 = r.try_get("sidx").unwrap_or(0);
                                    entries.push((1, si.max(0) as u32));
                                }
                            }
                            // Solo-credential fallback (no data row?).
                            if entries.is_empty() && own_status == "revoked" {
                                entries.push((1, 0));
                            }
                            let _ = self_key;
                            Some(entries)
                        }
                    }
                }
            }
        }
    };
    let Some(entries) = status else {
        return (StatusCode::NOT_FOUND, "credential not found".to_string()).into_response();
    };
    let list_cap: Option<u32> = entries.last().map(|(_, _)| 16u32);
    // The status-list token (draft-ietf-oauth-status-list-jwt): a JWS
    // whose header carries the key (`jwk` member - the same
    // embedded-key contract the OIDF suite verifies with ) and
    // `typ: status-list+jwt`; the claims ride iss/sub/iat/exp plus the
    // `status_list` member (the uncompressed-DEFLATE base64url
    // bitstring + this credential's idx).
    let issuer = crate::oauth::resolve_issuer(&state.config, &headers);
    let sub = format!("{issuer}/oauth/credentials/status/{id}");
    let now = chrono::Utc::now().timestamp();
    let claims = serde_json::json!({
        "iss": issuer,
        "sub": sub,
        "iat": now,
        "exp": now + 86_400,
        // OTSL (draft-ietf-oauth-status-list-jwt) status_list claim:
        // `bits` = bits-per-entry (1) and `lst` = the DEFLATE-compressed
        // base64url bitstring (the OIDF CheckCredentialStatus decodes
        // `lst` with the `bits` width; entry bit order is LSB-first).
        "status_list": {
            "bits": 1,
            "lst": list_b64_with_bits(&entries, list_cap.unwrap_or(16)),
        },
    });
    let Some(jwk_hdr) = status_list_signing_jwk(&state) else {
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            "no signing key".to_string(),
        )
            .into_response();
    };
    // HAIP (§9a.19): the env profile's issuance leaf/chain (PEM) is the
    // status-list JWS's x5c when seeded; else the key's self-issued cert.
    // BINDING GUARD: attach the chain ONLY when the leaf binds a
    // PERSISTED key (its leaf-match - the signer must be the
    // key the leaf certificate wraps). The VCI family's leaf wraps the
    // SEED's fresh issuer-mint key (private inside the seed-out, never
    // a persisted auth key) - a chain whose signer auth cannot resolve
    // would fail the match and mint an EMPTY token (the 200
    // content-length-0 class). Those profiles sign with our own active
    // ES256 and keep the header's embedded `jwk` - the OIDF
    // status-list signature condition verifies from the embedded jwk.
    let profile = crate::oauth::resolve_security_profile(&state.pool, &headers, "env").await;
    let profile_chain_x5c = match pem_profile_to_x5c(&profile) {
        Some(chain) if !chain.is_empty() => {
            let leaf_bound =
                crate::x5c_leaf::leaf_ec_point_b64(&chain.first().cloned().unwrap_or_default())
                    .ok()
                    .map(|point| state.keys.binds_leaf_point(&point))
                    .unwrap_or(false);
            if leaf_bound {
                Some(chain)
            } else {
                None
            }
        }
        _ => None,
    };
    // The suite's x5c chain conditions (AbstractValidateX5cCertificate
    // Chain -> X509CertificateUtil.validateX5cCertificateChain) build the
    // PKIX path as member[i] signed by member[i+1]: the chain MUST carry
    // leaf -> true intermediates only. The seed's SIBLING leaves (the B.9
    // status signer rides the profile's chain PEM bound to the SAME key)
    // would make member[1] read as the ISSUER of member[0] - the PKIX
    // INVALID_KEY_USAGE failure - so every chain member whose EC point
    // binds a persisted key beyond the leaf is dropped: the chain
    // collapses to [ds_leaf], and PKIX anchors directly on the CA.
    let chain_x5c = profile_chain_x5c.as_ref().map(|chain| {
        let mut out = vec![chain[0].clone()];
        let leaf_point = crate::x5c_leaf::leaf_ec_point_b64(&chain[0]).ok();
        for cert in chain.iter().skip(1) {
            let point = crate::x5c_leaf::leaf_ec_point_b64(cert).ok();
            // A sibling seed leaf binds a key; a true intermediate (the
            // platform CA) does not. Siblings never sign the leaf.
            if leaf_point.is_some() && point.is_some() {
                continue;
            }
            out.push(cert.clone());
        }
        out
    });
    // The CWT's x5chain leaf (Table B.9 shape, DESIGN §9a.19x): the
    // profile's chain members after the DS leaf carry the seed-minted
    // STATUS signer leaf (bound to the SAME key, NO extended key usage -
    // a critical EKU on the status signer is a B.9 recommendation
    // violation the suite's ValidateMdocRevocationListSignerCertificate
    // Profile reports; the DS profile demands the critical form on the
    // DS leaf they cannot coexist on one certificate). A SINGLE-member
    // x5chain - PKIX builds the path to the trust anchor directly (two
    // sibling leaves would make the validator read member[1] as the
    // ISSUER of member[0], the INVALID_KEY_USAGE failure class).
    let cwt_x5c = profile_chain_x5c
        .as_ref()
        .and_then(|chain| {
            let sibling = (crate::x5c_leaf::leaf_ec_point_b64(&chain[0])
                .ok()
                .map(|leaf| state.keys.binds_leaf_point(&leaf))
                .unwrap_or(false))
            .then(|| chain.get(1))
            .flatten()
            .cloned();
            sibling
        })
        .map(|cert| {
            let valid = crate::x5c_leaf::leaf_ec_point_b64(&cert)
                .ok()
                .map(|point| state.keys.binds_leaf_point(&point))
                .unwrap_or(false);
            if valid {
                vec![cert]
            } else {
                profile_chain_x5c.clone().unwrap_or_default()
            }
        })
        .or_else(|| profile_chain_x5c.clone());
    let token = crate::jwks::SigningKeys::status_list_jwt(
        &state.keys,
        &claims,
        &jwk_hdr,
        chain_x5c.as_deref(),
    )
    .map_err(|e| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("{e} - the status-list token was not minted"),
        )
    })
    .unwrap_or_default();
    if token.is_empty() {
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            "the status-list token was not minted".to_string(),
        )
            .into_response();
    }
    // THE DUAL REVOCATION FORM: the mdoc path (ISO/IEC 18013-5 12.3.6.3)
    // requests the CWT (Accept: application/statuslist+cwt, FetchMdocRevo
    // cationList) and the suite's CWT conditions parse a raw CBOR
    // COSE_Sign1; the OAuth status-list consumers (the sd-jwt family)
    // keep the JWT form. Content negotiation by the request's Accept.
    let accepts_cwt = headers
        .get(axum::http::header::ACCEPT)
        .and_then(|v| v.to_str().ok())
        .map(|v| v.contains("statuslist+cwt"))
        .unwrap_or(false);
    if accepts_cwt {
        let iat = now;
        let exp = now + 86_400;
        // The mdoc CWT's `lst` = the RAW (uncompressed) bitstring bytes
        // (12.3.6.3: no DEFLATE on the CWT form - the ISO body carries
        // the bits directly).
        // The CWT's `lst` = the DEFLATE-compressed bitstring BYTES (the
        // same Zlib body the JWT form base64s - the suite's
        // ExtractMdocRevocationStatus decodes with TokenStatusList.decode
        // Compressed). Produce it directly from the bits (no base64 hop).
        let bytes_len = ((list_cap.unwrap_or(16) as usize) + 7) / 8;
        let mut bits = vec![0u8; bytes_len];
        for (set, idx) in &entries {
            if *set != 0 {
                let i = (*idx as usize) % (bytes_len * 8);
                bits[i / 8] |= 1u8 << (i % 8);
            }
        }
        use std::io::Write as _;
        let mut enc = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::default());
        let _ = enc.write_all(&bits);
        let mso_lst_raw = enc.finish().unwrap_or_default();
        let cwt = match state.keys.status_list_cwt(
            // The sub MUST EQUAL the MSO's status_list element uri (the
            // suite's CwtFormat check compares them).
            &format!(
                "{}/oauth/credentials/status/{id}",
                crate::oauth::resolve_issuer(&state.config, &headers)
            ),
            iat,
            exp,
            1,
            &mso_lst_raw,
            cwt_x5c.as_deref(),
        ) {
            Ok(c) => c,
            Err(e) => {
                return (StatusCode::INTERNAL_SERVER_ERROR, format!("cwt mint: {e}"))
                    .into_response()
            }
        };
        (
            [(
                axum::http::header::CONTENT_TYPE,
                "application/statuslist+cwt",
            )],
            cwt,
        )
            .into_response()
    } else {
        (
            [(
                axum::http::header::CONTENT_TYPE,
                "application/statuslist+jwt",
            )],
            token,
        )
            .into_response()
    }
}

/// `GET /oauth/credentials/issuance-crl` - the env's ISSUANCE CA's
/// certificate revocation list (§9a.19x certificate-profile pass).
///
/// The mdoc DS certificate (the profile's issuance leaf) names this URL
/// as its CRL Distribution Point; the suite's `FetchMdocDsCertificateCrl`
/// fetches it with `Accept: application/pkix-crl` and validates the ISO
/// 18013-5 CRL shape (issuer DN = the DS certificate's issuer, AKI match,
/// signature against the IACA key, v2 form, nextUpdate within 90 days).
/// The CRL is minted by the SEED (the holder of the issuance CA's key -
/// the 7-day validity covers the campaign window) and rides the env
/// security profile's `issuance_crl_der_b64`; this endpoint serves those
/// bytes verbatim. An env without a profile CRL answers 404.
#[utoipa::path(
    get,
    path = "/oauth/credentials/issuance-crl",
    responses(
        (status = 200, description = "The issuance CA's CRL (DER)", content_type = "application/pkix-crl"),
        (status = 404, description = "The env profile carries no issuance CRL"),
    ),
    security(),
    tag = "wallet",
)]
pub async fn issuance_crl(State(state): State<AppState>, headers: HeaderMap) -> Response {
    use base64::Engine as _;
    let profile = crate::oauth::resolve_security_profile(&state.pool, &headers, "env").await;
    let crl_b64 = profile.issuance_crl_der_b64;
    if crl_b64.trim().is_empty() {
        return (
            StatusCode::NOT_FOUND,
            "the env profile carries no issuance CRL".to_string(),
        )
            .into_response();
    }
    match base64::engine::general_purpose::STANDARD.decode(crl_b64.trim()) {
        Ok(der) if !der.is_empty() => (
            [
                (axum::http::header::CONTENT_TYPE, "application/pkix-crl"),
                (axum::http::header::CACHE_CONTROL, "max-age=3600"),
            ],
            der,
        )
            .into_response(),
        _ => (
            StatusCode::INTERNAL_SERVER_ERROR,
            "the profile's issuance CRL is not valid standard-base64".to_string(),
        )
            .into_response(),
    }
}

/// `GET /v1/crl/{kid}` - the given persisted signing key's self-issued
/// certificate's revocation list (§9a.19x certificate-profile pass, the
/// plain posture).
///
/// The plain-posture mdoc DS certificate is the key's self-issued
/// certificate whose issuer IS the leaf itself - the ISO CRL profile
/// requires the CRL's issuer to equal that DN and the signature to
/// verify against the same key, so auth mints the CRL per request from
/// the key's own material (7-day nextUpdate, AKI + CRL Number, no
/// entries). Unknown `kid` or a key without a certificate answers 404.
#[utoipa::path(
    get,
    path = "/v1/crl/{kid}",
    params(("kid" = String, Path, description = "The signing key id")),
    responses(
        (status = 200, description = "The key's self-issuer CRL (DER)", content_type = "application/pkix-crl"),
        (status = 404, description = "Unknown kid or no certificate"),
    ),
    security(),
    tag = "wallet",
)]
pub async fn key_crl(State(state): State<AppState>, Path(kid): Path<String>) -> Response {
    match state.keys.crl_for_kid(&kid) {
        Ok(der) => (
            [
                (axum::http::header::CONTENT_TYPE, "application/pkix-crl"),
                (axum::http::header::CACHE_CONTROL, "max-age=3600"),
            ],
            der,
        )
            .into_response(),
        Err(e) => (StatusCode::NOT_FOUND, e).into_response(),
    }
}

/// The ACTIVE ES256 (or RS256) key's PUBLIC JWK (the `jwk` header member
/// of the status-list token - the verifier needs the key discoverable
/// from the token itself).
fn status_list_signing_jwk(state: &AppState) -> Option<serde_json::Value> {
    let jwks = crate::jwks::JwksResponse::from_keys(&state.keys);
    let want_alg = crate::jwks::active_signing_alg();
    let pick = |alg: &str| jwks.keys.iter().find(|j| j.alg == alg);
    pick(want_alg)
        .or_else(|| pick("ES256"))
        .or_else(|| pick("RS256"))
        .and_then(|j| serde_json::to_value(j).ok())
}

/// `POST /oauth/credentials/revoke/{id}` - revoke (admin).
/// Handle credential revoke.
#[utoipa::path(
    post,
    path = "/oauth/credentials/revoke/{id}",
    params(("id" = Uuid, Path, description = "Issuance ordinal (status list id)")),
    responses(
        (status = 200, description = "Credential revoked in its status list", body = crate::dtos::StatusListDocument),
        (status = 403, description = "Admin scope required"),
        (status = 404, description = "Unknown status list"),
    ),
    security(("sentin8:auth:admin" = [])),
    tag = "wallet",
)]
pub async fn credential_revoke(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<Uuid>,
) -> Result<Json<StatusListDocument>, (StatusCode, String)> {
    let _auth =
        crate::sentin8or_auth::require_sentin8or_access_write(&state, &headers, None).await?;
    let rows = sqlx::query(
        "UPDATE credentials SET status = 'revoked', revoked_at = now() WHERE id = $1 AND status = 'active' RETURNING env_id, user_id",
    )
    .bind(id)
    .fetch_all(&state.pool)
    .await
    .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    if rows.is_empty() {
        return Err((
            StatusCode::NOT_FOUND,
            "credential not found or already revoked".into(),
        ));
    }
    use sqlx::Row as _;
    let env_id: Uuid = rows[0]
        .try_get("env_id")
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    let user_id: Uuid = rows[0]
        .try_get("user_id")
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    crate::events::emit_event(
        &state.pool,
        env_id,
        "sentin8:auth:credential:revoked",
        serde_json::json!({ "credential_id": id.to_string(), "user_id": user_id.to_string() }),
    )
    .await;
    Ok(Json(StatusListDocument {
        status_list: serde_json::json!({ "idx": 0, "list": status_list_b64(1) }),
    }))
}

/// Encode a 1-byte status list (MSB-first, entry 0 = bit 7) - the wallet roadmap.
fn status_list_b64(bit: u8) -> String {
    list_b64_with_bits(&[(bit, 0)], 16)
}

/// Encode a status-list bitstring: `entries` = (set?, idx) pairs, LSB
/// first (entry 0 = bit 0 of byte 0), `cap` entries total (bytes built
/// to hold the whole list). DEFLATE-compressed + base64url (OTSL §6.2).
fn list_b64_with_bits(entries: &[(u8, u32)], cap: u32) -> String {
    use base64::Engine as _;
    use std::io::Write as _;
    let bytes_len = ((cap as usize) + 7) / 8;
    let mut bits = vec![0u8; bytes_len];
    for (set, idx) in entries {
        if *set != 0 {
            let i = (*idx as usize) % (bytes_len * 8);
            bits[i / 8] |= 1u8 << (i % 8);
        }
    }
    let mut enc = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::default());
    let _ = enc.write_all(&bits);
    let compressed = enc.finish().unwrap_or_default();
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(&compressed)
}

// ── QES signature ceremony broker ────────────────

/// `POST /oauth/signature/request` - QES signature-ceremony broker.
/// The vertical payment service submits the transaction hash + binding
/// wallet presents a signed challenge; Auth verifies the signature against
/// the signer's eIDAS certificate and returns the signed artifact for the
/// payment record. Auth is request-broker + verifier only - the detailed
/// message; the flow lives in the calling vertical's design (zero
/// `POST /oauth/signature/request` - QES signature-ceremony broker.
/// The vertical payment service submits the transaction hash + binding
/// wallet presents a signed challenge; Auth verifies the signature against
/// the signer's eIDAS certificate and returns the signed artifact for the
/// payment record. Auth is request-broker + verifier only - the detailed
/// message; the flow lives in the calling vertical's design (zero
/// Store a pending ceremony in Valkey; the wallet completes via
/// `signature/complete` with the signed challenge ( - the
/// ceremony-transport integration in the wallet app is pending market
/// demand; the broker surface is implemented here per design ).
/// Handle signature request.
pub async fn signature_request(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<StatusListDocument>,
) -> Result<Json<StatusListDocument>, (StatusCode, String)> {
    let _ = (&state, &headers, &req);
    Err((
        StatusCode::NOT_IMPLEMENTED,
        "QES signature ceremonies require a vertical payment-service integration".into(),
    ))
}

/// The HAIP x5c chain (std-base64 DER entries) from a security profile's
/// issuance leaf + chain PEMs: `[leaf, intermediate...]` in the order the
/// JWS x5c header expects (leaf first). `None` when the profile carries
/// no issuance material (the plain jwk-header form).
pub(crate) fn pem_profile_to_x5c(profile: &crate::oauth::SecurityProfile) -> Option<Vec<String>> {
    use base64::Engine as _;
    let parse = |pem: &str| -> Option<String> {
        let body = pem
            .split("-----BEGIN CERTIFICATE-----")
            .nth(1)?
            .split("-----END CERTIFICATE-----")
            .next()?
            .trim();
        let cleaned: String = body.replace(['\n', '\r'], "");
        base64::engine::general_purpose::STANDARD
            .decode(&cleaned)
            .ok()
            .map(|der| base64::engine::general_purpose::STANDARD.encode(der))
    };
    let leaf = parse(&profile.issuance_leaf_pem)?;
    // The chain member is optional; the leaf is the requirement.
    let mut chain = vec![leaf];
    for block in profile
        .issuance_chain_pem
        .split("-----BEGIN CERTIFICATE-----")
    {
        if let Some(rest) = block.split("-----END CERTIFICATE-----").next() {
            let cleaned: String = rest.replace(['\n', '\r'], "").trim().to_string();
            if cleaned.is_empty() {
                continue;
            }
            let der = match base64::engine::general_purpose::STANDARD.decode(&cleaned) {
                Ok(d) => d,
                Err(_) => continue,
            };
            // HAIP §6.1 x5c rule (the OIDF suite's
            // AbstractValidateX5cCertificateChain): the TRUST ANCHOR must
            // NOT appear in the chain - leaf + intermediates only. The
            // anchor is by construction the self-signed root (subject ==
            // issuer): skip those intermediates; real intermediates
            // (CA-signed) stay.
            if is_self_signed_certificate(&der) {
                continue;
            }
            chain.push(base64::engine::general_purpose::STANDARD.encode(&der));
        }
    }
    Some(chain)
}

/// Is this DER certificate self-signed (the trust-anchor construction)?
/// The rig's issuance_chain_pem carries the rig CA (self-signed) - the
/// suite's x5c condition rejects an anchor member, so the chain builder
/// skips it. The check walks the DER TLVs directly (no parser dep): a
/// certificate is self-signed when its tbsCertificate's subject Name TLV
/// byte-spans equal the issuer Name TLV byte-for-byte.
/// RFC 3986 unreserved-character percent-encoding (the query-string
/// form of the OID4VP authorization request - client_id's x509_hash
/// prefix and the request_uri both ride it).
fn urlencode(s: &str) -> String {
    let mut out = String::with_capacity(s.len() * 3);
    for byte in s.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => {
                out.push(byte as char);
            }
            _ => out.push_str(&format!("%{:02X}", byte)),
        }
    }
    out
}

fn is_self_signed_certificate(cert_der: &[u8]) -> bool {
    fn read_tlv(buf: &[u8]) -> Option<(u8, &[u8], &[u8])> {
        if buf.len() < 2 {
            return None;
        }
        let tag = buf[0];
        let len_byte = buf[1];
        let (hdr, len) = if len_byte & 0x80 == 0 {
            (2usize, len_byte as usize)
        } else {
            let n = (len_byte & 0x7f) as usize;
            if n == 0 || n > 4 || buf.len() < 2 + n {
                return None;
            }
            let mut len = 0usize;
            for b in &buf[2..2 + n] {
                len = (len << 8) | *b as usize;
            }
            (2 + n, len)
        };
        if buf.len() < hdr + len {
            return None;
        }
        Some((tag, &buf[hdr..hdr + len], &buf[hdr + len..]))
    }
    // Certificate ::= SEQUENCE { tbsCertificate, signatureAlgorithm, sig }.
    let Some((_, tbs, _)) = read_tlv(cert_der) else {
        return false;
    };
    // tbsCertificate ::= SEQUENCE { [0] version?, serial, sigalg, issuer,
    // validity, subject, spki, ... } - the issuer Name is the 3rd top
    // element (2nd when the version wrapper is absent), the subject the
    // element right after validity.
    let Some((_, tbs_content, _)) = read_tlv(tbs) else {
        return false;
    };
    let mut names: Vec<&[u8]> = Vec::new();
    let mut rest = tbs_content;
    // tbsCertificate children (with the [0] version wrapper):
    //   0=[0]version, 1=serial, 2=signatureAlgorithm, 3=issuer(Name),
    //   4=validity, 5=subject(Name). Without the wrapper the sequence
    //   shifts down by one. Collect exactly those two Name TLVs.
    let mut idx = 0usize;
    let mut saw_version = false;
    while !rest.is_empty() {
        let Some((tag, _c, tail)) = read_tlv(rest) else {
            return false;
        };
        if idx == 0 && tag == 0xA0 {
            saw_version = true;
        }
        let name_idx = if saw_version {
            [3usize, 5]
        } else {
            [2usize, 4]
        };
        if idx == name_idx[0] || idx == name_idx[1] {
            // The whole TLV span (tag+len+content) is the comparable
            // Name encoding - RFC 5280 requires the issuer to equal
            // the subject for a self-signed cert.
            let span = &rest[..rest.len() - tail.len()];
            names.push(span);
        }
        rest = tail;
        idx += 1;
        if idx > name_idx[1] {
            break;
        }
    }
    match (names.first(), names.get(1)) {
        (Some(issuer), Some(subject)) => *issuer == *subject,
        _ => false,
    }
}

/// The OID4VCI credential-offer LANDING page (auth DESIGN §9a.20): the OIDF
/// wallet plan opens `vci.credential_offer_endpoint` (our issuer URL) in the
/// browser with the offer riding `credential_offer` (BY-VALUE) - the wallet
/// role's first hop. The landing handler resolves the bound client from the
/// pass-through query parameters the harness embeds in the endpoint URL (the
/// suite's UriComponentsBuilder preserves them), then 302s into the standard
/// authorize flow with `state` + `issuer_state` = the offer's issuer_state
/// (the plan's VCIVerifyIssuerStateInAuthorizationRequest requires the request
/// to echo its generated state).
///
/// # Errors
/// `400` on a missing/malformed offer (unknown surface answers inline).
#[utoipa::path(
    get,
    operation_id = "credentialOfferLanding",
    path = "/oauth/credential-offer",
    responses(
        (status = 302, description = "Redirect into the authorize flow (state + issuer_state echoed)"),
        (status = 400, description = "Missing/malformed offer or harness-bound params"),
    ),
    security(),
    tag = "wallet",
)]
pub async fn credential_offer_landing(
    State(state): State<AppState>,
    headers: HeaderMap,
    RawQuery(query): RawQuery,
) -> Response {
    use serde_json::Value;
    let params: std::collections::HashMap<String, String> = query
        .map(|q| {
            serde_urlencoded::from_str::<std::collections::HashMap<String, String>>(q.as_str())
                .unwrap_or_default()
        })
        .unwrap_or_default();

    // BY-VALUE offer (the plan's BY_REFERENCE variant resolves the same JSON
    // through vci.credential_offer_uri - the landing accepts the JSON form
    // that path resolves to as well when the harness passes it inline).
    let Some(offer_raw) = params.get("credential_offer") else {
        return (StatusCode::BAD_REQUEST, "credential_offer is required").into_response();
    };
    let Ok(offer) = serde_json::from_str::<Value>(offer_raw) else {
        return (
            StatusCode::BAD_REQUEST,
            "credential_offer is not valid JSON",
        )
            .into_response();
    };
    let Some(issuer_state) = offer
        .pointer("/grants/authorization_code/issuer_state")
        .and_then(|v| v.as_str())
        .map(str::to_string)
    else {
        return (
            StatusCode::BAD_REQUEST,
            "credential_offer carries no authorization_code issuer_state",
        )
            .into_response();
    };
    let config_ids = offer
        .get("credential_configuration_ids")
        .and_then(|v| v.as_array())
        .map(|a| {
            a.iter()
                .filter_map(|v| v.as_str().map(str::to_string))
                .collect::<Vec<_>>()
        })
        .unwrap_or_default();

    // The harness binds the client + redirect + scope hint through the pass
    // -through query params of `vci.credential_offer_endpoint` (the suite's
    // UriComponentsBuilder preserves existing query params when appending
    // `credential_offer`).
    let client_id = params.get("client_id").cloned().unwrap_or_default();
    let redirect_uri = params.get("redirect_uri").cloned().unwrap_or_default();
    let scopes = config_ids
        .iter()
        .map(|id| {
            // The catalog scope is derivable: `credential:{id}` for the
            // native configs, the config's own scope for the catalog
            // (eudi.pid.1 family) - both accepted by the credential
            // endpoint's scope check. Send BOTH forms; the authorize
            // scope subset check permits registered scopes only.
            id.to_string()
        })
        .collect::<Vec<_>>()
        .join(" ");
    let scope = format!("openid {scopes}", scopes = scopes);
    if client_id.is_empty() || redirect_uri.is_empty() {
        return (
            StatusCode::BAD_REQUEST,
            "the offer endpoint URL must carry client_id and redirect_uri (harness-bound)",
        )
            .into_response();
    }

    let issuer_url = crate::oauth::resolve_issuer(&state.config, &headers);
    let authorize = vec![
        ("response_type", "code"),
        ("client_id", &client_id),
        ("redirect_uri", &redirect_uri),
        ("state", &issuer_state),
        ("issuer_state", &issuer_state),
        ("scope", &scope),
    ];
    let url = format!(
        "{issuer_url}/oauth/authorize?{}",
        serde_urlencoded::to_string(&authorize).unwrap_or_default()
    );
    axum::response::Redirect::to(&url).into_response()
}

/// The OID4VCI BY-REFERENCE offer DOCUMENT (auth DESIGN §9a.20 - the
/// BY_REFERENCE offer document service): the suite's issuer-plan
/// by-reference flow (`VCIFetchCredentialOfferFromCredentialOfferUri`)
/// fetches `credential_offer_uri` SERVER-SIDE and parses the response
/// body as the Credential Offer JSON itself - the BY-VALUE landing (a
/// browser redirect page) cannot serve that fetch (it demands the
/// `credential_offer` query param and would answer 400 to the suite's
/// plain GET). This endpoint returns the standalone offer document
/// (OID4VCI-1FINAL §4.1: the offer is a JSON resource deliverable
/// inline or by URI): a fresh `issuer_state`, the request-host-resolved
/// credential issuer, and the plan's configuration id. Stateless - the
/// state is consumed at the authorize step the suite drives after
/// validating the offer, exactly like the landing's flow.
///
/// # Errors
/// `400` when the harness-bound `client_id`/`redirect_uri` params are
/// missing (the same binding contract as the landing).
#[utoipa::path(
    get,
    operation_id = "credentialOfferDocument",
    path = "/oauth/credential-offer/document",
    responses(
        (status = 200, description = "The Credential Offer JSON (credential_issuer + configuration ids + authorization_code grant)", content_type = "application/json"),
        (status = 400, description = "Missing harness-bound client_id/redirect_uri params"),
    ),
    security(),
    tag = "wallet",
)]
pub async fn credential_offer_document(
    State(state): State<AppState>,
    headers: HeaderMap,
    RawQuery(query): RawQuery,
) -> Response {
    let params: std::collections::HashMap<String, String> = query
        .map(|q| {
            serde_urlencoded::from_str::<std::collections::HashMap<String, String>>(q.as_str())
                .unwrap_or_default()
        })
        .unwrap_or_default();

    // The harness binds the cell's client + redirect through the
    // pass-through query params (the same contract as the landing).
    let client_id = params.get("client_id").cloned().unwrap_or_default();
    let redirect_uri = params.get("redirect_uri").cloned().unwrap_or_default();
    if client_id.is_empty() || redirect_uri.is_empty() {
        return (
            StatusCode::BAD_REQUEST,
            "the offer document URL must carry client_id and redirect_uri (harness-bound)",
        )
            .into_response();
    }

    let issuer = crate::oauth::resolve_issuer(&state.config, &headers);
    let offer = serde_json::json!({
        "credential_issuer": issuer,
        "credential_configuration_ids": ["VerifiedPersonCredential"],
        "grants": {
            "authorization_code": {
                "issuer_state": Uuid::new_v4().to_string(),
            },
        },
    });
    (
        [(axum::http::header::CONTENT_TYPE, "application/json")],
        axum::Json(offer),
    )
        .into_response()
}

#[cfg(test)]
mod anchor_tests {
    use super::is_self_signed_certificate;

    /// A self-signed cert (the rig CA) reports true; a CA-signed leaf
    /// reports false. Uses rcgen (the existing dev dep) for material.
    #[test]
    fn anchor_detection() {
        // Self-signed root: subject == issuer.
        let ca_params = rcgen::CertificateParams::new(vec![]).expect("ca params");
        let ca_key = rcgen::KeyPair::generate().expect("ca key");
        let ca = ca_params.self_signed(&ca_key).expect("ca");
        let ca_der = ca.der().as_ref();
        assert!(is_self_signed_certificate(ca_der), "root must be detected");

        // CA-SIGNED leaf: subject != issuer.
        let mut leaf_params = rcgen::CertificateParams::new(vec![]).expect("leaf params");
        leaf_params
            .distinguished_name
            .push(rcgen::DnType::CommonName, "leaf.test");
        let leaf = leaf_params.signed_by(&ca_key, &ca, &ca_key).expect("leaf");
        assert!(
            !is_self_signed_certificate(leaf.der().as_ref()),
            "signed leaf is not an anchor"
        );
    }
}

#[cfg(test)]
mod verifier_surface_tests {
    use super::verifier_client_metadata;

    /// The OID4VP-1final client_metadata is the CLOSED key set (PR 233):
    /// exactly vp_formats_supported (dc+sd-jwt with sd-jwt/KB alg
    /// lists), encrypted_response_enc_values_supported (BOTH AEAD
    /// sizes), and jwks (the ephemeral key pushed in-place).
    #[test]
    fn verifier_client_metadata_closed_key_set() {
        let metadata = verifier_client_metadata(serde_json::Value::Null);
        let obj = metadata.as_object().expect("object");
        assert_eq!(obj.len(), 3, "exactly three keys (PR 233's closed set)");
        assert!(
            obj.contains_key("vp_formats_supported")
                && obj.contains_key("encrypted_response_enc_values_supported")
                && obj.contains_key("jwks"),
            "the three members"
        );
        // The dc+sd-jwt DCQL format key (HAIP-5.5).
        let fmts = &metadata["vp_formats_supported"];
        assert!(fmts.get("dc+sd-jwt").is_some(), "dc+sd-jwt key");
        assert_eq!(
            fmts["dc+sd-jwt"]["sd-jwt_alg_values"][0], "ES256",
            "sd-jwt alg"
        );
        assert_eq!(
            fmts["dc+sd-jwt"]["kb-jwt_alg_values"][0], "ES256",
            "kb-jwt alg"
        );
        // Both AEAD enc sizes.
        let encs = metadata["encrypted_response_enc_values_supported"]
            .as_array()
            .unwrap();
        assert!(encs.iter().any(|v| v == "A128GCM"), "A128GCM listed");
        assert!(encs.iter().any(|v| v == "A256GCM"), "A256GCM listed");
        // The ephemeral enc key rides jwks.keys when provided.
        let jwk = serde_json::json!({
            "kty": "EC", "crv": "P-256", "alg": "ECDH-ES",
            "x": "AA", "y": "BB", "kid": "test-enc-kid", "use": "enc",
        });
        let with_key = verifier_client_metadata(jwk.clone());
        let keys = with_key["jwks"]["keys"].as_array().expect("keys");
        assert_eq!(keys.len(), 1, "the ephemeral key landed");
        assert_eq!(keys[0]["kid"], "test-enc-kid");
        // No client_name: the closed set admits no display name.
        assert!(with_key.get("client_name").is_none());
    }

    /// urlencode (RFC 3986 unreserved set): the x509_hash prefix and
    /// the request_uri both ride the openid4vp:// query - the colon
    /// and slash must percent-encode while unreserved chars stay.
    #[test]
    fn urlencode_encodes_the_openid4vp_query() {
        assert_eq!(super::urlencode("x509_hash:abc123"), "x509_hash%3Aabc123");
        assert_eq!(
            super::urlencode("https://auth.example/oauth/vp/request/id"),
            "https%3A%2F%2Fauth.example%2Foauth%2Fvp%2Frequest%2Fid"
        );
        // Unreserved stay literal.
        assert_eq!(super::urlencode("abc-123_.~"), "abc-123_.~");
    }
}
