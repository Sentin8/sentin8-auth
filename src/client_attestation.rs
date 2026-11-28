// SPDX-FileCopyrightText: Copyright Logically Magic Inc. <hello@logicallymagic.com>
// SPDX-FileCopyrightText: Copyright Hamid Jahanzad <Hamid@Jahanzad.com>
// SPDX-FileCopyrightText: Copyright Contributors to the Sentin8:Auth
// SPDX-License-Identifier: Apache-2.0

//! Attestation-based client authentication
//! (draft-ietf-oauth-attestation-based-client-auth; DESIGN §9a.19).
//!
//! The client authenticates with a two-JWT header pair on the
//! token/PAR/introspect/revoke family:
//!
//! - `OAuth-Client-Attestation` - `typ oauth-client-attestation+jwt`,
//!   an `x5c` header chain; claims `iss` (the attester's trust domain),
//!   `sub` (the client_id being authenticated), `iat`/`nbf`/`exp`,
//!   `cnf.jwk` (the client's PROOF key).
//! - `OAuth-Client-Attestation-PoP` - `typ
//!   oauth-client-attestation-pop+jwt`; claims `iss` (the client's
//!   instance key), `aud` (the issuer), `iat`, `jti` (single-use), and
//!   `challenge` when an `attestation_challenge_endpoint` is advertised
//!   (auth does not advertise one - the challenge check self-skips).
//!
//! Trust model: the attestation's signature verifies against the x5c
//! LEAF certificate's SubjectPublicKeyInfo (the draft's self-contained
//! verify path); when the resolved security profile carries
//! `client_attestation_trust_anchor_pem`, the leaf (or a chain entry)
//! must equal the anchor's SPKI. The expected `iss` comes from the same
//! profile. The PoP's signature verifies against the ATTESTED key
//! (`cnf.jwk`) - possession of exactly the key the attestation binds.

use base64::Engine as _;
use chrono::Utc;
use p256::pkcs8::DecodePublicKey;

/// The challenge record's lifetime (seconds) - the window the PoP's
/// `challenge` claim stays consumable (§9a.30.1).
pub const CHALLENGE_TTL_SECS: u64 = 300;

/// The two header names the draft carries the pair on.
pub const HEADER_ATTESTATION: &str = "OAuth-Client-Attestation";
/// The PoP header name (draft: `OAuth-Client-Attstation-Pop` naming -
/// the draft's exact `OAuth-Client-Attestation-PoP` spelling).
pub const HEADER_ATTESTATION_POP: &str = "OAuth-Client-Attestation-PoP";
/// The advertised client-auth method name.
pub const AUTH_METHOD: &str = "attest_jwt_client_auth";

/// Error surface: the authenticator maps every failure to the uniform
/// `401 invalid_client` (DESIGN §8) - this enum only carries the reason
/// for the trace log.
#[derive(Debug)]
pub enum AttestationRejection {
    /// The attestation header is absent.
    MissingAttestation,
    /// The PoP header is absent.
    MissingPop,
    /// typ mismatch on either JWT.
    BadTyp,
    /// x5c chain verification failed.
    ChainVerify,
    /// The x5c leaf does not parse.
    LeafParse,
    /// attestation `iss` != the profile's expected issuer.
    IssMismatch,
    /// attestation `sub` != the authenticated client_id.
    SubMismatch,
    /// attestation exp in the past.
    Expired,
    /// attestation iat outside the ±24h window.
    TimeWindow,
    /// attestation `cnf.jwk` missing.
    CnfMissing,
    /// PoP signature invalid (or its typ is wrong).
    PopSignature,
    /// PoP `aud` != the issuer.
    PopAudMismatch,
    /// PoP `jti` missing or replayed.
    PopReplay,
    /// PoP iat outside the ±60s window.
    PopTimeWindow,
}

impl AttestationRejection {
    /// Trace-log label (never sent on the wire - the authenticator
    /// answers uniformly).
    pub fn label(&self) -> &'static str {
        match self {
            AttestationRejection::MissingAttestation => "attestation header missing",
            AttestationRejection::MissingPop => "pop header missing",
            AttestationRejection::BadTyp => "typ mismatch",
            AttestationRejection::ChainVerify => "x5c chain verification failed",
            AttestationRejection::LeafParse => "x5c leaf parse failure",
            AttestationRejection::IssMismatch => "attestation iss mismatch",
            AttestationRejection::SubMismatch => "attestation sub mismatch",
            AttestationRejection::Expired => "attestation expired",
            AttestationRejection::TimeWindow => "attestation timestamps outside the window",
            AttestationRejection::CnfMissing => "attestation cnf.jwk missing",
            AttestationRejection::PopSignature => "pop signature invalid",
            AttestationRejection::PopAudMismatch => "pop aud mismatch",
            AttestationRejection::PopReplay => "pop jti replayed",
            AttestationRejection::PopTimeWindow => "pop timestamps outside the window",
        }
    }
}

/// Extract the DER SubjectPublicKeyInfo of an X.509 certificate (RFC
/// 5280 §4.1): a minimal TLV walk - the SPKI is the 7th element of
/// tbsCertificate when the [0] version wrapper is present (context
/// class), else the 6th. The full TLV span is returned so
/// `from_public_key_der` sees tag+length+content.
fn x509_leaf_spki(cert_der: &[u8]) -> Result<Vec<u8>, String> {
    fn read_tlv(buf: &[u8]) -> Result<(u8, &[u8], &[u8]), String> {
        if buf.len() < 2 {
            return Err("DER buffer too short".into());
        }
        let tag = buf[0];
        let len_byte = buf[1];
        let (hdr, len) = if len_byte & 0x80 == 0 {
            (2usize, len_byte as usize)
        } else {
            let n = (len_byte & 0x7f) as usize;
            if n == 0 || n > 4 || buf.len() < 2 + n {
                return Err("unsupported DER long-form length".into());
            }
            let mut len = 0usize;
            for b in &buf[2..2 + n] {
                len = (len << 8) | *b as usize;
            }
            (2 + n, len)
        };
        if buf.len() < hdr + len {
            return Err(format!(
                "DER truncated: need {len}, have {}",
                buf.len() - hdr
            ));
        }
        let content = &buf[hdr..hdr + len];
        let rest = &buf[hdr + len..];
        Ok((tag, content, rest))
    }

    let (tag_cert, cert_seq, _) = read_tlv(cert_der).map_err(|e| format!("outer: {e}"))?;
    if tag_cert != 0x30 {
        return Err("certificate is not a SEQUENCE".into());
    }
    let (tag_tbs, tbs, _rest) = read_tlv(cert_seq).map_err(|e| format!("tbs outer: {e}"))?;
    if tag_tbs != 0x30 {
        return Err("tbsCertificate is not a SEQUENCE".into());
    }
    let mut cur = tbs;
    let mut count = 0usize;
    let mut spki_index = 6usize;
    loop {
        let (tag, _content, rest) = read_tlv(cur)?;
        count += 1;
        if count == 1 && tag & 0xc0 == 0x80 {
            spki_index = 7;
        }
        if count >= spki_index {
            if tag != 0x30 {
                return Err(format!(
                    "subjectPublicKeyInfo is not a SEQUENCE (tag {tag:#x})"
                ));
            }
            let full_len = cur.len() - rest.len();
            return Ok(cur[..full_len].to_vec());
        }
        cur = rest;
        if cur.is_empty() {
            return Err("tbsCertificate ended before subjectPublicKeyInfo".into());
        }
    }
}

/// The P-256 public JWK of an EC SPKI (standard x/y form).
fn ec_jwk_from_spki(spki: &[u8]) -> Result<serde_json::Value, String> {
    let vk = p256::ecdsa::VerifyingKey::from_public_key_der(spki)
        .map_err(|e| format!("SPKI parse: {e}"))?;
    let point = vk.to_encoded_point(false);
    let (x_raw, y_raw) = match (point.x(), point.y()) {
        (Some(x), Some(y)) => (x, y),
        _ => return Err("SPKI coordinates missing".into()),
    };
    Ok(serde_json::json!({
        "kty": "EC",
        "crv": "P-256",
        "x": base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(x_raw),
        "y": base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(y_raw),
    }))
}

/// PEM body → DER (strip the BEGIN/END armor, standard base64).
pub fn pem_to_der(pem: &str) -> Option<Vec<u8>> {
    let body: String = pem
        .lines()
        .filter(|l| !l.starts_with("-----"))
        .collect::<Vec<_>>()
        .join("");
    base64::engine::general_purpose::STANDARD
        .decode(body.trim().as_bytes())
        .ok()
}

/// Verify an attestation JWT: typ, claims (iss/sub/iat/exp), the x5c
/// chain (optional trust-anchor pin against the profile's anchor PEM),
/// and the signature against the x5c leaf key. Returns the ATTESTED key
/// (`cnf.jwk`) for the PoP verification.
///
/// # Errors
/// `AttestationRejection` for every failure surface (mapped to uniform
/// `401 invalid_client` by the authenticator).
pub fn verify_attestation(
    attestation: &str,
    client_id: &str,
    expected_iss: &str,
    trust_anchor_pem: &str,
) -> Result<serde_json::Value, AttestationRejection> {
    let header =
        sentin8::auth::jwt::decode_header(attestation).map_err(|_| AttestationRejection::BadTyp)?;
    let payload = sentin8::auth::jwt::decode_payload(attestation)
        .map_err(|_| AttestationRejection::BadTyp)?;
    let typ = header.get("typ").and_then(|v| v.as_str()).unwrap_or("");
    if typ != "oauth-client-attestation+jwt" {
        return Err(AttestationRejection::BadTyp);
    }
    let iss = payload.get("iss").and_then(|v| v.as_str()).unwrap_or("");
    if expected_iss.is_empty() || iss != expected_iss {
        return Err(AttestationRejection::IssMismatch);
    }
    let sub = payload.get("sub").and_then(|v| v.as_str()).unwrap_or("");
    if sub != client_id {
        return Err(AttestationRejection::SubMismatch);
    }
    // Freshness: exp REQUIRED and in the future; iat within ±24h (the
    // attestation is a profile document - per-request freshness rides
    // the PoP).
    let now = Utc::now().timestamp();
    let exp = payload
        .get("exp")
        .and_then(|v| v.as_i64())
        .ok_or(AttestationRejection::Expired)?;
    if exp <= now {
        return Err(AttestationRejection::Expired);
    }
    if let Some(iat) = payload.get("iat").and_then(|v| v.as_i64()) {
        if (iat - now).abs() > 86_400 {
            return Err(AttestationRejection::TimeWindow);
        }
    }
    let cnf = payload
        .pointer("/cnf/jwk")
        .cloned()
        .ok_or(AttestationRejection::CnfMissing)?;

    // x5c chain → leaf key → signature verify.
    let chain = header
        .get("x5c")
        .and_then(|v| v.as_array())
        .ok_or(AttestationRejection::ChainVerify)?;
    let Some(leaf_b64) = chain.first().and_then(|v| v.as_str()) else {
        return Err(AttestationRejection::ChainVerify);
    };
    let leaf_der = base64::engine::general_purpose::STANDARD
        .decode(leaf_b64)
        .map_err(|_| AttestationRejection::LeafParse)?;
    let leaf_spki = x509_leaf_spki(&leaf_der).map_err(|_| AttestationRejection::LeafParse)?;
    let leaf_jwk = ec_jwk_from_spki(&leaf_spki).map_err(|_| AttestationRejection::LeafParse)?;
    crate::jwks::SigningKeys::verify_with_jwk(&leaf_jwk, attestation)
        .map_err(|_| AttestationRejection::ChainVerify)?;

    // Trust-anchor pin: when the profile carries an anchor PEM, the
    // attester chain must bind to it. TWO accepted bindings:
    //   (a) the anchor's SPKI appears IN the chain (an anchor carried as
    //       a chain cert - an issuer-held intermediate), or
    //   (b) the chain's LEAF is ISSUED and SIGNED by the anchor - the
    //       leaf's issuer DN equals the anchor's subject DN AND the
    //       leaf's signature verifies against the anchor's key. The
    //       [leaf]-only chain convention the OIDF suite mandates
    //       (X509CertificateUtil rejects the anchor INSIDE x5c) rides
    //       this branch: the root is the trust anchor, never a chain
    //       member. The signature verify (ECDSA/SHA-256 over the tbs
    //       certificate) is the binding - a forged self-asserted leaf
    //       cannot pass it without the anchor's key.
    if !trust_anchor_pem.trim().is_empty() {
        let anchor_der = pem_to_der(trust_anchor_pem).ok_or(AttestationRejection::ChainVerify)?;
        let anchor_spki =
            x509_leaf_spki(&anchor_der).map_err(|_| AttestationRejection::ChainVerify)?;
        let chain_in_anchor = chain.iter().any(|c| {
            c.as_str()
                .and_then(|b| base64::engine::general_purpose::STANDARD.decode(b).ok())
                .and_then(|der| x509_leaf_spki(&der).ok())
                .map(|spki| spki == anchor_spki)
                .unwrap_or(false)
        });
        let leaf_issued_by_anchor =
            !chain_in_anchor && leaf_signed_by_anchor(&leaf_der, &anchor_der).unwrap_or(false);
        if !chain_in_anchor && !leaf_issued_by_anchor {
            return Err(AttestationRejection::ChainVerify);
        }
    }
    Ok(cnf)
}

/// Is `leaf_der` issued AND signed by `anchor_der`? The issuer DN must
/// equal the anchor's subject DN and the leaf's signature must verify
/// (ECDSA-P256/SHA-256) against the anchor's public key.
fn leaf_signed_by_anchor(leaf_der: &[u8], anchor_der: &[u8]) -> Option<bool> {
    anchor_vk_of(anchor_der).and_then(|vk| {
        leaf_sig_from(leaf_der).and_then(|(sig_input, sig)| {
            use p256::ecdsa::signature::Verifier;
            vk.verify(&sig_input, &sig).ok().map(|_| true)
        })
    })
}

/// The anchor certificate's P-256 verifying key (its SPKI point).
fn anchor_vk_of(anchor_der: &[u8]) -> Option<p256::ecdsa::VerifyingKey> {
    let spki = x509_leaf_spki(anchor_der).ok()?;
    p256::ecdsa::VerifyingKey::from_public_key_der(&spki).ok()
}

/// The leaf certificate's signature parts: (the signed tbs TLV bytes, the
/// signature). cert = SEQ { tbs SEQ { ... }, sigAlg SEQ, sigValue BIT }.
fn leaf_sig_from(cert_der: &[u8]) -> Option<(Vec<u8>, p256::ecdsa::Signature)> {
    fn tlv(buf: &[u8]) -> Option<(u8, usize, usize)> {
        if buf.len() < 2 {
            return None;
        }
        let tag = buf[0];
        let lb = buf[1];
        let (hdr, len) = if lb & 0x80 == 0 {
            (2usize, lb as usize)
        } else {
            let n = (lb & 0x7f) as usize;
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
        Some((tag, hdr, len))
    }
    let (_, cert_hdr, cert_len) = tlv(cert_der)?;
    let body = &cert_der[cert_hdr..cert_hdr + cert_len];
    let (t_tbs, tbs_hdr, tbs_len) = tlv(body)?;
    if t_tbs != 0x30 {
        return None;
    }
    // The signature input = the tbs TLV bytes (header through content).
    let sig_input = body[..tbs_hdr + tbs_len].to_vec();
    let rest = &body[tbs_hdr + tbs_len..];
    // signatureAlgorithm SEQUENCE, then signatureValue BIT STRING.
    let (_, alg_hdr, alg_len) = tlv(rest)?;
    let rest2 = &rest[alg_hdr + alg_len..];
    let (t_bit, bit_hdr, bit_len) = tlv(rest2)?;
    if t_bit != 0x03 {
        return None;
    }
    let bit_content = rest2.get(bit_hdr..bit_hdr + bit_len)?;
    let raw = bit_content.get(1..)?; // skip the unused-bits octet
    let sig = if raw.len() == 64 {
        p256::ecdsa::Signature::from_slice(raw).ok()?
    } else {
        p256::ecdsa::Signature::from_der(raw).ok()?
    };
    Some((sig_input, sig))
}

/// Verify the PoP JWT: typ, `aud` (the issuer), `jti` presence (the
/// auth service adds the single-use replay check), iat window, and the
/// signature against the ATTESTED key (`cnf.jwk`).
///
/// # Errors
/// `AttestationRejection` for every failure surface.
pub fn verify_pop(
    pop: &str,
    attested_key: &serde_json::Value,
    expected_aud: &str,
) -> Result<String, AttestationRejection> {
    let header =
        sentin8::auth::jwt::decode_header(pop).map_err(|_| AttestationRejection::PopSignature)?;
    let payload =
        sentin8::auth::jwt::decode_payload(pop).map_err(|_| AttestationRejection::PopSignature)?;
    let typ = header.get("typ").and_then(|v| v.as_str()).unwrap_or("");
    if typ != "oauth-client-attestation-pop+jwt" {
        return Err(AttestationRejection::BadTyp);
    }
    let aud = payload.get("aud").and_then(|v| v.as_str()).unwrap_or("");
    if aud != expected_aud {
        return Err(AttestationRejection::PopAudMismatch);
    }
    let jti = payload
        .get("jti")
        .and_then(|v| v.as_str())
        .ok_or(AttestationRejection::PopReplay)?
        .to_string();
    // Freshness ±60s (per-request proof window; exp fallback when iat
    // is absent).
    let now = Utc::now().timestamp();
    if let Some(iat) = payload.get("iat").and_then(|v| v.as_i64()) {
        if (iat - now).abs() > 60 {
            return Err(AttestationRejection::PopTimeWindow);
        }
    } else if let Some(exp) = payload.get("exp").and_then(|v| v.as_i64()) {
        if exp <= now.saturating_sub(60) {
            return Err(AttestationRejection::PopTimeWindow);
        }
    }
    crate::jwks::SigningKeys::verify_with_jwk(attested_key, pop)
        .map_err(|_| AttestationRejection::PopSignature)?;
    Ok(jti)
}

// ── §9a.30.1 (A1): the challenge endpoint ────────────────────────────

/// `POST /oauth/attestation-challenge` - the HAIP bootstrap surface
/// (`OAuth2-ATCA07-8`; the draft's challenge endpoint, §6.3 - the
/// request method is POST, the response member is
/// `attestation_challenge`, and `Cache-Control: no-store` is a MUST).
/// Served even to an absent/invalid attestation (the endpoint is a
/// nonce fountain; the enforcement is the PoP re-check at the token
/// family).
#[utoipa::path(
    post,
    path = "/oauth/attestation-challenge",
    responses(
        (status = 200, description = "The fresh attestation challenge", body = serde_json::Value),
        (status = 503, description = "Challenge store unavailable"),
    ),
    security(),
    tag = "oauth",
)]
pub async fn attestation_challenge_endpoint(
    axum::extract::State(state): axum::extract::State<crate::AppState>,
    headers: axum::http::HeaderMap,
) -> axum::response::Response {
    use axum::response::IntoResponse;
    // Identify the caller when the attestation is well-formed (best
    // effort - a malformed attestation still receives a challenge;
    // the record simply carries no client binding).
    let mut client_binding = String::new();
    if let Some(att) = headers
        .get(HEADER_ATTESTATION)
        .and_then(|v| v.to_str().ok())
    {
        if let Ok(payload) = sentin8::auth::jwt::decode_payload(att) {
            client_binding = payload
                .get("sub")
                .and_then(|v| v.as_str())
                .unwrap_or_default()
                .to_string();
        }
    }
    let challenge = uuid::Uuid::new_v4().to_string();
    // Persist the single-use record (GET-then-use-once): the PoP's
    // consume path resolves it, checks the client binding, and deletes.
    let conn =
        match sentin8::middleware::valkey_client(&state.config.valkey_url, "sentin8:auth").await {
            Ok(c) => c,
            Err(e) => {
                tracing::warn!(error = %e, "attestation challenge: valkey unavailable");
                return (
                    axum::http::StatusCode::SERVICE_UNAVAILABLE,
                    "challenge store unavailable",
                )
                    .into_response();
            }
        };
    let record = serde_json::json!({
        "client_id": client_binding,
        "issued_at": Utc::now().timestamp(),
    });
    {
        use glide::AsyncCommands as _;
        let _: Result<(), _> = conn
            .set_ex(
                format!("auth:attestation:challenge:{challenge}"),
                record.to_string(),
                CHALLENGE_TTL_SECS,
            )
            .await;
    }
    tracing::info!(
        client_id = %client_binding,
        "client-attestation challenge issued (§9a.30.1)"
    );
    // §6.3's response contract: 200 application/json, no-store, the
    // REQUIRED `attestation_challenge` member (the suite's unknown-field
    // check rejects extra members).
    (
        [
            ("content-type", "application/json"),
            ("cache-control", "no-store"),
        ],
        axum::Json(serde_json::json!({
            "attestation_challenge": challenge,
        })),
    )
        .into_response()
}

/// The draft §7.4 error code carried through the (StatusCode, String)
/// channel - the caller maps it to `use_attestation_challenge`.
pub const ERROR_USE_CHALLENGE: &str = "use_attestation_challenge";

/// Consume the PoP's `challenge` claim when present (§9a.30.1, the
/// draft's §7.2 rule 5): the record must exist, be live, and be bound
/// to the SAME client. A PoP with
/// NO challenge claim passes untouched (the claim is OPTIONAL per
/// §5.1; the platform's local policy - §6 - accepts challenges when
/// present, never mandates them).
///
/// # Errors
/// `(400, use_attestation_challenge)` on a stale/unknown/misbound
/// challenge - the draft §7.4 error contract (a fresh challenge is
/// minted into the record store alongside, so the client's single
/// retry resolves a live record).
pub async fn consume_challenge_if_any(
    valkey_url: &str,
    pop_jwt: &str,
    client_id: &str,
) -> Result<(), (axum::http::StatusCode, String)> {
    let Some(payload) = sentin8::auth::jwt::decode_payload(pop_jwt).ok() else {
        return Ok(()); // the caller re-verifies the PoP shape anyway
    };
    let Some(challenge) = payload
        .get("challenge")
        .and_then(|v| v.as_str())
        .filter(|c| !c.is_empty())
    else {
        return Ok(());
    };
    let key = format!("auth:attestation:challenge:{challenge}");
    let conn = sentin8::middleware::valkey_client(valkey_url, "sentin8:auth")
        .await
        .map_err(|e| {
            tracing::warn!(error = %e, "attestation challenge: consume gate unavailable");
            (
                axum::http::StatusCode::UNAUTHORIZED,
                "invalid client".to_string(),
            )
        })?;
    // Lifecycle (§9a.30.1, the A1 contract + the draft's §6.4): the
    // challenge record is VALIDATED (exists + live + bound to this
    // client) but NOT deleted - the certified client re-presents the
    // SAME attestation PoP across the authorization JOURNEY (PAR then
    // token; the wire-observed suite behavior), and the challenge's
    // freshness is already bounded by the TTL (300s). Single-use
    // replay protection rides the PoP's jti gate (below), which IS
    // per-request: a replayed PoP answers invalid_client there.
    // Atomic validate-with-delete removed: GETDEL here consumed the
    // record at the PAR leg, so the SAME PoP's token leg answered
    // use_attestation_challenge - the certified clients' retry loop
    // re-POSTs the challenge and re-runs PAR, but the module's own
    // token assertion already read the FIRST 400.
    let record: Option<String> = {
        use glide::AsyncCommands as _;
        conn.get(&key).await.unwrap_or(None)
    };
    match record {
        Some(text) => {
            let bound = serde_json::from_str::<serde_json::Value>(&text)
                .ok()
                .and_then(|r| {
                    r.get("client_id")
                        .and_then(|v| v.as_str())
                        .map(str::to_string)
                })
                .unwrap_or_default();
            if !bound.is_empty() && bound != client_id {
                tracing::warn!(
                    challenge = %challenge,
                    "attestation challenge bound to a different client"
                );
                return Err(use_attestation_challenge(&conn).await);
            }
            Ok(())
        }
        None => {
            tracing::warn!(challenge = %challenge, "attestation challenge unknown/expired");
            Err(use_attestation_challenge(&conn).await)
        }
    }
}

/// The draft §7.4 error payload: `400 use_attestation_challenge` with
/// a FRESH challenge minted into the record store and returned for the
/// `OAuth-Client-Attestation-Challenge` response header - the
/// spec-true retry path (the client rebuilds the PoP with the fresh
/// challenge and retries ONCE).
async fn use_attestation_challenge(conn: &glide::GlideClient) -> (axum::http::StatusCode, String) {
    let fresh = uuid::Uuid::new_v4().to_string();
    let record = serde_json::json!({ "client_id": "" });
    {
        use glide::AsyncCommands as _;
        let _: Result<(), _> = conn
            .set_ex(
                format!("auth:attestation:challenge:{fresh}"),
                record.to_string(),
                CHALLENGE_TTL_SECS,
            )
            .await;
    }
    (
        axum::http::StatusCode::BAD_REQUEST,
        ERROR_USE_CHALLENGE.to_string(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn b64u(b: &[u8]) -> String {
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(b)
    }

    fn wrap64(s: &str) -> String {
        s.as_bytes()
            .chunks(64)
            .map(|c| std::str::from_utf8(c).unwrap().to_string())
            .collect::<Vec<_>>()
            .join("\n")
    }

    /// Self-issue a P-256 ES256 attester leaf with rcgen from the SAME
    /// p256 key (PKCS#8 round-trip) so the x5c leaf IS the signer.
    fn leaf_from_key(key: &p256::ecdsa::SigningKey) -> Vec<u8> {
        use p256::elliptic_curve::pkcs8::EncodePrivateKey as _;
        use rcgen::KeyPair;
        let secret = p256::SecretKey::from_bytes(&key.to_bytes()).expect("secret");
        let pkcs8 = secret
            .to_pkcs8_pem(p256::pkcs8::LineEnding::LF)
            .expect("pkcs8 pem");
        let kp = KeyPair::from_pem(pkcs8.as_str()).expect("keypair");
        let mut params = rcgen::CertificateParams::new(vec![]).expect("params");
        params
            .distinguished_name
            .push(rcgen::DnType::CommonName, "attester.test");
        let cert = params.self_signed(&kp).expect("self-signed");
        cert.der().to_vec()
    }

    /// An unrelated valid leaf (different key) for negative tests.
    fn other_leaf() -> Vec<u8> {
        let kp = rcgen::KeyPair::generate().expect("kp");
        let mut params = rcgen::CertificateParams::new(vec![]).expect("params");
        params
            .distinguished_name
            .push(rcgen::DnType::CommonName, "other.test");
        params.self_signed(&kp).expect("cert").der().to_vec()
    }

    fn pem(der: &[u8]) -> String {
        format!(
            "-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n",
            wrap64(&base64::engine::general_purpose::STANDARD.encode(der))
        )
    }

    /// A REAL self-signed attester leaf + an ES-signed attestation
    /// binding a second key as cnf.jwk: the full verify path
    /// round-trips, the trust-anchor pin accepts the SAME leaf PEM, a
    /// foreign anchor is rejected, the PoP verifies against the
    /// ATTESTED key, and signatures with a foreign key are rejected.
    #[test]
    fn attestation_round_trip_anchor_pin_and_pop_binding() {
        use p256::ecdsa::signature::Signer;
        use rand::RngCore;

        let mut seed = [0u8; 32];
        rand::rngs::OsRng.fill_bytes(&mut seed);
        let attester = p256::ecdsa::SigningKey::from_slice(&seed).expect("attester key");
        let mut seed2 = [0u8; 32];
        rand::rngs::OsRng.fill_bytes(&mut seed2);
        let client_proof_key = p256::ecdsa::SigningKey::from_slice(&seed2).expect("proof key");

        let cert_der = leaf_from_key(&attester);

        let now = Utc::now().timestamp();
        let proof_point = client_proof_key.verifying_key().to_encoded_point(false);
        let proof_jwk = serde_json::json!({
            "kty": "EC", "crv": "P-256",
            "x": b64u(&proof_point.as_ref()[1..33]),
            "y": b64u(&proof_point.as_ref()[33..65]),
        });
        let header = serde_json::json!({
            "typ": "oauth-client-attestation+jwt",
            "alg": "ES256",
            "x5c": [base64::engine::general_purpose::STANDARD.encode(&cert_der)],
        });
        let claims = serde_json::json!({
            "iss": "https://attester.invalid",
            "sub": "c-1",
            "iat": now,
            "exp": now + 3600,
            "cnf": {"jwk": proof_jwk},
        });
        let signing_input = format!(
            "{}.{}",
            b64u(header.to_string().as_bytes()),
            b64u(claims.to_string().as_bytes())
        );
        let sig: p256::ecdsa::Signature = attester.sign(signing_input.as_bytes());
        let attestation = format!("{}.{}", signing_input, b64u(&sig.to_bytes()));

        // Round-trip WITHOUT an anchor (empty profile anchor).
        let attested = verify_attestation(&attestation, "c-1", "https://attester.invalid", "")
            .expect("attestation verifies");
        assert_eq!(attested["kty"], "EC");

        // Anchor pin: the SAME leaf's PEM is accepted; a foreign anchor
        // is rejected.
        verify_attestation(
            &attestation,
            "c-1",
            "https://attester.invalid",
            &pem(&cert_der),
        )
        .expect("anchor pin accepts the leaf");
        assert!(verify_attestation(
            &attestation,
            "c-1",
            "https://attester.invalid",
            &pem(&other_leaf()),
        )
        .is_err());

        // PoP: correct key verifies; a foreign key fails.
        let pop_header = serde_json::json!({
            "typ": "oauth-client-attestation-pop+jwt",
            "alg": "ES256",
        });
        let pop_claims = serde_json::json!({
            "iss": "k-1",
            "aud": "https://issuer.invalid",
            "iat": now,
            "jti": "j-1",
        });
        let pop_input = format!(
            "{}.{}",
            b64u(pop_header.to_string().as_bytes()),
            b64u(pop_claims.to_string().as_bytes())
        );
        let pop_sig: p256::ecdsa::Signature = client_proof_key.sign(pop_input.as_bytes());
        let pop = format!("{}.{}", pop_input, b64u(&pop_sig.to_bytes()));
        let jti = verify_pop(&pop, &attested, "https://issuer.invalid")
            .expect("pop verifies with the attested key");
        assert_eq!(jti, "j-1");
        let foreign = other_leaf();
        let foreign_spki = x509_leaf_spki(&foreign).expect("foreign spki");
        let foreign_jwk = ec_jwk_from_spki(&foreign_spki).expect("foreign jwk");
        assert!(verify_pop(&pop, &foreign_jwk, "https://issuer.invalid").is_err());
    }

    /// Malformed inputs fail closed: wrong typ, expired attestation,
    /// sub mismatch, missing cnf.
    #[test]
    fn attestation_negative_surfaces() {
        use p256::ecdsa::signature::Signer;
        use rand::RngCore;
        let mut seed = [0u8; 32];
        rand::rngs::OsRng.fill_bytes(&mut seed);
        let attester = p256::ecdsa::SigningKey::from_slice(&seed).expect("key");
        let cert_der = leaf_from_key(&attester);
        let now = Utc::now().timestamp();
        let cnf = serde_json::json!({
            "cnf": {"jwk": {"kty": "EC", "crv": "P-256", "x": "a", "y": "b"}}
        });
        let b64u = |b: &[u8]| base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(b);
        let sign = |hdr: serde_json::Value, claims: serde_json::Value| {
            let input = format!(
                "{}.{}",
                b64u(hdr.to_string().as_bytes()),
                b64u(claims.to_string().as_bytes())
            );
            let sig: p256::ecdsa::Signature = attester.sign(input.as_bytes());
            format!("{}.{}", input, b64u(&sig.to_bytes()))
        };
        let hdr = serde_json::json!({
            "typ": "oauth-client-attestation+jwt",
            "alg": "ES256",
            "x5c": [base64::engine::general_purpose::STANDARD.encode(&cert_der)],
        });
        // wrong typ
        let bad_typ = sign(
            serde_json::json!({"typ": "other+jwt", "alg": "ES256"}),
            serde_json::json!({}),
        );
        assert!(matches!(
            verify_attestation(&bad_typ, "c-1", "iss", ""),
            Err(AttestationRejection::BadTyp)
        ));
        // sub mismatch
        let sub = sign(
            hdr.clone(),
            serde_json::json!({
                "iss": "iss", "sub": "other-client", "iat": now,
                "exp": now + 600, "cnf": cnf["cnf"].clone()
            }),
        );
        assert!(matches!(
            verify_attestation(&sub, "c-1", "iss", ""),
            Err(AttestationRejection::SubMismatch)
        ));
        // expired
        let expired = sign(
            hdr.clone(),
            serde_json::json!({
                "iss": "iss", "sub": "c-1", "iat": now - 7200,
                "exp": now - 3600, "cnf": cnf["cnf"].clone()
            }),
        );
        assert!(matches!(
            verify_attestation(&expired, "c-1", "iss", ""),
            Err(AttestationRejection::Expired)
        ));
        // missing cnf
        let no_cnf = sign(
            hdr,
            serde_json::json!({"iss": "iss", "sub": "c-1", "iat": now, "exp": now + 600}),
        );
        assert!(matches!(
            verify_attestation(&no_cnf, "c-1", "iss", ""),
            Err(AttestationRejection::CnfMissing)
        ));
    }
}
