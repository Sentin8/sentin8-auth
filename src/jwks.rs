// SPDX-FileCopyrightText: Copyright Logically Magic Inc. <hello@logicallymagic.com>
// SPDX-FileCopyrightText: Copyright Hamid Jahanzad <Hamid@Jahanzad.com>
// SPDX-FileCopyrightText: Copyright Contributors to the Sentin8:Auth
// SPDX-License-Identifier: Apache-2.0

//! JWKS endpoint - dual-algorithm JWT signing (ML-DSA-65 + RS256), multi-key
//! verification sets, ES256 verification, and AES-256-GCM at-rest encryption
//! of private key material (AES-256-GCM at-rest sealing).
//!
//! Auth loads signing keys from the database at startup (or generates and
//! persists new ones on first run) based on `SENTIN8_TLS_PQ_MODE`:
//!
//! | Mode | Signing algorithm | JWKS `alg` | Use case |
//! |-------------|-------------------|------------|-----------------------------|
//! | `exclusive` | ML-DSA-65 | `MLDSA65` | Default - post-quantum |
//! | `hybrid` | ML-DSA-65 | `MLDSA65` | PQ-preferred |
//! | `classical` | RS256 (RSA-2048) | `RS256` | Emergency rollback |
//!
//! JWT signing for ML-DSA-65 is done manually (the `jsonwebtoken` crate does
//! not support ML-DSA). RS256 signing uses `jsonwebtoken` as before.
//!
//! Verification accepts **ML-DSA-65, RS256, and ES256**
//! regardless of mode, resolved by `kid` across **all persisted keys** -
//! tokens issued before a rotation or mode switch remain valid until they
//! expire, and the JWKS publishes every persisted key (rotation overlap).
//!
//! Private key material is stored encrypted with AES-256-GCM (envelope
//! prefix `v2:`) using the master key from `SENTIN8_AUTH_MASTER_KEY`.

use base64::Engine;
use ml_dsa::{Generate, Keypair, Signer, Verifier};
use serde::Serialize;
use sqlx::Row;
use uuid::Uuid;

use crate::jwt::AuthClaims;

/// JWKS rotation staleness gate (SDD §2.5): the internal timer rotates the
/// signing key when the newest one is older than this. The hourly tick
/// bounds the drift from the gate to at most one tick.
const ROTATION_STALENESS: chrono::Duration = chrono::Duration::days(30);
/// Timer tick - hourly; cheap staleness check, bounded drift.
const ROTATION_TICK: std::time::Duration = std::time::Duration::from_secs(3600);

/// Spawn the internal JWKS rotation timer (SDD §2.5, root-service rule):
/// auth links no scheduler client and makes no cross-service calls. Each
/// tick reads the newest key's creation time; when it passes the 30-day
/// staleness gate, the key rotates via [`SigningKeys::rotate`]
/// (insert-overlap - previous keys stay published). A failed check or
/// rotation logs and retries on the next tick (never fatal - serving
/// continues on the existing keys).
pub fn spawn_rotation_timer(pool: sqlx::PgPool) {
    tokio::spawn(async move {
        loop {
            tokio::time::sleep(ROTATION_TICK).await;
            if let Err(e) = rotation_tick(&pool).await {
                tracing::warn!(error = %e, "jwks rotation check failed - retrying next tick");
            }
        }
    });
}

/// One staleness check + conditional rotation.
async fn rotation_tick(pool: &sqlx::PgPool) -> anyhow::Result<()> {
    let newest: Option<chrono::DateTime<chrono::Utc>> =
        sqlx::query_scalar(r#"SELECT MAX(created_at) FROM auth.signing_keys"#)
            .fetch_optional(pool)
            .await?;
    let Some(newest) = newest else {
        return Ok(()); // no keys yet - boot seeds the first key
    };
    if chrono::Utc::now() - newest < ROTATION_STALENESS {
        return Ok(()); // newest key still fresh - nothing to do
    }
    let (key_id, alg) = SigningKeys::rotate(pool).await?;
    tracing::info!(
        key_id = %key_id,
        alg = %alg,
        "jwks rotation timer rotated signing key (staleness gate elapsed)"
    );
    Ok(())
}

/// Reads `SENTIN8_TLS_PQ_MODE` (default: `exclusive`).
fn pq_mode() -> String {
    std::env::var("SENTIN8_TLS_PQ_MODE").unwrap_or_else(|_| "exclusive".to_string())
}

/// Whether ML-DSA-65 is the active signing algorithm.
fn is_pq_mode() -> bool {
    pq_mode() != "classical"
}

/// The algorithm name to advertise in JWT headers and OIDC discovery.
/// Handle active signing alg.
pub fn active_signing_alg() -> &'static str {
    if is_pq_mode() {
        "MLDSA65"
    } else {
        "RS256"
    }
}

/// Resolve a PROFILE-STORED signing family to the family actually used.
///
/// The profile column carries an OVERRIDE ONLY (DESIGN §9a.9a): the empty
/// string means "no tenant intent - use the deployment's mode", and only a
/// non-empty value pins a family. Every consumer of a stored family MUST
/// resolve through this function, because an empty string reaching the
/// key lookup used to select the ML-DSA arm (a PQ key on a classical
/// fleet), while discovery advertised the mode-derived family - the token
/// and the metadata disagreed and the id_token carried a `kid` from a
/// family the verifier was never told about.
///
/// # Examples
///
/// ```
/// // An explicit override always wins.
/// assert_eq!(sentin8_auth_server::jwks::resolve_signing_family("RS256"), "RS256");
/// // The empty string follows the deployment mode.
/// let derived = sentin8_auth_server::jwks::resolve_signing_family("");
/// assert!(derived == "MLDSA65" || derived == "RS256");
/// ```
pub fn resolve_signing_family(stored: &str) -> &str {
    if stored.is_empty() {
        active_signing_alg()
    } else {
        stored
    }
}

/// Load the AES-256-GCM master key for at-rest key encryption.
///
/// Returns `None` when `SENTIN8_AUTH_MASTER_KEY` is unset - callers decide
/// fail-closed behavior (integration-test mode falls back to a deterministic
/// dev key with a loud warning).
/// Handle master key.
pub fn master_key() -> Option<sentin8::crypto::MasterKey> {
    sentin8::crypto::MasterKey::from_base64(
        &std::env::var("SENTIN8_AUTH_MASTER_KEY").unwrap_or_default(),
    )
    .ok()
    .flatten()
}

/// Whether the process runs with a deliberately insecure dev/test key.
fn dev_master_key_enabled() -> bool {
    std::env::var("SENTIN8_AUTH_DEV_INSECURE_KEY").is_ok()
}

/// The master key to use, or a deterministic dev key in test mode.
///
/// Fail-closed rule (design ): without `SENTIN8_AUTH_MASTER_KEY` the
/// service refuses to persist or read real key material - unless
/// `SENTIN8_AUTH_DEV_INSECURE_KEY` is set (CI/integration tests only).
fn require_master_key() -> Result<sentin8::crypto::MasterKey, String> {
    if let Some(k) = master_key() {
        return Ok(k);
    }
    if dev_master_key_enabled() {
        tracing::warn!(
            "SENTIN8_AUTH_MASTER_KEY is not set - using a DETERMINISTIC DEV KEY. \
             Never run production this way (set SENTIN8_AUTH_DEV_INSECURE_KEY only in tests)."
        );
        return Ok(sentin8::crypto::derive_key(
            b"sentin8-auth-dev-insecure-key",
        ));
    }
    Err(
        "SENTIN8_AUTH_MASTER_KEY is not set (base64, 32 bytes) - refusing to \
         handle signing key material. Generate one with: openssl rand -base64 32"
            .to_string(),
    )
}

/// One persisted signing key (any algorithm), used for verification.
#[derive(Clone)]
pub(crate) struct StoredKey {
    key_id: String,
    alg: String,
    /// ML-DSA-65 signing key (when alg = MLDSA65).
    ml_dsa_key: Option<ml_dsa::SigningKey<ml_dsa::MlDsa65>>,
    ml_dsa_pk_b64: Option<String>,
    /// RSA encoding key (when alg = RS256).
    rsa_encoding_key: Option<jsonwebtoken::EncodingKey>,
    rsa_n_b64: Option<String>,
    rsa_e_b64: Option<String>,
    /// PKCS#8 PEM (base64) captured at generation time for RS256 persistence.
    rsa_pem_b64: Option<String>,
    /// EC/P-256 encoding key (when alg = ES256).
    ec_encoding_key: Option<jsonwebtoken::EncodingKey>,
    /// Uncompressed P-256 public point `x||y` (base64url) for the JWK.
    ec_pk_b64: Option<String>,
    /// PKCS#8 PEM (base64) captured at generation time for ES256 persistence.
    ec_pem_b64: Option<String>,
    /// Self-issued X.509 certificate for the EC/ES256 key (DER, std
    /// base64) - the HAIP x5c header chain (DESIGN §9a.19); minted once
    /// at key load/generation and published with every HAIP JWS.
    ec_cert_der_b64: Option<String>,
}

impl StoredKey {
    /// The key id (public read for the rotate endpoint response).
    pub fn key_id(&self) -> &str {
        &self.key_id
    }

    /// The signing algorithm (public read for the rotate endpoint response).
    pub fn alg(&self) -> &str {
        &self.alg
    }

    fn to_jwk(&self) -> Jwk {
        if self.alg == "MLDSA65" {
            Jwk {
                kty: "MLWE".into(),
                kid: self.key_id.clone(),
                use_field: "sig".into(),
                alg: "MLDSA65".into(),
                x: self.ml_dsa_pk_b64.clone(),
                y: None,
                n: None,
                e: None,
                crv: None,
                x5c: None,
            }
        } else if self.alg == "ES256" || self.alg == "ECDH-ES" {
            // P-256 point split: byte 0 = 0x04 (uncompressed), then x (32)
            // + y (32) - the JWK x/y are the raw halves (base64url).
            let raw = self
                .ec_pk_b64
                .as_deref()
                .and_then(|b64| base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(b64).ok())
                .unwrap_or_default();
            let (x_b64, y_b64) = if raw.len() == 65 && raw[0] == 0x04 {
                (
                    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(&raw[1..33]),
                    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(&raw[33..65]),
                )
            } else {
                (String::new(), String::new())
            };
            Jwk {
                kty: "EC".into(),
                kid: self.key_id.clone(),
                // ECDH-ES rows are the credential-REQUEST encryption
                // recipients (DESIGN §9a.19 addendum): use=enc + the
                // JWE alg (the suite's request-encryption key check
                // requires use=enc/absent + an asymmetric JWE alg).
                use_field: if self.alg == "ECDH-ES" { "enc".into() } else { "sig".into() },
                alg: self.alg.clone(),
                x: Some(x_b64),
                y: Some(y_b64),
                n: None,
                e: None,
                crv: Some("P-256".into()),
                x5c: self.ec_cert_der_b64.as_ref().map(|c| vec![c.clone()]),
            }
        } else {
            Jwk {
                kty: "RSA".into(),
                kid: self.key_id.clone(),
                use_field: "sig".into(),
                alg: "RS256".into(),
                x: None,
                y: None,
                n: self.rsa_n_b64.clone(),
                e: self.rsa_e_b64.clone(),
                crv: None,
                x5c: None,
            }
        }
    }

    /// Can this key sign new tokens (has private material)?
    fn can_sign(&self) -> bool {
        self.ml_dsa_key.is_some()
            || self.rsa_encoding_key.is_some()
            || self.ec_encoding_key.is_some()
    }

    /// The EC/P-256 private key as PKCS#8 PEM (ES256 keys only) - the
    /// credential-request JWE decryption recipient (DESIGN §9a.19
    /// addendum): ECDH-ES key agreement needs the recipient's private
    /// point. `None` for non-EC keys.
    pub fn ec_private_pem(&self) -> Option<String> {
        self.ec_pem_b64
            .as_ref()
            .and_then(|b64| base64::Engine::decode(&base64::engine::general_purpose::STANDARD, b64).ok())
            .map(|raw| String::from_utf8_lossy(&raw).to_string())
    }
}

/// Multi-key signing set - the active signing key plus all persisted keys
/// for verification and JWKS publication (new-key overlap rotation).
///
/// Keys are persisted in `sentin8_auth_signing_keys` (encrypted with
/// AES-256-GCM) so they survive auth restarts - existing JWTs remain valid
/// because the same `key_id` and private key are reused. See
/// `load_or_generate`.
#[derive(Clone)]
/// The signingkeys type.
pub struct SigningKeys {
    /// The key used to sign new tokens.
    active: StoredKey,
    /// Every persisted key (including `active`) for verification + JWKS.
    all: Vec<StoredKey>,
}

impl SigningKeys {
    /// Does any persisted key bind the EC public point a leaf certificate
    /// wraps (`ec_pk_b64 == point`, the HAIP-X5C-1 leaf-match)? Callers
    /// attach an x5c chain to a minted JWS only when this answers true -
    /// a chain whose signer is not a persisted key cannot be signed.
    pub fn binds_leaf_point(&self, point: &str) -> bool {
        self.all
            .iter()
            .any(|k| k.ec_pk_b64.as_deref() == Some(point))
    }

    /// The given key's self-issued certificate revocation list (DER,
    /// ISO 18013-5 CRL shape - DESIGN §9a.19x certificate-profile pass).
    ///
    /// The mdoc DS certificate of the plain posture is the key's
    /// self-issued certificate whose issuer IS itself, so the CRL must
    /// carry the same issuer DN and verify against the same key (the
    /// suite's `ValidateMdocDsCertificateCrl` binary-compares the CRL's
    /// issuer against the DS certificate's and checks the signature
    /// against the IACA's public key). The CRL is minted per request:
    /// thisUpdate = now, nextUpdate = +7 days (the B.2 cadence the
    /// suite's 90-day check accepts), CRL Number = the current epoch
    /// seconds (monotonic), AKI from the certificate's issuer key, no
    /// revoked entries (an EMPTY revokedCertificates member is the
    /// profile violation; the omission is the correct empty form).
    ///
    /// # Errors
    /// Unknown `kid`, the key carries no certificate, or rcgen rejects
    /// the material.
    pub fn crl_for_kid(&self, kid: &str) -> Result<Vec<u8>, String> {
        use rcgen::{CertificateRevocationListParams, SerialNumber};
        let key = self
            .all
            .iter()
            .find(|k| k.key_id() == kid)
            .ok_or_else(|| format!("unknown key '{kid}'"))?;
        // The CRL's issuer DN = the certificate's subject (= its issuer,
        // the self-issued shape): the CRL signer resolution rides the
        // KEY, and the CRL's issuer DN comes from the issuer object's
        // params.distinguished_name - build the DN as the self-cert mint
        // does (identical members), then sign with the leaf's key.
        let pem = key.ec_private_pem().ok_or_else(|| "no PEM".to_string())?;
        let kp = rcgen::KeyPair::from_pem(&pem)
            .map_err(|e| format!("key parse: {e}"))?;
        // rcgen signs the CRL with the ISSUER object's params.distinguished_name
        // - build a params whose DN matches the leaf's, then sign with the
        // leaf's key. Reconstruct from the DER via rcgen's params-from-cert
        // path is unavailable in 0.13; the DN TLVs ride raw: build with a
        // DN equal to the leaf's (kid's CN family stays 'sentin8-auth-issuer'
        // + C/O - the mint writes exactly these three).
        let now = time::OffsetDateTime::now_utc();
        let params = CertificateRevocationListParams {
            this_update: now,
            next_update: now + time::Duration::days(7),
            crl_number: SerialNumber::from(now.unix_timestamp().max(0) as u64),
            issuing_distribution_point: None,
            revoked_certs: Vec::new(),
            key_identifier_method: rcgen::KeyIdMethod::Sha256,
        };
        // The issuer certificate: reconstruct a self-signed params shape
        // from the stored PEM - the CRL signer resolution rides the KEY,
        // and the CRL's issuer DN comes from `issuer.params.distinguished_name`.
        // Build the DN as the self-cert mint does (identical members).
        let crl_issuer = {
            let mut p = rcgen::CertificateParams::new(vec![])
                .map_err(|e| format!("issuer params: {e}"))?;
            p.distinguished_name
                .push(rcgen::DnType::CountryName, "US");
            p.distinguished_name
                .push(rcgen::DnType::OrganizationName, "Sentin8");
            p.distinguished_name
                .push(rcgen::DnType::CommonName, "sentin8-auth-issuer");
            p.self_signed(&kp)
                .map_err(|e| format!("issuer build: {e}"))?
        };
        let crl = params
            .signed_by(&crl_issuer, &kp)
            .map_err(|e| format!("CRL mint: {e}"))?;
        Ok(crl.der().to_vec())
    }

    /// Generate a fresh in-memory key set for the active algorithm.
    ///
    /// Used by integration tests (no database persistence, no at-rest
    /// encryption) - production loads via [`SigningKeys::load_or_generate`].
    /// Generate for testing.
    pub fn generate_for_testing() -> anyhow::Result<Self> {
        let alg = if is_pq_mode() { "MLDSA65" } else { "RS256" };
        let active = Self::generate(alg)?;
        Ok(Self {
            all: vec![active.clone()],
            active,
        })
    }

    /// Generate a new signing key for the given algorithm.
    fn generate(alg: &str) -> anyhow::Result<StoredKey> {
        let key_id = Uuid::new_v4().to_string();

        if alg == "MLDSA65" {
            // PQ mode - generate ML-DSA-65 keypair.
            let signing_key = ml_dsa::SigningKey::<ml_dsa::MlDsa65>::generate();
            let verifying_key = signing_key.verifying_key();
            let pk_bytes = verifying_key.encode();
            let pk_b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(pk_bytes);
            Ok(StoredKey {
                key_id,
                alg: "MLDSA65".into(),
                ml_dsa_key: Some(signing_key),
                ml_dsa_pk_b64: Some(pk_b64),
                rsa_encoding_key: None,
                rsa_n_b64: None,
                rsa_e_b64: None,
                rsa_pem_b64: None,
                ec_encoding_key: None,
                ec_pk_b64: None,
                ec_pem_b64: None,
                ec_cert_der_b64: None,
            })
        } else if alg == "ES256" || alg == "ECDH-ES" {
            // FAPI2 posture - P-256 ECDSA (suite-accepted FAPI2-SP-FINAL
            // 5.4-1 family; compact, FIPS-friendly, no hash-PSS footguns).
            // ECDH-ES rows reuse the SAME EC generation: the key is a
            // plain P-256 pair (the alg name is the keystore family =
            // the credential-REQUEST encryption recipients, use=enc).
            use p256::ecdsa::SigningKey as EcSigning;
            use p256::pkcs8::EncodePrivateKey;
            use rand::RngCore;
            let mut seed = [0u8; 32];
            rand::rngs::OsRng.fill_bytes(&mut seed);
            let sk = EcSigning::from_slice(&seed)
                .map_err(|e| anyhow::anyhow!("ES256 keygen: {e}"))?;
            let ver = p256::ecdsa::VerifyingKey::from(&sk);
            let point = ver.to_encoded_point(false);
            let pk_b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(point.as_bytes());
            let pem = sk.to_pkcs8_pem(p256::pkcs8::LineEnding::LF)?;
            let encoding_key = jsonwebtoken::EncodingKey::from_ec_pem(pem.as_str().as_bytes())?;
            // Key-material encoding invariant (auth DESIGN.md secrets
            // posture): the PEM members are STANDARD base64 - the load,
            // persist, and inline-signing paths all use the standard
            // engine (an URL-safe mismatch breaks the OID4VCI signed
            // metadata and OID4VP request-object signers on boot-shaped
            // keysets).
            let pem_b64 =
                base64::engine::general_purpose::STANDARD.encode(pem.as_str().as_bytes());
            let cert_kid = key_id.clone();
            Ok(StoredKey {
                key_id,
                alg: alg.to_string(),
                ml_dsa_key: None,
                ml_dsa_pk_b64: None,
                rsa_encoding_key: None,
                rsa_n_b64: None,
                rsa_e_b64: None,
                rsa_pem_b64: None,
                ec_encoding_key: Some(encoding_key),
                ec_pk_b64: Some(pk_b64),
                ec_pem_b64: Some(pem_b64),
                ec_cert_der_b64: pem_str_to_self_cert_b64(&pem, &cert_kid),
            })
        } else {
            // Classical mode - generate RSA-2048 keypair.
            use rsa::pkcs8::EncodePrivateKey;
            use rsa::traits::PublicKeyParts;
            let mut rng = rand::thread_rng();
            let priv_key = rsa::RsaPrivateKey::new(&mut rng, 2048)?;
            let n = priv_key.n().to_bytes_be();
            let e = priv_key.e().to_bytes_be();
            let n_b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(&n);
            let e_b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(&e);
            let pem = priv_key.to_pkcs8_pem(rsa::pkcs8::LineEnding::LF)?;
            let encoding_key = jsonwebtoken::EncodingKey::from_rsa_pem(pem.as_str().as_bytes())?;
            // Key-material encoding invariant (auth DESIGN.md secrets
            // posture): STANDARD base64, same as the EC branch above.
            let pem_b64 =
                base64::engine::general_purpose::STANDARD.encode(pem.as_str().as_bytes());
            Ok(StoredKey {
                key_id,
                alg: "RS256".into(),
                ml_dsa_key: None,
                ml_dsa_pk_b64: None,
                rsa_encoding_key: Some(encoding_key),
                rsa_n_b64: Some(n_b64),
                rsa_e_b64: Some(e_b64),
                rsa_pem_b64: Some(pem_b64),
                ec_encoding_key: None,
                ec_pk_b64: None,
                ec_pem_b64: None,
                ec_cert_der_b64: None,
            })
        }
    }

    /// Load signing keys from the database, or generate and persist new ones.
    ///
    /// Loads **all** persisted keys (both algorithms) for verification; the
    /// newest row for the active algorithm is used for signing. This ensures
    /// keys survive auth restarts AND that tokens issued before a rotation
    /// or mode switch remain verifiable.
    ///
    /// DBX: `signing_keys` is a platform-global table (no env_id); its RLS
    /// policies admit only the SYSTEM-env context - set it on the same
    /// connection before every statement (the pool is the auth service role,
    /// NOBYPASSRLS; without the context RLS fails closed).
    /// Load or generate.
    /// A fresh read of the persisted key set (decrypt-only; no
    /// generation side effect - the JWKS publisher calls this per request
    /// so a rotation is visible in the served set without a restart).
    pub async fn load_fresh(pool: &sqlx::PgPool) -> anyhow::Result<Self> {
        Self::load_or_generate(pool).await
    }

    /// Load the persisted key set (decrypting with the master key),
    /// generating the active key when the store is empty.
    pub async fn load_or_generate(pool: &sqlx::PgPool) -> anyhow::Result<Self> {
        let active_alg = if is_pq_mode() { "MLDSA65" } else { "RS256" };
        // DBX: signing_keys' RLS policies admit only the SYSTEM-env context.
        // The context is TRANSACTION-LOCAL (`set_config(..., true)`), so the
        // load and any generate+persist run inside ONE explicit transaction
        // on a single connection ( rule 2) -
        // in autocommit mode the context would evaporate between statements
        // and the INSERT would fail closed under the service role.
        let mut tx = pool
            .begin()
            .await
            .map_err(|e| anyhow::anyhow!("begin transaction for signing keys: {e}"))?;
        let _ = sqlx::query("SELECT sentin8_set_tenant_context($1)")
            .bind(sentin8::config::SYSTEM_ENV_ID)
            .execute(&mut *tx)
            .await
            .inspect_err(|e| {
                tracing::error!(error = %e, "auth: failed to set SYSTEM tenant context for signing-key load")
            });
        let rows = sqlx::query(
            r#"SELECT key_id, alg, priv_key, pub_key_b64, rsa_n_b64, rsa_e_b64
               FROM signing_keys
               ORDER BY created_at ASC"#,
        )
        .fetch_all(&mut *tx)
        .await?;

        let mk = require_master_key().map_err(|e| anyhow::anyhow!("{e}"))?;
        let mut all: Vec<StoredKey> = Vec::new();

        for row in rows {
            let key_id: String = row.try_get("key_id")?;
            let alg: String = row.try_get("alg")?;
            let stored: String = row.try_get("priv_key")?;

            // Decrypt the private key. The `priv_key` column stores the
            // `sentin8-crypto` envelope as standard-base64:
            // base64(`"v2:" || nonce || ciphertext+tag`). A wrong or missing
            // master key, or a non-envelope value, is a hard error - auth
            // cannot operate without its signing-key material.
            use base64::Engine as _;
            let priv_bytes: Vec<u8> = sentin8::crypto::open_str(&mk, &stored).map_err(|e| {
                anyhow::anyhow!(
                    "signing key {key_id} decryption failed - wrong or rotated \
                         SENTIN8_AUTH_MASTER_KEY: {e}"
                )
            })?;

            let key = if alg == "MLDSA65" {
                use pkcs8::DecodePrivateKey;
                let signing_key =
                    ml_dsa::SigningKey::<ml_dsa::MlDsa65>::from_pkcs8_der(&priv_bytes)
                        .map_err(|e| anyhow::anyhow!("decode ML-DSA private key {key_id}: {e}"))?;
                let pub_key_b64: Option<String> = row.try_get("pub_key_b64").ok();
                let pk_b64 = pub_key_b64.unwrap_or_else(|| {
                    let pk_bytes = signing_key.verifying_key().encode();
                    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(pk_bytes)
                });
                StoredKey {
                    key_id,
                    alg: "MLDSA65".into(),
                    ml_dsa_key: Some(signing_key),
                    ml_dsa_pk_b64: Some(pk_b64),
                    rsa_encoding_key: None,
                    rsa_n_b64: None,
                    rsa_e_b64: None,
                    rsa_pem_b64: None,
                    ec_encoding_key: None,
                    ec_pk_b64: None,
                    ec_pem_b64: None,
                    ec_cert_der_b64: None,
                }
            } else if alg == "ES256" || alg == "ECDH-ES" {
                // ES256/ECDH-ES rows store the PKCS#8 PEM (sealed) + the raw
                // uncompressed point (pub_key_b64) for the JWK x/y.
                let pem_str = String::from_utf8(priv_bytes)
                    .map_err(|e| anyhow::anyhow!("EC PEM not UTF-8 for {key_id}: {e}"))?;
                let encoding_key = jsonwebtoken::EncodingKey::from_ec_pem(pem_str.as_bytes())
                    .map_err(|e| anyhow::anyhow!("build EC encoding key {key_id}: {e}"))?;
                use p256::elliptic_curve::pkcs8::DecodePrivateKey;
                let secret = p256::SecretKey::from_pkcs8_pem(&pem_str)
                    .map_err(|e| anyhow::anyhow!("decode EC pkcs8 {key_id}: {e}"))?;
                let signing = p256::ecdsa::SigningKey::from(&secret);
                let point = p256::ecdsa::VerifyingKey::from(&signing)
                    .to_encoded_point(false);
                let pk_b64: Option<String> = row.try_get("pub_key_b64").ok();
                let pk_b64 = pk_b64.unwrap_or_else(|| {
                    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(point.as_bytes())
                });
                let self_cert = pem_str_to_self_cert_b64(&pem_str, &key_id);
                StoredKey {
                    key_id,
                    alg: alg.to_string(),
                    ml_dsa_key: None,
                    ml_dsa_pk_b64: None,
                    rsa_encoding_key: None,
                    rsa_n_b64: None,
                    rsa_e_b64: None,
                    rsa_pem_b64: None,
                    ec_encoding_key: Some(encoding_key),
                    ec_pk_b64: Some(pk_b64),
                    ec_pem_b64: Some(
                        base64::engine::general_purpose::STANDARD
                            .encode(pem_str.as_bytes()),
                    ),
                    ec_cert_der_b64: self_cert,
                }
            } else {
                // RS256 rows store the PKCS#8 PEM (sealed with the envelope).
                let pem_str = String::from_utf8(priv_bytes)
                    .map_err(|e| anyhow::anyhow!("RSA PEM not UTF-8 for {key_id}: {e}"))?;
                let encoding_key = jsonwebtoken::EncodingKey::from_rsa_pem(pem_str.as_bytes())
                    .map_err(|e| anyhow::anyhow!("build RSA encoding key {key_id}: {e}"))?;
                let rsa_n_b64: Option<String> = row.try_get("rsa_n_b64").ok();
                let rsa_e_b64: Option<String> = row.try_get("rsa_e_b64").ok();
                StoredKey {
                    key_id,
                    alg: "RS256".into(),
                    ml_dsa_key: None,
                    ml_dsa_pk_b64: None,
                    rsa_encoding_key: Some(encoding_key),
                    rsa_n_b64,
                    rsa_e_b64,
                    rsa_pem_b64: Some(
                        base64::engine::general_purpose::STANDARD
                            .encode(pem_str.as_bytes()),
                    ),
                    ec_encoding_key: None,
                    ec_pk_b64: None,
                    ec_pem_b64: None,
                    ec_cert_der_b64: None,
                }
            };
            all.push(key);
        }

        // Pick the active signing key: newest row for the active algorithm.
        let active = match all
            .iter()
            .rev()
            .find(|k| k.alg == active_alg && k.can_sign())
        {
            Some(k) => k.clone(),
            None => {
                // No persisted key for the active algorithm - generate + persist.
                let key = Self::generate(active_alg)?;
                Self::persist_one(&mut tx, &mk, &key).await?;
                tracing::info!(key_id = %key.key_id, alg = %key.alg, "generated and persisted new signing key");
                key
            }
        };

        // Per-tenant signing (DESIGN §9a.9): BOTH families must have
        // signing material - a tenant may resolve `signing_alg = RS256`
        // while the process default is MLDSA65 (and vice versa). Generate
        // + persist the missing family so the per-tenant lookup at mint
        // time always succeeds.
        for family in ["MLDSA65", "RS256", "ES256", "ECDH-ES"] {
            if !all.iter().any(|k| k.alg == family && k.can_sign()) {
                let key = Self::generate(family)?;
                Self::persist_one(&mut tx, &mk, &key).await?;
                tracing::info!(key_id = %key.key_id, alg = %key.alg, "generated and persisted signing key for per-tenant family");
                all.push(key);
            }
        }

        // Commit the transaction (persisted key rows + the load snapshot).
        tx.commit()
            .await
            .map_err(|e| anyhow::anyhow!("commit signing-key transaction: {e}"))?;

        if all.is_empty() {
            all.push(active.clone());
        }

        Ok(Self { active, all })
    }

    /// Rotate: generate + persist a new key for the active algorithm.
    ///
    /// The JWKS reader serves every persisted key, so tokens signed by the
    /// previous key remain verifiable for their remaining lifetime
    /// (insert-overlap rotation - auth DESIGN §3.13). Runs generate +
    /// persist inside ONE transaction that carries the SYSTEM-env context
    /// (signing_keys RLS admits only the system env; the context is
    /// transaction-local).
    pub async fn rotate(pool: &sqlx::PgPool) -> anyhow::Result<(String, String)> {
        let active_alg = active_signing_alg();
        let mut tx = pool
            .begin()
            .await
            .map_err(|e| anyhow::anyhow!("begin transaction for key rotation: {e}"))?;
        let _ = sqlx::query("SELECT sentin8_set_tenant_context($1)")
            .bind(sentin8::config::SYSTEM_ENV_ID)
            .execute(&mut *tx)
            .await
            .inspect_err(|e| {
                tracing::error!(error = %e, "auth: failed to set SYSTEM tenant context for key rotation")
            });
        let mk = require_master_key().map_err(|e| anyhow::anyhow!("{e}"))?;
        let key = Self::generate(active_alg)?;
        let key_id = key.key_id().to_string();
        let alg = key.alg().to_string();
        Self::persist_one(&mut tx, &mk, &key).await?;
        tx.commit()
            .await
            .map_err(|e| anyhow::anyhow!("commit key rotation transaction: {e}"))?;
        tracing::info!(key_id = %key_id, alg = %alg, "rotated signing key (new key active for signing; previous keys stay published for overlap)");
        Ok((key_id, alg))
    }

    /// Persist one signing key (encrypted at rest).
    ///
    /// DBX: signing_keys' RLS admits only the SYSTEM-env context; the caller
    /// (load_or_generate, rotation) runs this inside the SAME transaction the
    /// context was set in - transaction-local GUCs do not survive statement
    /// boundaries in autocommit mode ( rule 2).
    async fn persist_one(
        tx: &mut sqlx::Transaction<'static, sqlx::Postgres>,
        mk: &sentin8::crypto::MasterKey,
        key: &StoredKey,
    ) -> anyhow::Result<()> {
        let (priv_sealed, pub_b64, rsa_n_b64, rsa_e_b64) = if let Some(sk) = &key.ml_dsa_key {
            use pkcs8::EncodePrivateKey;
            let der = sk
                .to_pkcs8_der()
                .map_err(|e| anyhow::anyhow!("encode ML-DSA private key: {e}"))?;
            let sealed = sentin8::crypto::seal(mk, der.as_bytes())
                .map_err(|e| anyhow::anyhow!("encrypt ML-DSA private key: {e}"))?;
            (sealed, key.ml_dsa_pk_b64.clone(), None, None)
        } else if let Some(pem_b64) = &key.rsa_pem_b64 {
            // Key-material encoding invariant (auth DESIGN.md secrets
            // posture): STANDARD base64, matching generate().
            let pem_bytes = base64::engine::general_purpose::STANDARD
                .decode(pem_b64)
                .map_err(|e| anyhow::anyhow!("decode RS256 PEM for persistence: {e}"))?;
            let sealed = sentin8::crypto::seal(mk, &pem_bytes)
                .map_err(|e| anyhow::anyhow!("encrypt RS256 private key: {e}"))?;
            (sealed, None, key.rsa_n_b64.clone(), key.rsa_e_b64.clone())
        } else if let Some(ec_pem_b64) = &key.ec_pem_b64 {
            // ES256 rows: sealed PKCS#8 PEM private + raw point in pub_key_b64.
            // Key-material encoding invariant (auth DESIGN.md secrets
            // posture): STANDARD base64, matching generate().
            let pem_bytes = base64::engine::general_purpose::STANDARD
                .decode(ec_pem_b64)
                .map_err(|e| anyhow::anyhow!("decode ES256 PEM for persistence: {e}"))?;
            let sealed = sentin8::crypto::seal(mk, &pem_bytes)
                .map_err(|e| anyhow::anyhow!("encrypt ES256 private key: {e}"))?;
            (sealed, key.ec_pk_b64.clone(), None, None)
        } else {
            anyhow::bail!("no signing key material available to persist");
        };

        sqlx::query(
            r#"INSERT INTO signing_keys (key_id, alg, priv_key, pub_key_b64, rsa_n_b64, rsa_e_b64)
               VALUES ($1, $2, $3, $4, $5, $6)"#,
        )
        .bind(&key.key_id)
        .bind(&key.alg)
        .bind(&priv_sealed)
        .bind(&pub_b64)
        .bind(&rsa_n_b64)
        .bind(&rsa_e_b64)
        .execute(&mut **tx)
        .await
        .map_err(|e| anyhow::anyhow!("persist signing key: {e}"))?;
        Ok(())
    }

    /// The active signing key id.
    /// Handle key id.
    pub fn key_id(&self) -> &str {
        &self.active.key_id
    }

    /// The active signing algorithm.
    /// Handle alg.
    pub fn alg(&self) -> &str {
        &self.active.alg
    }

    /// Sign a JWT with the given claims.
    /// Sign it.
    pub fn sign(&self, claims: &AuthClaims) -> Result<String, String> {
        self.sign_value(
            &serde_json::to_value(claims).map_err(|e| format!("serialize claims: {e}"))?,
        )
    }

    /// Sign a JWT from an arbitrary `serde_json::Value` claims payload,
    /// choosing the signing family (DESIGN §9a.9).
    ///
    /// `alg` is the tenant-resolved `signing_alg` (`MLDSA65` | `RS256`).
    /// The newest persisted key of THAT family signs the token - both
    /// families are loaded at boot (verification needs both for rotation
    /// overlap anyway), so the per-tenant choice is a lookup, not a key
    /// generation.
    ///
    /// # Errors
    /// - Unknown family, or no signing material for it (the store was
    ///   tampered with - both families are generated at boot).
    /// Sign a JWT with the requested algorithm family. `none` is a legal
    /// FAMILY for the ID token's registered preference (OIDC Core - the
    /// unsigned-ID-token form): the unsigned JWS is `<header>.<payload>.`
    /// (empty MAC/appendix segment per JWS §5.2 unsecured form).
    pub fn sign_value_alg(
        &self,
        claims: &serde_json::Value,
        alg: &str,
    ) -> Result<String, String> {
        if alg.eq_ignore_ascii_case("none") {
            // JWS "unsecured" form - the alg header names none, no sig.
            let header = serde_json::json!({"alg": "none", "typ": "JWT"});
            let header_b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD
                .encode(serde_json::to_vec(&header).map_err(|e| format!("serialize header: {e}"))?);
            let payload_b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD
                .encode(serde_json::to_vec(claims).map_err(|e| format!("serialize claims: {e}"))?);
            return Ok(format!("{header_b64}.{payload_b64}."));
        }
        // DESIGN §9a.9a: an empty family is NOT a PQ request - it is "no
        // override", resolved through the single helper so the minted
        // family always matches what discovery advertised.
        let alg = resolve_signing_family(alg);
        let key = self
            .signing_key_for(alg)
            .ok_or_else(|| format!("no {alg} signing key available"))?;
        if let Some(sk) = &key.ml_dsa_key {
            // ML-DSA-65 signing (manual JWT construction).
            let header = serde_json::json!({
                "alg": "MLDSA65",
                "typ": "JWT",
                "kid": key.key_id,
            });
            let header_b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD
                .encode(serde_json::to_vec(&header).map_err(|e| format!("serialize header: {e}"))?);
            let payload_b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD
                .encode(serde_json::to_vec(claims).map_err(|e| format!("serialize claims: {e}"))?);
            let signing_input = format!("{header_b64}.{payload_b64}");
            let signature = sk.sign(signing_input.as_bytes());
            let sig_b64 =
                base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(signature.encode());
            Ok(format!("{signing_input}.{sig_b64}"))
        } else if let Some(ek) = &key.ec_encoding_key {
            // ES256 signing (jsonwebtoken crate, P-256).
            let header = jsonwebtoken::Header {
                alg: jsonwebtoken::Algorithm::ES256,
                typ: Some("JWT".to_string()),
                kid: Some(key.key_id.clone()),
                ..Default::default()
            };
            jsonwebtoken::encode(&header, claims, ek).map_err(|e| format!("ES256 sign error: {e}"))
        } else if let Some(ek) = &key.rsa_encoding_key {
            // RS256 signing (jsonwebtoken crate).
            let header = jsonwebtoken::Header {
                alg: jsonwebtoken::Algorithm::RS256,
                typ: Some("JWT".to_string()),
                kid: Some(key.key_id.clone()),
                ..Default::default()
            };
            jsonwebtoken::encode(&header, claims, ek).map_err(|e| format!("RS256 sign error: {e}"))
        } else {
            Err(format!("no usable {alg} signing key"))
        }
    }

    /// Sign a JWT with an explicit JWS `typ` header value (the OID4VCI
    /// issuer's signed metadata JWT carries
    /// `typ: openidvci-issuer-metadata+jwt` - a generic `JWT` typ is
    /// spec-noncompliant there). Same key-selection and signing paths as
    /// [`Self::sign_value_alg`]; the claims payload is an arbitrary JSON
    /// value.
    ///
    /// # Errors
    /// - Unknown family, or no signing material for it.
    /// - Claims serialization / encoding failures.
    /// [`Self::sign_value_typed`] with the signing key's PUBLIC JWK
    /// inlined in the JWS header (`jwk` header parameter - the OID4VCI
    /// signed-metadata contract requires the key discoverable from the
    /// header itself: `jwk` or `x5c`; auth does not mint certs for its
    /// signing keys, so `jwk` is the honest form).
    ///
    /// # Errors
    /// Same as [`Self::sign_value_typed`]; plus no public JWK material
    /// for the selected key.
    /// Sign a STATUS-LIST JWT (draft-ietf-oauth-status-list-jwt):
    /// `typ: status-list+jwt`, the key INLINED as the header `jwk`
    /// member (the OIDF suite verifies via the embedded header JWK),
    /// ES256 preferred, RS256 fallback. Claims ride `iss`/`sub`/`iat`/
    /// `exp`/`status_list`.
    ///
    /// # Errors
    /// - No ES256/RS256 key with PEM material.
    /// - Claims serialization.
    pub fn status_list_jwt(
        &self,
        claims: &serde_json::Value,
        _jwk_hdr: &serde_json::Value,
        x5c_chain: Option<&[String]>,
    ) -> Result<String, String> {
        // HYBRID header (DESIGN 9a.18): BOTH `jwk` AND `x5c` ride the
        // JWS header - the OIDF suite's status-list signature condition
        // (`VerifyStatusListTokenSignatureUsingEmbeddedJwk`) verifies from
        // the EMBEDDED jwk only (it reads neither x5c nor JWKS-by-kid),
        // while the HAIP plan's
        // `ValidateStatusListTokenX5cCertificateChain` requires the x5c
        // chain. RFC 7515 permits coexisting header members.
        //
        // HAIP-X5C-1 (the leaf-matched signer): when the profile chain
        // is present, the SIGNER is the key the chain's leaf certificate
        // binds - resolved by matching the leaf's EC public point
        // against the PERSISTED key set, never the currently-ACTIVE key
        // (an active-key rotation between the seed and the issuance
        // made the token unverifiable against x5c[0] - the same class
        // the credential mint fixed).
        let key = match x5c_chain.filter(|c| !c.is_empty()) {
            Some(chain) => {
                let leaf = chain.first().ok_or("empty x5c chain")?;
                let leaf_point = crate::x5c_leaf::leaf_ec_point_b64(leaf)?;
                self.all
                    .iter()
                    .find(|k| k.ec_pk_b64.as_deref() == Some(leaf_point.as_str()))
                    .ok_or_else(|| {
                        "the issuance profile's leaf certificate does not bind any persisted signing key".to_string()
                    })?
            }
            None => self
                .signing_key_for("ES256")
                .or_else(|| self.signing_key_for("RS256"))
                .ok_or_else(|| {
                    "no ES256/RS256 key for the status-list token".to_string()
                })?,
        };
        let alg = if key.ml_dsa_key.is_none() { "ES256" } else { active_signing_alg() };
        let jwks = JwksResponse::from_keys(self);
        let jwk = jwks
            .keys
            .iter()
            .find(|j| j.kid == key.key_id)
            .ok_or_else(|| format!("no published jwk for kid {}", key.key_id))?;
        let jwk_val =
            serde_json::to_value(jwk).map_err(|e| format!("jwk serialize: {e}"))?;
        let chain: Vec<String> = match x5c_chain {
            Some(c) if !c.is_empty() => c.to_vec(),
            _ => key
                .ec_cert_der_b64
                .as_deref()
                .map(|c| vec![c.to_string()])
                .unwrap_or_default(),
        };
        let b64 = |b: &[u8]| base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(b);
        let payload_b64 = b64(
            &serde_json::to_vec(claims).map_err(|e| format!("claims: {e}"))?,
        );
        let mut header = serde_json::json!({
            "alg": alg,
            "typ": "status-list+jwt",
            "kid": key.key_id,
            "jwk": jwk_val,
        });
        if !chain.is_empty() {
            header["x5c"] = serde_json::json!(chain);
        }
        let header_b64 = b64(
            &serde_json::to_vec(&header).map_err(|e| format!("header: {e}"))?,
        );
        let signing_input = format!("{header_b64}.{payload_b64}");
        match alg {
            "ES256" => {
                use p256::elliptic_curve::pkcs8::DecodePrivateKey;
                let pem = key.ec_private_pem().ok_or("no EC PEM material")?;
                let secret = p256::SecretKey::from_pkcs8_pem(&pem)
                    .map_err(|e| format!("p256 key: {e}"))?;
                let sk = p256::ecdsa::SigningKey::from(&secret);
                use p256::ecdsa::signature::Signer;
                use p256::ecdsa::Signature as P256Sig;
                let sig: P256Sig = sk.sign(signing_input.as_bytes());
                let sig_b64 = b64(&sig.to_bytes());
                Ok(format!("{signing_input}.{sig_b64}"))
            }
            _ => self.sign_value_typed(claims, alg, "status-list+jwt"),
        }
    }

    /// The ISO/IEC 18013-5 12.3.6.3 MSO revocation list CWT: a raw CBOR
    /// COSE_Sign1 (tag 18) whose payload is the CBOR StatusList claims
    /// map (`{2 sub, 3 iat, 4 exp, 6 iat, "status_list" {idx?.., bits,
    /// lst}}`), the protected headers carry 1 alg=-7 / 16 typ (the COAP
    /// Content-Format 62 for statuslist+cwt) / 33 x5chain; the
    /// signature is ES256 over the Sig_structure. The suite's CWT
    /// conditions (AbstractRevocationListCwtCondition) read exactly
    /// this form.
    ///
    /// # Errors
    /// The signer resolution fails (the leaf-unbound chain or no EC key).
    pub fn status_list_cwt(
        &self,
        sub: &str,
        iat: i64,
        exp: i64,
        bits_per_entry: u64,
        lst_bytes: &[u8],
        x5c_chain: Option<&[String]>,
    ) -> Result<Vec<u8>, String> {
        use ciborium::value::Value as V;
        let key = match x5c_chain.filter(|c| !c.is_empty()) {
            Some(chain) => {
                let leaf = chain.first().ok_or("empty x5c chain")?;
                let leaf_point = crate::x5c_leaf::leaf_ec_point_b64(leaf)?;
                self.all
                    .iter()
                    .find(
                        |k| {
                            k.ec_pk_b64.as_deref() == Some(leaf_point.as_str())
                        },
                    )
                    .ok_or_else(|| {
                        "the issuance profile's leaf certificate does not bind any persisted signing key".to_string()
                    })?
            }
            _ => self
                .signing_key_for("ES256")
                .ok_or("no ES256 key for the MSO revocation CWT")?,
        };
        let chain: Vec<String> = match x5c_chain {
            Some(c) if !c.is_empty() => c.to_vec(),
            _ => key
                .ec_cert_der_b64
                .as_deref()
                .map(|c| vec![c.to_string()])
                .unwrap_or_default(),
        };
        if chain.is_empty() {
            return Err("no certificate for the revocation CWT's x5chain".into());
        }
        let der = |b64: &str| -> Vec<u8> {
            base64::engine::general_purpose::STANDARD
                .decode(b64)
                .unwrap_or_default()
        };
        let chain_items: Vec<V> =
            chain.iter().map(|c| V::Bytes(der(c))).collect();
        // Content-Format 62 = application/statuslist+cwt (the CoAP ID the
        // suite's type check reads as the typ alternative) - carried as
        // the STRING media type the same check accepts.
        let protected = V::Map(vec![
            (V::Integer(1.into()), V::Integer((-7i64).into())),
            (V::Integer(16.into()), V::Text("application/statuslist+cwt".into())),
            (
                V::Integer(33.into()),
                V::Array(chain_items),
            ),
        ]);
        // The signature input: Sig_structure ["Signature1", protected,
        // external_aad, payload].
        let protected_bytes: Vec<u8> = {
            let mut b = Vec::new();
            ciborium::into_writer(&protected, &mut b)
                .map_err(|e| format!("protected encode: {e}"))?;
            b
        };
        let claims = V::Map(vec![
            (V::Integer(1.into()), V::Text(sub.to_string())), // iss? CWT label 1 = iss
            (V::Integer(2.into()), V::Text(sub.to_string())), // sub (key 2 REQUIRED)
            (V::Integer(3.into()), V::Integer(iat.into())), // iat
            (V::Integer(4.into()), V::Integer(exp.into())), // exp
            (V::Integer(6.into()), V::Integer(iat.into())), // iat (key 6 REQUIRED)
            // The status_list claim rides the NEGATIVE CWT label -1
            // (CBOR-encoded -1 renders as 65533?? no: the suite reads
            // key 65533 = the CWT's -3? The suite's constant is
            // literally 65533 - carry the claim under that integer key).
            (
                V::Integer(65533i64.into()),
                V::Map(vec![
                    (V::Text("bits".into()), V::Integer(bits_per_entry.into())),
                    (V::Text("lst".into()), V::Bytes(lst_bytes.to_vec())),
                ]),
            ),
        ]);
        let payload_bytes: Vec<u8> = {
            let mut b = Vec::new();
            ciborium::into_writer(&claims, &mut b)
                .map_err(|e| format!("claims encode: {e}"))?;
            b
        };
        let sig_structure = V::Array(vec![
            V::Text("Signature1".into()),
            V::Bytes(protected_bytes.clone()),
            V::Bytes(Vec::new()),
            V::Bytes(payload_bytes.clone()),
        ]);
        let mut sig_input = Vec::new();
        ciborium::into_writer(&sig_structure, &mut sig_input)
            .map_err(|e| format!("sig structure: {e}"))?;
        let pem = key.ec_private_pem().ok_or("no EC PEM material")?;
        use p256::elliptic_curve::pkcs8::DecodePrivateKey;
        let secret = p256::SecretKey::from_pkcs8_pem(&pem)
            .map_err(|e| format!("p256 key: {e}"))?;
        let sk = p256::ecdsa::SigningKey::from(&secret);
        use p256::ecdsa::signature::Signer;
        let sig: p256::ecdsa::Signature = sk.sign(&sig_input);
        // COSE_Sign1: [protected, {}, payload, sig] tagged 18.
        let sign1 = V::Tag(18, Box::new(V::Array(vec![
            V::Bytes(protected_bytes),
            V::Map(vec![]),
            V::Bytes(payload_bytes.clone()),
            V::Bytes(sig.to_bytes().to_vec()),
        ])));
        let mut out = Vec::new();
        ciborium::into_writer(&sign1, &mut out)
            .map_err(|e| format!("cwt encode: {e}"))?;
        Ok(out)
    }

    /// The x5c form of [`Self::sign_value_typed_inlined_jwk`] (HAIP
    /// certificate mode, DESIGN §9a.19): the JWS header carries
    /// `x5c: [<DER cert std-base64>]` of the signing key's
    /// self-issued certificate and NO `jwk` member.
    ///
    /// (HAIP-X5C-1) When the chain comes from the environment's
    /// issuance profile (`chain_override`), the SIGNER is the key the
    /// chain's leaf certificate is BOUND to - resolved by matching the
    /// leaf's EC public point against the persisted key set - NOT
    /// whatever key is currently ACTIVE. The profile's issuance leaf is
    /// minted for ONE JWKS key (the seed reads the live JWKS and binds
    /// it); an active-key rotation between the seed and the issuance
    /// made the credential sign with the new key while x5c[0] carried
    /// the old key's certificate - the JWS signature failed verification
    /// against the embedded cert (the suite's
    /// ValidateSdJwtCredentialX5cCertificateChain). The persisted key
    /// table keeps every rotated key, so the leaf-matched signer always
    /// resolves.
    pub fn sign_value_typed_x5c(
        &self,
        claims: &serde_json::Value,
        alg: &str,
        typ: &str,
        chain_override: Option<&[String]>,
    ) -> Result<String, String> {
        let key = match chain_override {
            Some(c) if !c.is_empty() => {
                let leaf_der_b64 = c
                    .first()
                    .ok_or("empty x5c chain override")?;
                let leaf_point = leaf_ec_point_b64(leaf_der_b64)?;
                self.all
                    .iter()
                    .find(|k| k.ec_pk_b64.as_deref() == Some(leaf_point.as_str()))
                    .ok_or_else(|| {
                        "the issuance profile's leaf certificate does not bind any persisted signing key".to_string()
                    })?
            }
            _ => self
                .signing_key_for(alg)
                .ok_or_else(|| format!("no {alg} signing key available"))?,
        };
        let chain: Vec<String> = match chain_override {
            Some(c) if !c.is_empty() => c.to_vec(),
            _ => key
                .ec_cert_der_b64
                .as_deref()
                .map(|c| vec![c.to_string()])
                .ok_or("no certificate on the signing key")?,
        };
        let cert_b64 = chain[0].as_str();
        let b64 = |b: &[u8]| base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(b);
        let payload_b64 = b64(
            &serde_json::to_vec(claims).map_err(|e| format!("claims: {e}"))?,
        );
        let pem = key.ec_private_pem().ok_or("no EC PEM material")?;
        let sk = {
            use p256::elliptic_curve::pkcs8::DecodePrivateKey;
            let secret = p256::SecretKey::from_pkcs8_pem(&pem)
                .map_err(|e| format!("p256 key: {e}"))?;
            p256::ecdsa::SigningKey::from(&secret)
        };
        let header = serde_json::json!({
            "alg": "ES256",
            "typ": typ,
            "kid": key.key_id,
            "x5c": [cert_b64],
        });
        let header_b64 = b64(
            &serde_json::to_vec(&header).map_err(|e| format!("header: {e}"))?,
        );
        let signing_input = format!("{header_b64}.{payload_b64}");
        use p256::ecdsa::signature::Signer;
        let sig: p256::ecdsa::Signature = sk.sign(signing_input.as_bytes());
        Ok(format!("{signing_input}.{}", b64(&sig.to_bytes())))
    }

    /// [`Self::sign_value_typed`] with the signing key's PUBLIC JWK
    /// inlined in the JWS header (`jwk` header parameter - the OID4VCI
    /// signed-metadata contract requires the key discoverable from the
    /// header itself: `jwk` or `x5c`; auth does not mint certs for its
    /// signing keys, so `jwk` is the honest form).
    ///
    /// # Errors
    /// Same as [`Self::sign_value_typed`]; plus no public JWK material
    /// for the selected key.
    pub fn sign_value_typed_inlined_jwk(
        &self,
        claims: &serde_json::Value,
        alg: &str,
        typ: &str,
    ) -> Result<String, String> {
        // ML-DSA headers cannot carry the standard `jwk` member (its
        // kty is not in the JWK registry section the suite validates) -
        // fall through to the plain typed signer.
        let key = self
            .signing_key_for(alg)
            .ok_or_else(|| format!("no {alg} signing key available"))?;
        if key.ml_dsa_key.is_some() {
            return self.sign_value_typed(claims, alg, typ);
        }
        // Resolve the public JWK from the published set (same kid) so the
        // inline form is EXACTLY the advertised key.
        let jwks = JwksResponse::from_keys(self);
        let jwk = jwks
            .keys
            .iter()
            .find(|j| j.kid == key.key_id)
            .ok_or_else(|| format!("no published jwk for kid {}", key.key_id))?;
        let jwk_hdr =
            serde_json::to_value(jwk).map_err(|e| format!("jwk serialize: {e}"))?;

        let b64 = |b: &[u8]| base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(b);
        let payload_b64 = b64(
            &serde_json::to_vec(claims).map_err(|e| format!("serialize claims: {e}"))?,
        );

        if let Some(pem) = &key.ec_pem_b64 {
            // ES256 (P-256): manual JWS with the jwk member; the
            // signature is the FIXED-WIDTH r||s 64-byte form (JWS §3.4).
            // The stored EC material is a PKCS#8 PEM; parse it through the
            // pkcs8 path (from_slice expects raw SEC1 scalar bytes and
            // rejects PKCS#8 DER).
            use p256::elliptic_curve::pkcs8::DecodePrivateKey;
            let sk = {
                let pem_text = String::from_utf8(
                    base64::engine::general_purpose::STANDARD
                        .decode(pem)
                        .map_err(|e| format!("pem decode: {e}"))?,
                )
                .map_err(|e| format!("pem utf8: {e}"))?;
                let secret = p256::SecretKey::from_pkcs8_pem(&pem_text)
                    .map_err(|e| format!("p256 key: {e}"))?;
                p256::ecdsa::SigningKey::from(&secret)
            };
            let header = serde_json::json!({
                "alg": "ES256",
                "typ": typ,
                "kid": key.key_id,
                "jwk": jwk_hdr,
            });
            let header_b64 = b64(
                &serde_json::to_vec(&header).map_err(|e| format!("header: {e}"))?,
            );
            let signing_input = format!("{header_b64}.{payload_b64}");
            use p256::ecdsa::signature::Signer;
            let sig: p256::ecdsa::Signature = sk.sign(signing_input.as_bytes());
            Ok(format!("{signing_input}.{}", b64(&sig.to_bytes())))
        } else if let Some(pem) = &key.rsa_pem_b64 {
            // RS256: manual JWS - the jsonwebtoken Header serializes the
            // jwk member fine but its builder cannot add it, so sign the
            // signing-input with the PKCS#8 material via rsa+sha2.
            let header = serde_json::json!({
                "alg": "RS256",
                "typ": typ,
                "kid": key.key_id,
                "jwk": jwk_hdr,
            });
            let header_b64 = b64(
                &serde_json::to_vec(&header).map_err(|e| format!("header: {e}"))?,
            );
            let signing_input = format!("{header_b64}.{payload_b64}");
            // Sign the signing-input (our own header, jwk member inside)
            // directly with the rsa crate - PKCS#1 v1.5 SHA-256. The
            // stored material is PKCS#8 PEM TEXT (standard-base64'd on
            // the key row) - parse through the PEM path, not the DER one.
            use rsa::pkcs8::DecodePrivateKey;
            let pem_text = String::from_utf8(
                base64::engine::general_purpose::STANDARD
                    .decode(pem)
                    .map_err(|e| format!("pem decode: {e}"))?,
            )
            .map_err(|e| format!("pem utf8: {e}"))?;
            let priv_key = rsa::RsaPrivateKey::from_pkcs8_pem(&pem_text)
                .map_err(|e| format!("rsa key parse: {e}"))?;
            use rsa::signature::{RandomizedSigner, SignatureEncoding};
            let signer = rsa::pkcs1v15::SigningKey::<sha2::Sha256>::new(priv_key);
            let mut rng = rand::rngs::OsRng;
            let sig = signer
                .sign_with_rng(&mut rng, signing_input.as_bytes())
                .to_vec();
            Ok(format!("{signing_input}.{}", b64(&sig)))
        } else {
            Err(format!("no usable {alg} key for jwk-inlined signing"))
        }
    }

    /// Sign a JWT with an explicit JWS `typ` header value (the OID4VCI
    /// issuer's signed metadata JWT carries
    /// `typ: openidvci-issuer-metadata+jwt` - a generic `JWT` typ is
    /// spec-noncompliant there). Same key-selection and signing paths as
    /// [`Self::sign_value_alg`]; the claims payload is an arbitrary JSON
    /// value.
    ///
    /// # Errors
    /// - Unknown family, or no signing material for it.
    /// - Claims serialization / encoding failures.
    pub fn sign_value_typed(
        &self,
        claims: &serde_json::Value,
        alg: &str,
        typ: &str,
    ) -> Result<String, String> {
        if alg.eq_ignore_ascii_case("none") {
            let header = serde_json::json!({"alg": "none", "typ": typ});
            let header_b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD
                .encode(serde_json::to_vec(&header).map_err(|e| format!("serialize header: {e}"))?);
            let payload_b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD
                .encode(serde_json::to_vec(claims).map_err(|e| format!("serialize claims: {e}"))?);
            return Ok(format!("{header_b64}.{payload_b64}."));
        }
        let key = self
            .signing_key_for(alg)
            .ok_or_else(|| format!("no {alg} signing key available"))?;
        if let Some(sk) = &key.ml_dsa_key {
            // ML-DSA-65 is not in the JWS registry's string names for the
            // VCI metadata validator's ALG allowlist - but the header
            // still records the real family.
            let header = serde_json::json!({
                "alg": "MLDSA65",
                "typ": typ,
                "kid": key.key_id,
            });
            let header_b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD
                .encode(serde_json::to_vec(&header).map_err(|e| format!("serialize header: {e}"))?);
            let payload_b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD
                .encode(serde_json::to_vec(claims).map_err(|e| format!("serialize claims: {e}"))?);
            let signing_input = format!("{header_b64}.{payload_b64}");
            let signature = sk.sign(signing_input.as_bytes());
            let sig_b64 =
                base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(signature.encode());
            Ok(format!("{signing_input}.{sig_b64}"))
        } else if let Some(ek) = &key.ec_encoding_key {
            let header = jsonwebtoken::Header {
                alg: jsonwebtoken::Algorithm::ES256,
                typ: Some(typ.to_string()),
                kid: Some(key.key_id.clone()),
                ..Default::default()
            };
            jsonwebtoken::encode(&header, claims, ek).map_err(|e| format!("ES256 sign error: {e}"))
        } else if let Some(ek) = &key.rsa_encoding_key {
            let header = jsonwebtoken::Header {
                alg: jsonwebtoken::Algorithm::RS256,
                typ: Some(typ.to_string()),
                kid: Some(key.key_id.clone()),
                ..Default::default()
            };
            jsonwebtoken::encode(&header, claims, ek).map_err(|e| format!("RS256 sign error: {e}"))
        } else {
            Err(format!("no usable {alg} signing key"))
        }
    }

    /// The newest persisted signing key for the requested family
    /// (DESIGN §9a.9). Both families are loaded at boot; this selects
    /// which one signs.
    fn signing_key_for(&self, alg: &str) -> Option<&StoredKey> {
        match alg {
            "RS256" => self
                .all
                .iter()
                .rev()
                .find(|k| k.alg == "RS256" && k.can_sign()),
            "ES256" => self
                .all
                .iter()
                .rev()
                .find(|k| k.alg == "ES256" && k.can_sign()),
            // Only the EXPLICIT PQ family maps here. An empty string is
            // resolved to the mode-derived family by `sign_value_alg`
            // before it reaches this lookup, so `""` must never silently
            // select a PQ key (DESIGN §9a.9a).
            "MLDSA65" => self
                .all
                .iter()
                .rev()
                .find(|k| k.alg == "MLDSA65" && k.can_sign()),
            _ => None,
        }
    }

    /// Sign a JWT from an arbitrary `serde_json::Value` claims payload.
    /// Sign value.
    pub fn sign_value(&self, claims: &serde_json::Value) -> Result<String, String> {
        if let Some(sk) = &self.active.ml_dsa_key {
            // ML-DSA-65 signing (manual JWT construction).
            let header = serde_json::json!({
                "alg": "MLDSA65",
                "typ": "JWT",
                "kid": self.active.key_id,
            });
            let header_b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD
                .encode(serde_json::to_vec(&header).map_err(|e| format!("serialize header: {e}"))?);
            let payload_b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD
                .encode(serde_json::to_vec(claims).map_err(|e| format!("serialize claims: {e}"))?);
            let signing_input = format!("{header_b64}.{payload_b64}");
            let signature = sk.sign(signing_input.as_bytes());
            let sig_b64 =
                base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(signature.encode());
            Ok(format!("{signing_input}.{sig_b64}"))
        } else if let Some(ek) = &self.active.rsa_encoding_key {
            // RS256 signing (jsonwebtoken crate).
            let header = jsonwebtoken::Header {
                alg: jsonwebtoken::Algorithm::RS256,
                typ: Some("JWT".to_string()),
                kid: Some(self.active.key_id.clone()),
                ..Default::default()
            };
            jsonwebtoken::encode(&header, claims, ek).map_err(|e| format!("RS256 sign error: {e}"))
        } else {
            Err("no signing key available".to_string())
        }
    }

    /// Verify a JWT signature and decode the claims.
    ///
    /// Accepts ML-DSA-65, RS256, and ES256 tokens, resolved by `kid` across
    /// all persisted keys. The algorithm allow-list is
    /// explicit - `"none"`, HS256, and algorithm-confusion variants are
    /// rejected.
    /// Verify it.
    pub fn verify(&self, token: &str) -> Result<AuthClaims, String> {
        let claims = self.verify_raw(token)?;
        serde_json::from_value(claims).map_err(|e| format!("deserialize claims: {e}"))
    }

    /// Verify a JWT signature and return raw JSON claims.
    /// Verify raw.
    pub fn verify_raw(&self, token: &str) -> Result<serde_json::Value, String> {
        // Decode header to detect algorithm + kid.
        let header = sentin8::auth::jwt::decode_header(token)?;
        let alg = header.get("alg").and_then(|v| v.as_str()).unwrap_or("");
        let kid = header.get("kid").and_then(|v| v.as_str());
        let signing_input = sentin8::auth::jwt::signing_input(token)?;
        let sig_bytes = sentin8::auth::jwt::decode_signature(token)?;

        match alg {
            "MLDSA65" => {
                let key = self
                    .find_key("MLDSA65", kid)
                    .ok_or_else(|| "no ML-DSA key available for this token".to_string())?;
                let sk = key.ml_dsa_key.as_ref().ok_or("key is not an ML-DSA key")?;
                let signature = <ml_dsa::Signature<ml_dsa::MlDsa65> as std::convert::TryFrom<
                    &[u8],
                >>::try_from(&sig_bytes)
                .map_err(|e| format!("decode ML-DSA signature: {e}"))?;
                sk.verifying_key()
                    .verify(signing_input.as_bytes(), &signature)
                    .map_err(|e| format!("ML-DSA signature verification failed: {e}"))?;
                sentin8::auth::jwt::decode_payload(token)
            }
            "RS256" => {
                let key = self.find_key("RS256", kid).ok_or_else(|| {
                    "no RSA key available for this token (PQ mode without a persisted RSA key)"
                        .to_string()
                })?;
                let n_b64 = key.rsa_n_b64.as_ref().ok_or("RSA key missing modulus")?;
                let e_b64 = key.rsa_e_b64.as_ref().ok_or("RSA key missing exponent")?;
                let decoding_key = jsonwebtoken::DecodingKey::from_rsa_components(n_b64, e_b64)
                    .map_err(|e| format!("build RSA decoding key: {e}"))?;
                let mut validation = jsonwebtoken::Validation::new(jsonwebtoken::Algorithm::RS256);
                validation.validate_aud = false;
                validation.validate_exp = false; // callers check exp explicitly
                validation.required_spec_claims.clear();
                let data =
                    jsonwebtoken::decode::<serde_json::Value>(token, &decoding_key, &validation)
                        .map_err(|e| format!("RS256 verification failed: {e}"))?;
                Ok(data.claims)
            }
            "ES256" => {
                // ES256 verify-only path (conformance-suite client keys sign
                // DPoP/private_key_jwt proofs with ES256). Auth does not issue
                // ES256 tokens itself; this branch verifies client-assertion
                // JWTs and DPoP proofs that carry an embedded JWK.
                use p256::ecdsa::signature::Verifier;
                use p256::ecdsa::{Signature, VerifyingKey};

                let x = header
                    .get("jwk")
                    .and_then(|j| j.get("x"))
                    .and_then(|v| v.as_str());
                let y = header
                    .get("jwk")
                    .and_then(|j| j.get("y"))
                    .and_then(|v| v.as_str());
                // Token minted HERE (stored ES256 key, no embedded jwk) or
                // a proof/token with an embedded JWK. Try the stored family
                // key FIRST (kid-routed - the same path RS256 takes); when
                // no stored key matches, accept the EMBEDDED jwk (client
                // assertion / DPoP proof keys).
                let stored = self
                    .find_key("ES256", kid)
                    .and_then(|key| key.ec_pk_b64.clone())
                    .map(|pk_b64| {
                        let raw = base64::engine::general_purpose::URL_SAFE_NO_PAD
                            .decode(&pk_b64)
                            .ok()?;
                        if raw.len() == 65 && raw[0] == 0x04 {
                            Some((
                                base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(&raw[1..33]),
                                base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(&raw[33..65]),
                            ))
                        } else {
                            None
                        }
                    })
                    .unwrap_or(None);
                let (x, y) = match (x, y) {
                    (Some(x), Some(y)) => (x.to_string(), y.to_string()),
                    _ => match stored {
                        Some((kx, ky)) => (kx, ky),
                        None => {
                            return Err(
                                "ES256 verification requires an embedded jwk (Auth does not issue ES256 tokens)".to_string(),
                            )
                        }
                    },
                };
                let x_bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
                    .decode(x)
                    .map_err(|e| format!("decode ES256 x: {e}"))?;
                let y_bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
                    .decode(y)
                    .map_err(|e| format!("decode ES256 y: {e}"))?;
                let mut sec_bytes = Vec::with_capacity(1 + x_bytes.len() + y_bytes.len());
                sec_bytes.push(0x04);
                sec_bytes.extend_from_slice(&x_bytes);
                sec_bytes.extend_from_slice(&y_bytes);
                let vk = VerifyingKey::from_sec1_bytes(&sec_bytes)
                    .map_err(|e| format!("build ES256 verifying key: {e}"))?;
                let sig = Signature::from_slice(&sig_bytes)
                    .map_err(|e| format!("decode ES256 signature: {e}"))?;
                vk.verify(signing_input.as_bytes(), &sig)
                    .map_err(|e| format!("ES256 verification failed: {e}"))?;
                sentin8::auth::jwt::decode_payload(token)
            }
            _ => Err(format!("unsupported JWT algorithm: {alg}")),
        }
    }

    /// Find a verification key by algorithm (+ optional kid).
    fn find_key(&self, alg: &str, kid: Option<&str>) -> Option<&StoredKey> {
        match kid {
            Some(k) => self
                .all
                .iter()
                .find(|key| key.alg == alg && key.key_id == k),
            None => self.all.iter().rev().find(|key| key.alg == alg),
        }
    }

    /// Verify an arbitrary client-assertion/DPoP/JAR JWT against an **explicit
    /// JWK** (not our own keys). Supports ES256 and RS256.
    /// Verify a **raw** (non-JWS) payload + signature pair against a client
    /// JWK (. - RFC 9421 HTTP signatures). Unlike
    /// `verify_with_jwk`, the payload is the bare signature-base string,
    /// not a compact JWS - used by the http-signatures module where the
    /// signed artifact is the canonicalized header list, not a JWT.
    /// Verify raw with jwk.
    pub fn verify_raw_with_jwk(
        jwk: &serde_json::Value,
        payload: &[u8],
        sig: &[u8],
    ) -> Result<(), String> {
        let kty = jwk.get("kty").and_then(|v| v.as_str()).unwrap_or("");
        let alg = jwk.get("alg").and_then(|v| v.as_str()).unwrap_or("");
        let crv = jwk.get("crv").and_then(|v| v.as_str()).unwrap_or("");
        match (kty, alg) {
            ("EC", "ES256") => {
                use p256::ecdsa::signature::Verifier;
                use p256::ecdsa::{Signature, VerifyingKey};
                let x = jwk
                    .get("x")
                    .and_then(|v| v.as_str())
                    .ok_or("EC JWK missing x")?;
                let y = jwk
                    .get("y")
                    .and_then(|v| v.as_str())
                    .ok_or("EC JWK missing y")?;
                let x_bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
                    .decode(x)
                    .map_err(|e| format!("decode x: {e}"))?;
                let y_bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
                    .decode(y)
                    .map_err(|e| format!("decode y: {e}"))?;
                let mut sec = vec![0x04u8];
                sec.extend_from_slice(&x_bytes);
                sec.extend_from_slice(&y_bytes);
                let vk = VerifyingKey::from_sec1_bytes(&sec)
                    .map_err(|e| format!("build EC verifying key: {e}"))?;
                let sig = Signature::from_slice(sig)
                    .map_err(|e| format!("decode ES256 signature: {e}"))?;
                vk.verify(payload, &sig)
                    .map_err(|e| format!("ES256 verification failed: {e}"))?;
                Ok(())
            }
            ("EC", _) if crv == "P-256" => {
                // alg absent on the JWK - default ES256 for P-256 keys.
                let jwk = {
                    let mut m = jwk.clone();
                    if m.get("alg").is_none() {
                        m["alg"] = serde_json::json!("ES256");
                    }
                    m
                };
                Self::verify_raw_with_jwk(&jwk, payload, sig)
            }
            ("RSA", "PS256") => {
                // RFC 7518 3.5 - RSASSA-PSS: the raw form verifies the
                // signature-base artifact (RFC 9421 canonicalized header
                // list) against an RSA JWK's PS256 parameters.
                use rsa::pss::VerifyingKey;
                use rsa::signature::Verifier;
                let n = jwk
                    .get("n")
                    .and_then(|v| v.as_str())
                    .ok_or("RSA JWK missing n")?;
                let e = jwk
                    .get("e")
                    .and_then(|v| v.as_str())
                    .ok_or("RSA JWK missing e")?;
                let n_bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
                    .decode(n)
                    .map_err(|e| format!("decode n: {e}"))?;
                let e_bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
                    .decode(e)
                    .map_err(|e| format!("decode e: {e}"))?;
                let n = rsa::BigUint::from_bytes_be(&n_bytes);
                let e = rsa::BigUint::from_bytes_be(&e_bytes);
                let vk = VerifyingKey::<sha2::Sha256>::new(
                    rsa::RsaPublicKey::new(n, e).map_err(|e| format!("build RSA key: {e}"))?,
                );
                let sig = rsa::pss::Signature::try_from(sig)
                    .map_err(|e| format!("decode PS256 signature: {e}"))?;
                vk.verify(payload, &sig)
                    .map_err(|e| format!("PS256 verification failed: {e}"))?;
                Ok(())
            }
            _ => Err(format!(
                "unsupported JWK type/alg for raw verification: {kty}/{alg}"
            )),
        }
    }


    /// Verify with jwk.
    pub fn verify_with_jwk(
        jwk: &serde_json::Value,
        token: &str,
    ) -> Result<serde_json::Value, String> {
        let kty = jwk.get("kty").and_then(|v| v.as_str()).unwrap_or("");
        let header = sentin8::auth::jwt::decode_header(token)?;
        let alg = header.get("alg").and_then(|v| v.as_str()).unwrap_or("");
        let signing_input = sentin8::auth::jwt::signing_input(token)?;
        let sig_bytes = sentin8::auth::jwt::decode_signature(token)?;

        match (kty, alg) {
            ("EC", "ES256") => {
                use p256::ecdsa::signature::Verifier;
                use p256::ecdsa::{Signature, VerifyingKey};
                let x = jwk
                    .get("x")
                    .and_then(|v| v.as_str())
                    .ok_or("EC JWK missing x")?;
                let y = jwk
                    .get("y")
                    .and_then(|v| v.as_str())
                    .ok_or("EC JWK missing y")?;
                let x_bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
                    .decode(x)
                    .map_err(|e| format!("decode x: {e}"))?;
                let y_bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
                    .decode(y)
                    .map_err(|e| format!("decode y: {e}"))?;
                let mut sec = vec![0x04u8];
                sec.extend_from_slice(&x_bytes);
                sec.extend_from_slice(&y_bytes);
                let vk = VerifyingKey::from_sec1_bytes(&sec)
                    .map_err(|e| format!("build EC verifying key: {e}"))?;
                let sig = Signature::from_slice(&sig_bytes)
                    .map_err(|e| format!("decode ES256 signature: {e}"))?;
                vk.verify(signing_input.as_bytes(), &sig)
                    .map_err(|e| format!("ES256 verification failed: {e}"))?;
                sentin8::auth::jwt::decode_payload(token)
            }
            ("RSA", "PS256") => {
                // RFC 7518 §3.5 - RSASSA-PSS (the FAPI-mandated RSA form):
                // verify the JWT signing input against the client's RSA
                // JWK with the `rsa` crate's PSS verifier directly (salt =
                // SHA-256 digest size). jsonwebtoken 9's PS256 path with
                // `DecodingKey::from_rsa_components` rejects externally
                // minted PSS signatures (wire-probed 2026-10-25: the
                // identical in-process rsa::pss round trip passes while
                // every foreign signer is rejected as InvalidSignature),
                // so the JWT arm reuses the SAME primitive the RFC 9421
                // raw arm (§9a.10 honesty: every advertised alg is
                // verifiable).
                let n = jwk
                    .get("n")
                    .and_then(|v| v.as_str())
                    .ok_or("RSA JWK missing n")?;
                let e = jwk
                    .get("e")
                    .and_then(|v| v.as_str())
                    .ok_or("RSA JWK missing e")?;
                let n_bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
                    .decode(n)
                    .map_err(|er| format!("decode n: {er}"))?;
                let e_bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
                    .decode(e)
                    .map_err(|er| format!("decode e: {er}"))?;
                let n = rsa::BigUint::from_bytes_be(&n_bytes);
                let e = rsa::BigUint::from_bytes_be(&e_bytes);
                let vk = rsa::pss::VerifyingKey::<sha2::Sha256>::new(
                    rsa::RsaPublicKey::new(n, e)
                        .map_err(|er| format!("build RSA key: {er}"))?,
                );
                let sig = rsa::pss::Signature::try_from(sig_bytes.as_slice())
                    .map_err(|er| format!("decode PS256 signature: {er}"))?;
                {
                    use rsa::signature::Verifier;
                    vk.verify(signing_input.as_bytes(), &sig)
                        .map_err(|er| format!("PS256 verification failed: {er}"))?;
                }
                sentin8::auth::jwt::decode_payload(token)
            }
            ("RSA", "RS256") => {
                let n = jwk
                    .get("n")
                    .and_then(|v| v.as_str())
                    .ok_or("RSA JWK missing n")?;
                let e = jwk
                    .get("e")
                    .and_then(|v| v.as_str())
                    .ok_or("RSA JWK missing e")?;
                let decoding_key = jsonwebtoken::DecodingKey::from_rsa_components(n, e)
                    .map_err(|e| format!("build RSA decoding key: {e}"))?;
                let mut validation = jsonwebtoken::Validation::new(jsonwebtoken::Algorithm::RS256);
                validation.validate_aud = false;
                validation.validate_exp = false;
                validation.required_spec_claims.clear();
                let data =
                    jsonwebtoken::decode::<serde_json::Value>(token, &decoding_key, &validation)
                        .map_err(|e| format!("RS256 verification failed: {e}"))?;
                Ok(data.claims)
            }
            _ => Err(format!(
                "unsupported JWK/alg combination: kty={kty} alg={alg}"
            )),
        }
    }
}

/// JWKS response document.
#[derive(Serialize, utoipa::ToSchema)]
/// Response payload for JWKS.
pub struct JwksResponse {
    /// The keys.
    pub keys: Vec<Jwk>,
}

/// A single JSON Web Key.
///
/// In PQ mode: `kty: "MLWE"`, `alg: "MLDSA65"`, `x` = base64url public key.
/// In classical mode: `kty: "RSA"`, `alg: "RS256"`, `n`/`e` = RSA components.
#[derive(Serialize, utoipa::ToSchema)]
/// The jwk type.
pub struct Jwk {
    /// The kty.
    pub kty: String,
    /// The kid.
    pub kid: String,
    #[serde(rename = "use")]
    /// The use field.
    pub use_field: String,
    /// The alg.
    pub alg: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    /// The x.
    pub x: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    /// The y (EC keys - P-256 point second coordinate).
    pub y: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    /// The n.
    pub n: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    /// The e.
    pub e: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    /// The crv.
    pub crv: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    /// The x5c certificate chain (std-base64 DER entries) - present on
    /// the ES256 key when its self-issued certificate exists (HAIP
    /// certificate mode).
    pub x5c: Option<Vec<String>>,
}

impl SigningKeys {
    /// The credential-REQUEST encryption recipient metadata (DESIGN
    /// §9a.19 addendum, OID4VCI §12.2.4): the EC P-256 (ES256 family)
    /// JWK set wallets encrypt credential REQUESTS to. Uses the ES256
    /// keys' public JWKs (the same keys that already publish in the
    /// JWKS endpoint; ECDH-ES key agreement works against the public
    /// point).
    pub fn credential_request_encryption_jwks(&self) -> serde_json::Value {
        let doc = JwksResponse::from_keys_family(self, "ECDH-ES");
        serde_json::to_value(&doc).unwrap_or(serde_json::json!({"keys": []}))
    }

    /// HAIP x5c chain (DESIGN §9a.19): the self-issued DER certificate
    /// of the ES256 signing key (std-base64), present only when the cert
    /// exists. The OIDF rig pins this exact cert as the credential/status
    /// -list trust anchor (one-cert self-issued chain - the HAIP x5c
    /// validator accepts a chain whose anchor matches the pinned cert).
    pub fn es256_cert_chain_b64(&self) -> Option<String> {
        self.all
            .iter()
            .filter(|k| k.alg == "ES256" && k.ec_cert_der_b64.is_some())
            .last()
            .and_then(|k| k.ec_cert_der_b64.clone())
    }

    /// Every persisted ES256 private PEM (the mdoc DS resolution - the
    /// x5c leaf-matched key search, DESIGN §9a.29 / HAIP-X5C-1).
    pub fn es256_pems(&self) -> Vec<String> {
        self.all
            .iter()
            .filter(|k| k.alg == "ES256")
            .filter_map(|k| k.ec_private_pem())
            .collect()
    }

    /// The EC private PEM of the given `kid` (or the newest
    /// request-encryption key) for the credential-request JWE
    /// decryption - the ECDH-ES keystore family, ES256 fallback for
    /// environments seeded before the family existed.
    pub fn es256_private_pem(&self, kid: Option<&str>) -> Option<String> {
        let key = match kid {
            Some(k) => self
                .all
                .iter()
                .find(|key| key.key_id() == k && (key.alg() == "ECDH-ES" || key.alg() == "ES256")),
            None => self
                .all
                .iter()
                .filter(|key| key.alg() == "ECDH-ES")
                .last()
                .or_else(|| {
                    self.all
                        .iter()
                        .filter(|key| key.alg() == "ES256")
                        .last()
                }),
        }?;
        key.ec_private_pem()
    }
}

impl JwksResponse {
    /// Publish **all** persisted keys (kid-indexed) so clients can verify
    /// tokens across rotations and mode switches.
    /// Handle from keys.
    pub fn from_keys(keys: &SigningKeys) -> Self {
        let mut jwks: Vec<Jwk> = keys.all.iter().map(|k| k.to_jwk()).collect();
        // Deduplicate by kid (the active key may appear twice in `all`).
        let mut seen = std::collections::HashSet::new();
        jwks.retain(|j| seen.insert(j.kid.clone()));
        Self { keys: jwks }
    }

    /// Publish only the persisted keys of ONE signing family
    /// (tenant-plane filtered JWKS - DESIGN §9a.11). Verification stays
    /// family-agnostic via kid routing; a tenant's JWKS carries exactly
    /// the family its `signing_alg` resolves to, so a classical-only
    /// verifier never receives an unparseable PQ key (and vice versa).
    /// Handle from keys family.
    pub fn from_keys_family(keys: &SigningKeys, alg: &str) -> Self {
        let mut jwks: Vec<Jwk> = keys
            .all
            .iter()
            .filter(|k| k.alg == alg)
            .map(|k| k.to_jwk())
            .collect();
        let mut seen = std::collections::HashSet::new();
        jwks.retain(|j| seen.insert(j.kid.clone()));
        Self { keys: jwks }
    }
}

// ── Tests ─────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn leaf_ec_point_b64_spki_bit_string_marker() {
        // HAIP-X5C-1 regression: the leaf's EC point rides the SPKI
        // BIT STRING (03 42 00 <04||x||y>) - the scanner must key on
        // the BIT STRING tag 0x03, not 0x04 (the OCTET STRING form is
        // accepted as a fallback). A real P-256 self-signed cert round
        // trips.
        use rcgen::generate_simple_self_signed;
        let key_pair = generate_simple_self_signed(vec!["leaf-test".to_string()]).unwrap();
        let der = key_pair.cert.der();
        let der_b64 = base64::engine::general_purpose::STANDARD.encode(der);
        // The cert's public point must equal the signer's (the key
        // pair publishes the PKCS#8 DER form).
        let pkcs8 = key_pair.key_pair.serialize_der();
        let secret = p256::SecretKey::from_slice(&pkcs8[26..]).or_else(|_| {
            // PKCS#8 wrapper - decode via the pkcs8 trait.
            use p256::elliptic_curve::pkcs8::DecodePrivateKey;
            p256::SecretKey::from_pkcs8_der(&pkcs8)
        });
        // Fallback: extract the raw point from the cert DER (03 42 00 marker).
        let point_b64 = leaf_ec_point_b64(&der_b64).unwrap();
        let raw = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(&point_b64)
            .unwrap();
        let vk = p256::ecdsa::VerifyingKey::from_sec1_bytes(&raw).unwrap();
        let _ = secret.map(|s| {
            let sk = p256::ecdsa::SigningKey::from(&s);
            assert_eq!(sk.verifying_key(), &vk);
            sk
        });
        // The extraction found a well-formed point (04 || 32 || 32).
        assert_eq!(raw.len(), 65);
        assert_eq!(raw[0], 0x04);
    }

    fn mk_claims() -> serde_json::Value {
        serde_json::json!({
            "sub": "user-123",
            "iss": "https://auth.test.local.sentin8.dev",
            "jti": "jti-1",
            "iat": 1700000000i64,
            "exp": 4_102_444_800i64,
            "token_tp": "access",
            "scope": "openid",
            "env_id": "00000000-0000-0000-0000-000000000002",
        })
    }

    fn make_pq_keyset() -> SigningKeys {
        let active = SigningKeys::generate("MLDSA65").unwrap();
        SigningKeys {
            active: active.clone(),
            all: vec![active],
        }
    }

    fn make_rsa_keyset() -> SigningKeys {
        let active = SigningKeys::generate("RS256").unwrap();
        SigningKeys {
            active: active.clone(),
            all: vec![active],
        }
    }

    #[test]
    fn ml_dsa_sign_verify_round_trip() {
        let keys = make_pq_keyset();
        let token = keys.sign_value(&mk_claims()).unwrap();
        let claims = keys.verify_raw(&token).unwrap();
        assert_eq!(claims["sub"], "user-123");
    }

    #[test]
    fn rsa_sign_verify_round_trip() {
        let keys = make_rsa_keyset();
        let token = keys.sign_value(&mk_claims()).unwrap();
        let claims = keys.verify_raw(&token).unwrap();
        assert_eq!(claims["sub"], "user-123");
    }

    // DESIGN §9a.9 - per-tenant signing family selection.
    #[test]
    fn sign_value_alg_picks_the_requested_family() {
        // A keyset carrying BOTH families (the production boot shape
        // since load_or_generate provisions both).
        let pq = SigningKeys::generate("MLDSA65").unwrap();
        let rsa = SigningKeys::generate("RS256").unwrap();
        let keys = SigningKeys {
            active: pq.clone(),
            all: vec![pq, rsa],
        };

        // RS256 request → RS256 token (jsonwebtoken header).
        let token = keys.sign_value_alg(&mk_claims(), "RS256").unwrap();
        let header_b64 = token.split('.').next().unwrap();
        let header: serde_json::Value = serde_json::from_slice(
            &base64::engine::general_purpose::URL_SAFE_NO_PAD
                .decode(header_b64)
                .unwrap(),
        )
        .unwrap();
        assert_eq!(header["alg"], "RS256");
        // And it verifies (kid-routed across the set).
        let claims = keys.verify_raw(&token).unwrap();
        assert_eq!(claims["sub"], "user-123");

        // MLDSA65 request → MLDSA65 token.
        let token = keys.sign_value_alg(&mk_claims(), "MLDSA65").unwrap();
        let header_b64 = token.split('.').next().unwrap();
        let header: serde_json::Value = serde_json::from_slice(
            &base64::engine::general_purpose::URL_SAFE_NO_PAD
                .decode(header_b64)
                .unwrap(),
        )
        .unwrap();
        assert_eq!(header["alg"], "MLDSA65");
        let claims = keys.verify_raw(&token).unwrap();
        assert_eq!(claims["sub"], "user-123");

        // Empty family is NOT a PQ request (DESIGN §9a.9a): it resolves
        // through `resolve_signing_family` to the deployment mode's
        // family. On this classical test fleet that is RS256 - the old
        // `signing_key_for("")` arm silently selected ML-DSA, which made
        // the minted `kid` absent from the verifier's filtered JWKS.
        let token = keys.sign_value_alg(&mk_claims(), "").unwrap();
        let header_b64 = token.split('.').next().unwrap();
        let header: serde_json::Value = serde_json::from_slice(
            &base64::engine::general_purpose::URL_SAFE_NO_PAD
                .decode(header_b64)
                .unwrap(),
        )
        .unwrap();
        assert_eq!(header["alg"], resolve_signing_family(""));
        let claims = keys.verify_raw(&token).unwrap();
        assert_eq!(claims["sub"], "user-123");

        // Unknown family is rejected, never silently defaulted.
        assert!(keys.sign_value_alg(&mk_claims(), "HS256").is_err());
    }

    // AUTHSEED-1 - the stored family is an OVERRIDE, never a mode
    // contradiction. `''` must always mean "use the deployment mode", and
    // an explicit family must always win.
    #[test]
    fn resolve_signing_family_treats_empty_as_mode_and_honours_override() {
        assert_eq!(resolve_signing_family("RS256"), "RS256");
        assert_eq!(resolve_signing_family("MLDSA65"), "MLDSA65");
        assert_eq!(resolve_signing_family("ES256"), "ES256");
        // The empty family follows the process mode - never a hardcoded
        // PQ default (the AUTHSEED-1 defect: a classical fleet advertised
        // and minted ML-DSA, which no standard OIDC RP can verify).
        assert_eq!(resolve_signing_family(""), active_signing_alg());
    }

    #[test]
    fn sign_value_alg_fails_closed_when_family_missing() {
        // A PQ-only keyset asked for RS256: no fallback to MLDSA.
        let keys = make_pq_keyset();
        assert!(keys.sign_value_alg(&mk_claims(), "RS256").is_err());
    }

    // OIDF-KEYENC-1 (auth DESIGN.md secrets posture - the key-material
    // encoding invariant): a GENERATE-shaped keyset (the boot shape on a
    // fresh platform, before any reload) must inline-sign the OID4VCI
    // signed metadata with the classical `jwk` header member and expose
    // the EC PEM for the OID4VP request-object signer. The old URL-safe
    // pem members made BOTH classical inline attempts error and the
    // signed metadata silently degraded to the ML-DSA-65 header (no jwk)
    // while the vp request creator 500'd with "no EC PEM material".
    #[test]
    fn inline_signers_work_on_generate_shaped_keys() {
        let es = SigningKeys::generate("ES256").unwrap();
        let rsa = SigningKeys::generate("RS256").unwrap();
        let pq = SigningKeys::generate("MLDSA65").unwrap();
        let keys = SigningKeys {
            active: pq.clone(),
            all: vec![es.clone(), rsa.clone(), pq],
        };
        let claims = serde_json::json!({"credential_issuer": "https://auth.test"});

        // The signed-metadata contract: a jwk header member on the
        // classical family (the suite's VCIDecodeSignedCredentialIssuerMetadata
        // hard-fails without jwk/x5c).
        let jwt = keys
            .sign_value_typed_inlined_jwk(&claims, "ES256", "openidvci-issuer-metadata+jwt")
            .expect("ES256 inline sign works on generate-shaped keys");
        let header: serde_json::Value = serde_json::from_slice(
            &base64::engine::general_purpose::URL_SAFE_NO_PAD
                .decode(jwt.split('.').next().unwrap())
                .unwrap(),
        )
        .unwrap();
        assert_eq!(header["alg"], "ES256");
        assert!(
            header.get("jwk").is_some(),
            "the signed-metadata header carries the jwk member: {header}"
        );

        // The RSA fallback family inlines too.
        let jwt = keys
            .sign_value_typed_inlined_jwk(&claims, "RS256", "openidvci-issuer-metadata+jwt")
            .expect("RS256 inline sign works on generate-shaped keys");
        let header: serde_json::Value = serde_json::from_slice(
            &base64::engine::general_purpose::URL_SAFE_NO_PAD
                .decode(jwt.split('.').next().unwrap())
                .unwrap(),
        )
        .unwrap();
        assert_eq!(header["alg"], "RS256");
        assert!(header.get("jwk").is_some());

        // The OID4VP request-object signer's PEM source resolves on the
        // generate shape (the vp request creator's x509_hash client_id
        // path depends on it).
        assert!(
            keys.signing_key_for("ES256").unwrap().ec_private_pem().is_some(),
            "ec_private_pem decodes the generate-shaped pem member"
        );
        let signed = keys
            .sign_value_typed_x5c(&claims, "ES256", "oauth-authz-req+jwt", None)
            .expect("x5c sign works on generate-shaped keys (self-issued cert)");
        let header: serde_json::Value = serde_json::from_slice(
            &base64::engine::general_purpose::URL_SAFE_NO_PAD
                .decode(signed.split('.').next().unwrap())
                .unwrap(),
        )
        .unwrap();
        assert!(
            header.get("x5c").is_some(),
            "the vp request object carries its x5c chain: {header}"
        );
    }

    #[test]
    fn verify_rejects_alg_none() {
        use base64::Engine;
        let keys = make_pq_keyset();
        let header = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .encode(br#"{"alg":"none","typ":"JWT"}"#);
        let payload = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .encode(br#"{"sub":"attacker","exp":9999999999}"#);
        let forged = format!("{header}.{payload}.");
        assert!(keys.verify_raw(&forged).is_err());
    }

    #[test]
    fn verify_rejects_tampered_payload() {
        use base64::Engine;
        let keys = make_pq_keyset();
        let token = keys.sign_value(&mk_claims()).unwrap();
        let parts: Vec<&str> = token.split('.').collect();
        let evil =
            base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(br#"{"sub":"attacker"}"#);
        let forged = format!("{}.{}.", parts[0], evil);
        assert!(keys.verify_raw(&forged).is_err());
    }

    #[test]
    fn verify_rejects_cross_key() {
        // Sign with keyset A, verify with keyset B (different key) → fail.
        let a = make_pq_keyset();
        let b = make_pq_keyset();
        let token = a.sign_value(&mk_claims()).unwrap();
        assert!(b.verify_raw(&token).is_err());
    }

    #[test]
    fn multi_key_set_publishes_and_verifies_both() {
        // A keyset with an old PQ key + a new PQ key verifies both tokens.
        let old = SigningKeys::generate("MLDSA65").unwrap();
        let new = SigningKeys::generate("MLDSA65").unwrap();
        let keys = SigningKeys {
            active: new.clone(),
            all: vec![old.clone(), new.clone()],
        };

        let claims = mk_claims();
        let old_token = {
            let ks = SigningKeys {
                active: old.clone(),
                all: vec![old.clone()],
            };
            ks.sign_value(&claims).unwrap()
        };
        let new_token = keys.sign_value(&claims).unwrap();

        assert!(
            keys.verify_raw(&old_token).is_ok(),
            "old key must still verify"
        );
        assert!(keys.verify_raw(&new_token).is_ok());

        let doc = JwksResponse::from_keys(&keys);
        assert_eq!(
            doc.keys.len(),
            2,
            "JWKS publishes all keys for rotation overlap"
        );
    }

    #[test]
    fn jwks_publishes_active_key() {
        let keys = make_pq_keyset();
        let doc = JwksResponse::from_keys(&keys);
        assert_eq!(doc.keys.len(), 1);
        assert_eq!(doc.keys[0].alg, "MLDSA65");
        assert_eq!(doc.keys[0].kid, keys.key_id());
    }

    #[test]
    fn jwks_family_filter_publishes_only_requested_family() {
        // Both families loaded (DESIGN §9a.9 says both are persisted for
        // per-tenant signing) - the family-filtered doc (§9a.11) carries
        // exactly the requested family, and the unfiltered doc carries
        // both.
        let pq = SigningKeys::generate("MLDSA65").unwrap();
        let rsa = SigningKeys::generate("RS256").unwrap();
        let keys = SigningKeys {
            active: rsa.clone(),
            all: vec![pq, rsa],
        };
        let filtered = JwksResponse::from_keys_family(&keys, "RS256");
        assert!(!filtered.keys.is_empty());
        assert!(filtered.keys.iter().all(|k| k.alg == "RS256"));

        let pq_filtered = JwksResponse::from_keys_family(&keys, "MLDSA65");
        assert!(pq_filtered.keys.iter().all(|k| k.alg == "MLDSA65"));

        let all = JwksResponse::from_keys(&keys);
        assert_eq!(all.keys.len(), 2);
    }

    #[test]
    fn master_key_env_rules() {
        // Without env vars, master_key is None (fail-closed) -
        // require_master_key errors unless the dev flag is set. Both vars
        // are cleared first so an ambient dev flag (CI test runs) doesn't
        // skew the assertions.
        std::env::remove_var("SENTIN8_AUTH_MASTER_KEY");
        std::env::remove_var("SENTIN8_AUTH_DEV_INSECURE_KEY");
        assert!(master_key().is_none());
        assert!(require_master_key().is_err());

        std::env::set_var("SENTIN8_AUTH_DEV_INSECURE_KEY", "1");
        assert!(require_master_key().is_ok());
        std::env::remove_var("SENTIN8_AUTH_DEV_INSECURE_KEY");

        let b64 = base64::engine::general_purpose::STANDARD.encode([3u8; 32]);
        std::env::set_var("SENTIN8_AUTH_MASTER_KEY", &b64);
        assert!(master_key().is_some());
        std::env::remove_var("SENTIN8_AUTH_MASTER_KEY");
    }

    #[test]
    fn key_encryption_round_trip_via_crypto_crate() {
        use base64::Engine as _;
        let mk = sentin8::crypto::derive_key(b"test");
        let sealed = sentin8::crypto::seal(&mk, b"private-key-bytes").unwrap();
        // TEXT-column form: base64 of "v2:" || nonce || ct ("djI6..." prefix).
        let raw = base64::engine::general_purpose::STANDARD
            .decode(&sealed)
            .unwrap();
        assert!(raw.starts_with(b"v2:"));
        assert_eq!(
            sentin8::crypto::open_str(&mk, &sealed).unwrap(),
            b"private-key-bytes"
        );
    }

    #[test]
    fn verify_with_jwk_es256_round_trip() {
        use base64::Engine;
        use p256::ecdsa::signature::Signer;
        use p256::ecdsa::{Signature, SigningKey};

        let sk = SigningKey::from_bytes(&[7u8; 32].into()).unwrap();
        let vk = sk.verifying_key();
        let point = vk.to_encoded_point(false);
        let x_b64 =
            base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(point.x().unwrap().as_slice());
        let y_b64 =
            base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(point.y().unwrap().as_slice());
        let jwk = serde_json::json!({"kty":"EC","crv":"P-256","x":x_b64,"y":y_b64});

        let header = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .encode(br#"{"alg":"ES256","typ":"JWT"}"#);
        let payload = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .encode(br#"{"sub":"client","aud":"https://auth/token"}"#);
        let signing_input = format!("{header}.{payload}");
        let sig: Signature = sk.sign(signing_input.as_bytes());
        let sig_b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(sig.to_bytes());
        let token = format!("{signing_input}.{sig_b64}");

        let claims = SigningKeys::verify_with_jwk(&jwk, &token).unwrap();
        assert_eq!(claims["sub"], "client");
    }

    #[test]
    fn verify_with_jwk_ps256_round_trip() {
        // RFC 7518 §3.5 - RSASSA-PSS: a PS256-signed client assertion
        // verifies against the client's RSA JWK (n/e components).
        use base64::Engine;
        use rsa::signature::{RandomizedSigner, SignatureEncoding};

        let mut rng = rand::rngs::OsRng;
        let sk = rsa::RsaPrivateKey::new(&mut rng, 2048).unwrap();
        let pk = rsa::RsaPublicKey::from(&sk);
        use rsa::traits::PublicKeyParts;
        let n_b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .encode(pk.n().to_bytes_be());
        let e_b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .encode(pk.e().to_bytes_be());
        let jwk = serde_json::json!({"kty":"RSA","n":n_b64,"e":e_b64});

        let signing = rsa::pss::SigningKey::<sha2::Sha256>::new(sk);
        let header = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .encode(br#"{"alg":"PS256","typ":"JWT"}"#);
        let payload = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .encode(br#"{"sub":"client","aud":"https://auth/token"}"#);
        let signing_input = format!("{header}.{payload}");
        let sig = signing.sign_with_rng(&mut rng, signing_input.as_bytes());
        let sig_b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .encode(sig.to_bytes());
        let token = format!("{signing_input}.{sig_b64}");

        let claims = SigningKeys::verify_with_jwk(&jwk, &token).unwrap();
        assert_eq!(claims["sub"], "client");
    }
}

/// Mint a self-issued X.509 certificate (DER, std-base64) for an EC
/// PKCS#8 PEM key - the HAIP x5c chain form (DESIGN §9a.19). The
/// subject/issuer is the auth issuer identity; a one-cert self-signed
/// chain the rig pins as its trust anchor.
///
/// The certificate carries the ISO 18013-5 certificate-profile shape
/// (DESIGN §9a.19x, the certificate-profile pass): this self-issued cert
/// IS the document-signer certificate of the plain-posture mdoc mints
/// AND the x5chain leaf of the revocation status-list CWT, so it must
/// satisfy BOTH tables: the DS profile (the critical mdoc EKU, the CRL
/// Distribution Point naming the ACME CA plane's `/crl`, the Issuer
/// Alternative Name, subject `C` PrintableString + `CN`, the
/// digitalSignature keyUsage, the 400-day window inside the 457-day
/// cap) and the B.9 status-list signer profile (the EKU rides
/// NON-critical - B.9 recommends against a critical EKU and the DS
/// profile only demands the extension be critical when the doctype is
/// `org.iso.18013.5.1.mDL`, which the PID doctype is not).
///
/// Returns `None` when rcgen rejects the material (never expected for a
/// generated P-256 key) - callers then publish the token without x5c
/// (the plain-OAuth slice).
pub(crate) fn pem_str_to_self_cert_b64(pem: &str, key_id: &str) -> Option<String> {
    use base64::Engine as _;
    let kp = rcgen::KeyPair::from_pem(pem).ok()?;
    let mut params = rcgen::CertificateParams::new(vec![]).ok()?;
    params
        .distinguished_name
        .push(rcgen::DnType::CountryName, "US");
    params
        .distinguished_name
        .push(rcgen::DnType::OrganizationName, "Sentin8");
    params
        .distinguished_name
        .push(rcgen::DnType::CommonName, "sentin8-auth-issuer");
    // ISO 18013-5 Table B.3 + B.9: the DS / status-list signer
    // certificate is an end-entity (digitalSignature keyUsage only, no
    // basicConstraints CA bit).
    params.is_ca = rcgen::IsCa::ExplicitNoCa;
    params.key_usages = vec![rcgen::KeyUsagePurpose::DigitalSignature];
    // The mdoc document-signing EKU - CRITICAL (the suite's
    // ValidateMdocDsCertificateProfile demands the critical form
    // unconditionally; B.9 recommends against a critical EKU on the
    // status-list signer but that check is a WARNING-level
    // recommendation, the DS profile check is a FAILURE-level
    // violation). rcgen 0.13 hardcodes the built-in EKU extension
    // NON-critical - the critical marking rides the custom-extension
    // override. The content is the DER SEQUENCE { OID } the JCA/nimbus
    // X509 parser demands (a bare OID value without the 06-TLV header
    // fails the parse with 'not enough content' - JCA's DerValue reads
    // the OID TLV inside the sequence): OID 1.0.18013.5.1.2 encodes
    // 28 (the joined 1.0 arc) 81 8c 5d (base-128 18013) 05 01 02.
    params.extended_key_usages = Vec::new();
    let mut mdoc_eku_ext = rcgen::CustomExtension::from_oid_content(
        &[2, 5, 29, 37],
        vec![0x30, 0x09, 0x06, 0x07, 0x28, 0x81, 0x8C, 0x5D, 0x05, 0x01, 0x02],
    );
    mdoc_eku_ext.set_criticality(true);
    params.custom_extensions.push(mdoc_eku_ext);
    // RFC 5280 4.2.1.13: the cert names its CRL's distribution point -
    // the suite's FetchMdocDsCertificateCrl fetches it with Accept:
    // application/pkix-crl and validates a v2 CRL (AKI + CRL Number +
    // nextUpdate within 90 days). The point lives on the ACME CA plane
    // (the same root the fleet's TLS chain terminates).
    let crldp_host = {
        let domain = std::env::var("SENTIN8_DOMAIN")
            .unwrap_or_else(|_| "local.sentin8.dev".into());
        // The plain posture's CRL publisher: auth mints the self-issuer
        // CRL per request (the cert's issuer IS the leaf, the suite's
        // issuer-binary-match demands the same DN + signature).
        format!("https://auth.ops.sys.{domain}/v1/crl/{key_id}")
    };
    params.crl_distribution_points = vec![rcgen::CrlDistributionPoint {
        uris: vec![crldp_host],
    }];
    let domain = std::env::var("SENTIN8_DOMAIN")
        .unwrap_or_else(|_| "local.sentin8.dev".into());
    // The Issuer Alternative Name (Table B.3: an rfc822Name or URI with
    // issuer contact information) - rcgen carries it on the SAN list.
    // The rfc822Name is IA5String; a non-IA5 value drops the cert (the
    // suite's IAN check would rather see no chain than a broken one).
    let ian: rcgen::Ia5String = format!("issuer@ops.sys.{domain}").try_into().ok()?;
    params
        .subject_alt_names
        .push(rcgen::SanType::Rfc822Name(ian));
    let now = time::OffsetDateTime::now_utc();
    params.not_before = now;
    params.not_after = now + time::Duration::days(400);
    let cert = params.self_signed(&kp).ok()?;
    Some(base64::engine::general_purpose::STANDARD.encode(cert.der()))
}

/// Extract a DER certificate's UNCOMPRESSED EC/P-256 public point
/// (URL-safe base64, the `ec_pk_b64` comparison form - HAIP-X5C-1:
/// matching the issuance leaf against the persisted signing keys).
/// The point rides the SubjectPublicKeyInfo's BIT STRING (a 0x04 ||
/// x || y, 65-byte window).
pub(crate) fn leaf_ec_point_b64(cert_der_std_b64: &str) -> Result<String, String> {
    use base64::Engine as _;
    let der = base64::engine::general_purpose::STANDARD
        .decode(cert_der_std_b64)
        .map_err(|e| format!("x5c leaf DER decode: {e}"))?;
    // Scan for the uncompressed point inside the SPKI BIT STRING
    // (03 42 00 <65-byte point>) - the BIT STRING tag 0x03, length
    // 0x42 (66 = 1 pad byte + 65), pad 0x00, then the 04-prefixed
    // point. Also accept OCTET STRING (04 42 ...) wrappers.
    let markers: [&[u8]; 2] = [
        &[0x03, 0x42, 0x00],
        &[0x04, 0x42, 0x00],
    ];
    for marker in markers {
        let windows: Vec<usize> = (0..der.len().saturating_sub(65))
            .filter(|&i| &der[i..(i + 3).min(der.len())] == marker)
            .collect();
        if let Some(&i) = windows.first() {
            let point = &der[i + 3..i + 68];
            if point.first() == Some(&0x04) && point.len() == 65 {
                return Ok(base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(point));
            }
        }
    }
    Err("x5c leaf carries no uncompressed P-256 public point".into())
}
