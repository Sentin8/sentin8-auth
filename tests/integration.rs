// SPDX-FileCopyrightText: Copyright Logically Magic Inc. <hello@logicallymagic.com>
// SPDX-FileCopyrightText: Copyright Hamid Jahanzad <Hamid@Jahanzad.com>
// SPDX-FileCopyrightText: Copyright Contributors to the Sentin8:Auth
// SPDX-License-Identifier: Apache-2.0

//! Integration tests for Auth auth flows
//!
//! These tests use an in-process Axum server with a real PostgreSQL database.
//! They require a running PostgreSQL with the Sentin8 schema loaded.
//! Set `DATABASE_URL` or `SENTIN8_AUTH_DB_DSN` to point to a test database.
//! The repo `.env` is loaded explicitly here: cargo test does NOT run the
// binary's dotenvy step (that lives in main), so without this the harness
//! silently falls back to `default_database_url` (the `sentin8_app` role -
//! no search_path, no grants) and every DB-backed test 500s with
//! `relation "oauth_clients" does not exist`.
//!
//! Runtime-skip gating (sentin8-testing strategy): each helper returns
//! `None` when PostgreSQL is unreachable - the test prints one skip line and
//! passes. Run the full suite with `make test-rust-integration` (from repo
//! root) after `make infra-up`.

use axum::{
    body::Body,
    http::{Request, StatusCode},
};
use sqlx::PgPool;
use std::sync::Arc;
use tower::ServiceExt;

use sentin8_auth_server::{build_router, AppState, SigningKeys, TestConfig};

mod support;

/// Spin up an in-process Auth server with a test database pool.

/// A unique client IP for a test - avoids cross-test/cross-run bot-protection
/// rate limits (per-IP 10/min on the shared Valkey).
fn unique_ip() -> String {
    let n = uuid::Uuid::new_v4().as_u128() % 254;
    format!("10.{}.{}.{}", (n >> 16) & 0xff, (n >> 8) & 0xff, n & 0xff)
}

/// Probe whether the test database is reachable. One connection attempt per
/// process - the result is cached so all tests print at most one skip line.
async fn db_reachable() -> bool {
    use tokio::sync::OnceCell;
    static CACHE: OnceCell<bool> = OnceCell::const_new();
    CACHE
        .get_or_init(|| async {
            // cargo test does NOT run the binary's dotenvy step (it lives in
            // main), so the repo .env must be loaded HERE - otherwise the
            // harness silently falls back to `default_database_url` (the
            // `sentin8_app` role: no search_path, no grants) and every
            // DB-backed test 500s with `relation "..." does not exist`.
            let _ = dotenvy::dotenv();
            let config = TestConfig::for_testing();
            match sqlx::PgPool::connect(&config.database_url).await {
                Ok(pool) => {
                    pool.close().await;
                    true
                }
                Err(e) => {
                    eprintln!(
                        "skipping DB-backed auth tests - PostgreSQL unreachable ({}): {e}",
                        config.database_url
                    );
                    false
                }
            }
        })
        .await
        .to_owned()
}

async fn spawn_server() -> Option<(axum::Router, PgPool)> {
    if !db_reachable().await {
        return None;
    }
    let Some((app, pool, _state)) = spawn_server_with_state().await else {
        return None;
    };
    Some((app, pool))
}

/// - test server that also exposes its AppState so tests can
/// mint admin tokens (the admin API now requires an admin scope).
async fn spawn_server_with_state() -> Option<(axum::Router, PgPool, AppState)> {
    if !db_reachable().await {
        return None;
    }
    let config = TestConfig::for_testing();
    let pool = sqlx::PgPool::connect(&config.database_url)
        .await
        .expect("failed to connect to test database");
    let keys = Arc::new(SigningKeys::generate_for_testing().expect("failed to generate keys"));

    let state = AppState {
        config: Arc::new(config),
        keys,
        pool: pool.clone(),
        policy: seeded_auth_engine(),
        workload_registry: sentin8::auth::workload_registry::WorkloadMap::boot_load_empty(
            "sentin8:auth",
        ),
        admin: sentin8::shield::admin::SharedAdminState::test("sentin8:auth", pool.clone()),
    };

    let app = build_router(state.clone());
    Some((app, pool, state))
}

/// - mint a platform-admin access token for admin API tests.
fn admin_token(state: &AppState) -> String {
    use sentin8_auth_server::jwt::AuthClaims;
    let claims = AuthClaims::access(
        &state.config.issuer,
        uuid::Uuid::new_v4(),
        "sentin8:dash:admin",
        uuid::Uuid::parse_str("00000000-0000-0000-0000-000000000002").unwrap(),
        Some("admin@test.local.sentin8.dev"),
        chrono::Duration::seconds(900),
    );
    state.keys.sign(&claims).expect("sign admin token")
}

#[tokio::test]
async fn health_endpoint_serves_ok() {
    let Some((app, _pool)) = spawn_server().await else {
        return;
    };

    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/v1/health")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::OK);
}

#[tokio::test]
async fn users_sign_up_then_sign_in_returns_tokens() {
    let Some((app, _pool)) = spawn_server().await else {
        return;
    };

    // Sign up a new user.
    let email = format!(
        "test_{}@test.local.sentin8.dev",
        uuid::Uuid::new_v4().simple()
    );
    let signup_body = serde_json::json!({
        "email": email,
        "password": "test_password_123",
        "first_name": "Test",
        "last_name": "User",
    });

    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/sign-up")
                .header("content-type", "application/json")
                .header("x-forwarded-for", unique_ip())
                .body(Body::from(serde_json::to_vec(&signup_body).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::CREATED);

    // Sign in with the new user.
    let signin_body = serde_json::json!({
        "email": email,
        "password": "test_password_123",
    });

    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/sign-in")
                .header("content-type", "application/json")
                .header("x-forwarded-for", unique_ip())
                .body(Body::from(serde_json::to_vec(&signin_body).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::OK);

    // Verify the response body has user fields.
    let body = axum::body::to_bytes(response.into_body(), 1024 * 1024)
        .await
        .unwrap();
    let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(json["email"], email);
    // (The `realm` claim was removed - tokens are env-scoped via env_id.)
}

/// Device Authorization Grant (RFC 8628 §3.1): the device-authorization
/// endpoint gates on the client's registered grant_types - a client
/// without the device_code URN answers 400 `unauthorized_client`, never
/// a device code (auth DESIGN §8 invariant 19).
#[tokio::test]
async fn device_authorization_rejects_client_without_device_grant() {
    let Some((app, _pool)) = spawn_server().await else {
        return;
    };

    // `dash` is seeded with authorization_code/refresh_token only.
    let form = "client_id=dash&scope=openid";
    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/oauth/device")
                .header("content-type", "application/x-www-form-urlencoded")
                .body(Body::from(form.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(
        response.status(),
        StatusCode::BAD_REQUEST,
        "a non-device client must not start a device flow"
    );
    let body = axum::body::to_bytes(response.into_body(), 64 * 1024)
        .await
        .unwrap();
    let text = String::from_utf8_lossy(&body);
    assert!(
        text.contains("unauthorized_client"),
        "expected unauthorized_client, got: {text}"
    );
}

/// Device flow: the seeded `sentin8-cli` client starts a flow and the
/// RFC 8628 §3.2 response shape carries the verification URI + interval;
/// the response is served no-store (the body holds the device_code
/// secret - RFC 6749 §5.1; auth DESIGN §8 invariant 20).
#[tokio::test]
async fn device_authorization_issues_rfc8628_response_shape() {
    let Some((app, _pool)) = spawn_server().await else {
        return;
    };

    let form = "client_id=sentin8-cli&scope=openid+profile+email+offline_access";
    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/oauth/device")
                .header("content-type", "application/x-www-form-urlencoded")
                .body(Body::from(form.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    // RFC 6749 §5.1: token/secret-bearing responses carry no-store.
    let cache_control = response
        .headers()
        .get("cache-control")
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default()
        .to_string();
    assert!(
        cache_control.to_lowercase().contains("no-store"),
        "device authorization response must be no-store, got: {cache_control}"
    );
    let body = axum::body::to_bytes(response.into_body(), 64 * 1024)
        .await
        .unwrap();
    let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
    for field in [
        "device_code",
        "user_code",
        "verification_uri",
        "verification_uri_complete",
        "expires_in",
        "interval",
    ] {
        assert!(
            json[field].is_string() || json[field].is_number(),
            "missing {field}"
        );
    }
}

/// Device flow deny (RFC 8628 §3.4): a session-authenticated deny arms
/// the polling grant's `access_denied` answer - the decision endpoint
/// records the DENIED status, not just approvals.
#[tokio::test]
async fn device_verify_deny_arms_access_denied_poll() {
    let Some((app, pool)) = spawn_server().await else {
        return;
    };

    // 1. Start a device flow as the CLI client.
    let form = "client_id=sentin8-cli&scope=openid";
    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/oauth/device")
                .header("content-type", "application/x-www-form-urlencoded")
                .body(Body::from(form.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let body = axum::body::to_bytes(response.into_body(), 64 * 1024)
        .await
        .unwrap();
    let device: serde_json::Value = serde_json::from_slice(&body).unwrap();
    let user_code = device["user_code"].as_str().unwrap().to_string();
    let device_code = device["device_code"].as_str().unwrap().to_string();

    // 2. Sign up + sign in a user to approve/deny with (session-bound
    // decision; the user identity comes from the session).
    let email = format!(
        "devdeny_{}@test.local.sentin8.dev",
        uuid::Uuid::new_v4().simple()
    );
    let signup_body = serde_json::json!({
        "email": email,
        "password": "test_password_123",
    });
    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/sign-up")
                .header("content-type", "application/json")
                .header("x-forwarded-for", unique_ip())
                .body(Body::from(serde_json::to_vec(&signup_body).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::CREATED);
    let signin_body = serde_json::json!({ "email": email, "password": "test_password_123" });
    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/sign-in")
                .header("content-type", "application/json")
                .header("x-forwarded-for", unique_ip())
                .body(Body::from(serde_json::to_vec(&signin_body).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let body = axum::body::to_bytes(response.into_body(), 64 * 1024)
        .await
        .unwrap();
    let signin: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_ne!(
        signin["status"], "needs_mfa",
        "fixture user has no TOTP factor - sign-in must be a full session"
    );
    let token = signin["token"].as_str().unwrap().to_string();

    // 3. DENY the device with the session (Bearer path, CSRF-exempt).
    let deny_body = serde_json::json!({ "user_code": user_code, "action": "deny" });
    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/device/verify")
                .header("content-type", "application/json")
                .header("authorization", format!("Bearer {token}"))
                .body(Body::from(serde_json::to_vec(&deny_body).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let body = axum::body::to_bytes(response.into_body(), 64 * 1024)
        .await
        .unwrap();
    let decided: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(decided["status"], "denied");

    // 4. The polling grant must answer access_denied (not pending, not
    // a token mint).
    let poll_form = format!(
        "grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Adevice_code&device_code={device_code}&client_id=sentin8-cli"
    );
    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/oauth/token")
                .header("content-type", "application/x-www-form-urlencoded")
                .body(Body::from(poll_form))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    let body = axum::body::to_bytes(response.into_body(), 64 * 1024)
        .await
        .unwrap();
    let poll: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(
        poll["error"], "access_denied",
        "a denied device grant must poll access_denied, got: {poll}"
    );

    // Silence the unused-pool notice: the decision state lives in
    // Valkey, the pool is the sign-up path's dependency.
    let _ = pool.acquire().await.map(|_| ());
}

#[tokio::test]
async fn users_sign_up_duplicate_email_conflicts() {
    let Some((app, _pool)) = spawn_server().await else {
        return;
    };

    let email = format!(
        "duptest_{}@test.local.sentin8.dev",
        uuid::Uuid::new_v4().simple()
    );
    let body = serde_json::json!({
        "email": email,
        "password": "test_password_123",
    });

    // First signup should succeed.
    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/sign-up")
                .header("content-type", "application/json")
                .header("x-forwarded-for", unique_ip())
                .body(Body::from(serde_json::to_vec(&body).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();
    if response.status() != StatusCode::CREATED {
        let status = response.status();
        let b = axum::body::to_bytes(response.into_body(), 1024 * 1024)
            .await
            .unwrap();
        panic!(
            "first signup failed: {status} - body: {}",
            String::from_utf8_lossy(&b)
        );
    }
    assert_eq!(response.status(), StatusCode::CREATED);

    // Second signup with same email should fail with 409.
    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/sign-up")
                .header("content-type", "application/json")
                .header("x-forwarded-for", unique_ip())
                .body(Body::from(serde_json::to_vec(&body).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::CONFLICT);
}

/// - the same email can sign up on multiple tenants
/// (e.g. alice@a.com registers separately on iBank and on iFintech).
/// Email is unique only within (org_id, env_id), not globally.
///
/// Sys-schema fixtures (organizations/environments) are SEEDING, not what
/// the test exercises: the service role holds SELECT-only on sys.* by
/// design (production org creation goes through sys's API - architecture
/// ), so the fixture uses the superuser DSN - never the harness pool.
async fn seed_tenant_fixture(
    super_dsn: &str,
    org_id: uuid::Uuid,
    env_id: uuid::Uuid,
) -> Result<(), sqlx::Error> {
    let pool = sqlx::PgPool::connect(super_dsn).await?;
    let mut tx = pool.begin().await?;
    let _ = sqlx::query("SELECT sentin8_set_tenant_context($1)")
        .bind(env_id)
        .execute(&mut *tx)
        .await;
    sqlx::query(
        "INSERT INTO sys.organizations (id, slug, display_name, domain) VALUES ($1, $2, $3, $4)",
    )
    .bind(org_id)
    .bind(format!("test-{}", org_id.simple()))
    .bind(format!("Test Org {}", org_id.simple()))
    .bind(format!("{}-org.local.sentin8.dev", org_id.simple()))
    .execute(&mut *tx)
    .await?;
    sqlx::query(
        "INSERT INTO sys.environments (id, org_id, slug, display_name, status) VALUES ($1, $2, $3, $4, 'active')",
    )
    .bind(env_id)
    .bind(org_id)
    .bind(format!("test-env-{}", env_id.simple()))
    .bind(format!("Test Env {}", env_id.simple()))
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    pool.close().await;
    Ok(())
}

#[tokio::test]
async fn users_sign_up_same_email_across_tenants_isolated() {
    let Some((app, pool)) = spawn_server().await else {
        return;
    };

    // Create two distinct tenants via direct SQL - the test doesn't
    // depend on auth. These sys-schema fixtures (organizations/environments)
    // are SEEDING, not what the test exercises: the service role holds
    // SELECT-only on sys.* by design (production org creation goes through
    // sys's API, architecture ), so the fixture uses the superuser
    // DSN (DATABASE_URL) - never the harness pool - and sets tenant
    // context per statement .
    let super_dsn = std::env::var("DATABASE_URL")
        .or_else(|_| std::env::var("SENTIN8_TEST_FIXTURE_DSN"))
        .unwrap_or_else(|_| "postgres://sentin8@localhost:5432/sentin8".into());
    let tenant_a: (uuid::Uuid, uuid::Uuid) = (uuid::Uuid::new_v4(), uuid::Uuid::new_v4());
    let tenant_b: (uuid::Uuid, uuid::Uuid) = (uuid::Uuid::new_v4(), uuid::Uuid::new_v4());
    for (org_id, env_id) in [tenant_a, tenant_b] {
        seed_tenant_fixture(&super_dsn, org_id, env_id)
            .await
            .expect("seed tenant fixture");
    }

    let email = format!(
        "multitenant_{}@test.local.sentin8.dev",
        uuid::Uuid::new_v4().simple()
    );
    let body = serde_json::json!({
        "email": email,
        "password": "test_password_123",
    });

    // First sign-up on tenant A - should succeed.
    let resp_a = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/sign-up")
                .header("content-type", "application/json")
                .header("x-forwarded-for", unique_ip())
                .header("x-sentin8-env-id", tenant_a.1.to_string())
                .header("host", "test-a.local.sentin8.dev")
                .body(Body::from(serde_json::to_vec(&body).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(
        resp_a.status(),
        StatusCode::CREATED,
        "tenant A signup should succeed"
    );

    // Second sign-up on tenant B with the SAME email - should also
    // succeed (per-tenant uniqueness, not global).
    let resp_b = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/sign-up")
                .header("content-type", "application/json")
                .header("x-forwarded-for", unique_ip())
                .header("x-sentin8-env-id", tenant_b.1.to_string())
                .header("host", "test-b.local.sentin8.dev")
                .body(Body::from(serde_json::to_vec(&body).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(
        resp_b.status(),
        StatusCode::CREATED,
        "tenant B signup with same email should succeed (per-tenant uniqueness)"
    );

    // Verify both users exist in users and are scoped to their tenants.
    // (org_id was removed from users - verify via the env → org join.)
    // RLS: read each tenant's user under that tenant's context (same-conn).
    // The explicit `u.env_id = $2` filter is defense-in-depth ( rule 4) -
    // correct under the NOBYPASSRLS service role AND under a superuser test
    // connection where RLS is inert.
    let mut users: Vec<(uuid::Uuid, uuid::Uuid, uuid::Uuid, String)> = Vec::new();
    for (_org, env_id) in [tenant_a, tenant_b] {
        let mut tx = pool.begin().await.expect("begin verify tx");
        let _ = sqlx::query("SELECT sentin8_set_tenant_context($1)")
            .bind(env_id)
            .execute(&mut *tx)
            .await;
        let mut rows = sqlx::query_as::<_, (uuid::Uuid, uuid::Uuid, uuid::Uuid, String)>(
            // sys.environments is QUALIFIED: the harness pool runs under the
            // service role whose search_path is `auth, public` (no `sys`) -
            // and the role holds the declared SELECT on sys.* only.
            "SELECT u.id, e.org_id, u.env_id, u.email
               FROM users u
               JOIN sys.environments e ON e.id = u.env_id
              WHERE u.email = $1 AND u.env_id = $2",
        )
        .bind(&email)
        .bind(env_id)
        .fetch_all(&mut *tx)
        .await
        .unwrap();
        tx.commit().await.unwrap();
        users.append(&mut rows);
    }
    assert_eq!(users.len(), 2, "should have one user per tenant");
    let orgs: std::collections::HashSet<uuid::Uuid> = users.iter().map(|u| u.1).collect();
    assert!(orgs.contains(&tenant_a.0) && orgs.contains(&tenant_b.0));

    // Cleanup.
    for (org_id, _env_id) in [tenant_a, tenant_b] {
        let _ = sqlx::query("DELETE FROM users WHERE org_id = $1")
            .bind(org_id)
            .execute(&pool)
            .await;
        let _ = sqlx::query("DELETE FROM sentin8_environments WHERE org_id = $1")
            .bind(org_id)
            .execute(&pool)
            .await;
        let _ = sqlx::query("DELETE FROM sentin8_organizations WHERE id = $1")
            .bind(org_id)
            .execute(&pool)
            .await;
    }
}

#[tokio::test]
async fn users_sign_in_wrong_password_rejected() {
    let Some((app, _pool)) = spawn_server().await else {
        return;
    };

    // First sign up.
    let email = format!(
        "wrongpw_{}@test.local.sentin8.dev",
        uuid::Uuid::new_v4().simple()
    );
    let signup = serde_json::json!({
        "email": email,
        "password": "correct_password",
    });
    let _ = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/sign-up")
                .header("content-type", "application/json")
                .header("x-forwarded-for", unique_ip())
                .body(Body::from(serde_json::to_vec(&signup).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();

    // Try to sign in with wrong password.
    let signin = serde_json::json!({
        "email": email,
        "password": "wrong_password",
    });
    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/sign-in")
                .header("content-type", "application/json")
                .header("x-forwarded-for", unique_ip())
                .body(Body::from(serde_json::to_vec(&signin).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn users_sign_in_unknown_account_rejected() {
    let Some((app, _pool)) = spawn_server().await else {
        return;
    };

    let signin = serde_json::json!({
        "email": "nonexistent@test.local.sentin8.dev",
        "password": "any_password",
    });

    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/sign-in")
                .header("content-type", "application/json")
                .header("x-forwarded-for", unique_ip())
                .body(Body::from(serde_json::to_vec(&signin).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn users_sign_up_short_password_rejected() {
    let Some((app, _pool)) = spawn_server().await else {
        return;
    };

    let body = serde_json::json!({
        "email": format!("shortpw_{}@test.local.sentin8.dev", uuid::Uuid::new_v4().simple()),
        "password": "short",
    });

    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/sign-up")
                .header("content-type", "application/json")
                .header("x-forwarded-for", unique_ip())
                .body(Body::from(serde_json::to_vec(&body).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn oidc_discovery_serves_provider_metadata() {
    let Some((app, _pool)) = spawn_server().await else {
        return;
    };

    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/.well-known/openid-configuration")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::OK);

    let body = axum::body::to_bytes(response.into_body(), 1024 * 1024)
        .await
        .unwrap();
    let json: serde_json::Value = serde_json::from_slice(&body).unwrap();

    // Verify required OIDC discovery fields.
    assert!(json["issuer"].is_string());
    assert!(json["authorization_endpoint"].is_string());
    assert!(json["token_endpoint"].is_string());
    assert!(json["jwks_uri"].is_string());
    assert!(json["response_types_supported"].is_array());
    assert!(json["grant_types_supported"].is_array());
    assert!(json["code_challenge_methods_supported"].is_array());
    assert!(json["scopes_supported"].is_array());
    assert!(json["id_token_signing_alg_values_supported"].is_array());
}

#[tokio::test]
async fn jwks_endpoint_serves_signing_keys() {
    let Some((app, _pool)) = spawn_server().await else {
        return;
    };

    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/.well-known/jwks.json")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::OK);

    let body = axum::body::to_bytes(response.into_body(), 1024 * 1024)
        .await
        .unwrap();
    let json: serde_json::Value = serde_json::from_slice(&body).unwrap();

    assert!(json["keys"].is_array());
    assert!(!json["keys"].as_array().unwrap().is_empty());
    // The active algorithm depends on SENTIN8_TLS_PQ_MODE (default:
    // exclusive → ML-DSA-65/MLWE; classical → RS256/RSA). Assert the
    // document is self-consistent instead of hardcoding one mode.
    let kty = json["keys"][0]["kty"].as_str().unwrap_or_default();
    let alg = json["keys"][0]["alg"].as_str().unwrap_or_default();
    match (kty, alg) {
        ("MLWE", "MLDSA65") => {
            assert!(json["keys"][0]["x"].is_string(), "MLWE key carries x");
        }
        ("RSA", "RS256") => {
            assert!(json["keys"][0]["n"].is_string(), "RSA key carries n");
            assert!(json["keys"][0]["e"].is_string(), "RSA key carries e");
        }
        other => panic!("unexpected JWKS kty/alg: {other:?}"),
    }
    assert!(json["keys"][0]["kid"].is_string(), "keys are kid-indexed");
}

#[tokio::test]
async fn admin_users_list_requires_authentication() {
    let Some((app, _pool)) = spawn_server().await else {
        return;
    };

    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/v1/admin/users")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();

    // - unauthenticated admin access is REJECTED. (The old
    // test asserted 200 with the comment "when auth middleware is added,
    // this will be 401" - that day has arrived.)
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn admin_users_create_then_list_roundtrip() {
    let Some((app, _pool, state)) = spawn_server_with_state().await else {
        return;
    };
    let token = admin_token(&state);
    // The guard requires target_env_id (auth is env-scoped).
    const ADMIN_Q: &str = "?target_env_id=00000000-0000-0000-0000-000000000002";

    let email = format!(
        "admin_test_{}@test.local.sentin8.dev",
        uuid::Uuid::new_v4().simple()
    );
    let create_body = serde_json::json!({
        "email": email,
        "password": "admin_password_123",
        "first_name": "Admin",
        "last_name": "Test",
        "org_id": "00000000-0000-0000-0000-000000000001",
        "env_id": "00000000-0000-0000-0000-000000000002",
        "realm": "env",
    });

    // Create user.
    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!("/v1/admin/users{ADMIN_Q}"))
                .header("content-type", "application/json")
                .header("authorization", format!("Bearer {token}"))
                .body(Body::from(serde_json::to_vec(&create_body).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();
    if response.status() != StatusCode::CREATED {
        let status = response.status();
        let b = axum::body::to_bytes(response.into_body(), 1024 * 1024)
            .await
            .unwrap();
        panic!(
            "admin create user failed: {status} - body: {}",
            String::from_utf8_lossy(&b)
        );
    }
    assert_eq!(response.status(), StatusCode::CREATED);

    // List users - should contain the new user.
    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(format!("/v1/admin/users{ADMIN_Q}"))
                .header("authorization", format!("Bearer {token}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    if response.status() != StatusCode::OK {
        let status = response.status();
        let b = axum::body::to_bytes(response.into_body(), 1024 * 1024)
            .await
            .unwrap();
        panic!(
            "admin list failed: {status} - body: {}",
            String::from_utf8_lossy(&b)
        );
    }
    assert_eq!(response.status(), StatusCode::OK);

    let body = axum::body::to_bytes(response.into_body(), 1024 * 1024)
        .await
        .unwrap();
    let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert!(json["users"].is_array());
    assert!(json["total"].is_number());
}

#[tokio::test]
async fn branding_discovery_serves_org_theme() {
    let Some((app, _pool)) = spawn_server().await else {
        return;
    };

    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/v1/branding")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::OK);

    let body = axum::body::to_bytes(response.into_body(), 1024 * 1024)
        .await
        .unwrap();
    let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
    // theme_mode defaults to "dark" when a branding row exists; with no
    // branding row at all the value is null - accept both.
    assert!(json["themeMode"].is_string() || json["themeMode"].is_null());
}

/// The hosted UI's branding read resolves the TENANT's org.
///
/// A regression: `resolve_tenant_from_headers` resolved `org_id` from
/// `env_id` with a BARE-POOL SELECT against `sys.environments` (FORCE RLS),
/// which under the auth service role returned no row - so `org_id` silently
/// fell back to SYSTEM_ORG_ID and `/v1/branding` merged the SYSTEM org's
/// (empty) branding. The tenant had branding rows; the sign-in page showed
/// the platform defaults.
///
/// Seeds a tenant (org + env + an org-scoped branding row) via the superuser
/// DSN, then calls `/v1/branding` with the TLS `x-sentin8-env-id` header the
/// proxy stamps, and asserts the tenant's colour/logo/text come back.
///
/// JSON field names are snake_case (the DTO derives plain Serialize; the
/// existing shape test above checks `themeMode`, which is the one camelCase
/// alias the UI reads, but the payload keys are `primary_color` / `logo_url`
/// / `sign_in_text`).
#[tokio::test]
async fn branding_resolves_the_tenant_org_from_the_tls_env_header() {
    let Some((app, _pool)) = spawn_server().await else {
        return;
    };
    let super_dsn = std::env::var("DATABASE_URL")
        .or_else(|_| std::env::var("SENTIN8_TEST_FIXTURE_DSN"))
        .unwrap_or_else(|_| "postgres://sentin8@localhost:5432/sentin8".into());
    let org_id = uuid::Uuid::new_v4();
    let env_id = uuid::Uuid::new_v4();
    seed_tenant_fixture(&super_dsn, org_id, env_id)
        .await
        .expect("seed tenant fixture");

    // The org-scoped branding row, seeded with the superuser DSN under the
    // tenant's context (branding is sys-owned; auth only SELECTs it).
    {
        let pool = sqlx::PgPool::connect(&super_dsn).await.unwrap();
        let mut tx = pool.begin().await.unwrap();
        let _ = sqlx::query("SELECT sentin8_set_tenant_context($1)")
            .bind(env_id)
            .execute(&mut *tx)
            .await;
        sqlx::query(
            r#"INSERT INTO sys.branding
                   (org_id, env_id, app_id, scope, logo_url, primary_color,
                    accent_color, theme_mode, sign_in_text)
               VALUES ($1, NULL, NULL, 'org', $2, $3, $4, 'dark', $5)"#,
        )
        .bind(org_id)
        .bind("https://tenant.example/brand/logo.png")
        .bind("#D4A63A")
        .bind("#F2D16B")
        .bind("Sign in to your tenant account.")
        .execute(&mut *tx)
        .await
        .unwrap();
        tx.commit().await.unwrap();
        pool.close().await;
    }

    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/v1/branding")
                .header("x-sentin8-env-id", env_id.to_string())
                .header("host", "auth.test.local.sentin8.dev")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let body = axum::body::to_bytes(response.into_body(), 1024 * 1024)
        .await
        .unwrap();
    let json: serde_json::Value = serde_json::from_slice(&body).unwrap();

    assert_eq!(
        json["primary_color"], "#D4A63A",
        "the tenant's org branding must resolve - not the SYSTEM org fallback: {json}"
    );
    assert_eq!(json["logo_url"], "https://tenant.example/brand/logo.png");
    assert_eq!(json["sign_in_text"], "Sign in to your tenant account.");
}

#[tokio::test]
async fn identify_serves_same_shape_for_known_and_unknown_emails() {
    // IDFIRST-1: the identify step answers the SAME 200 shape whether
    // the email exists or not (per-user hints by decision, but the
    // unknown path is indistinguishable in status/fields) - and the
    // continuation token is a valid HMAC blob in both cases.
    let Some((app, _pool)) = spawn_server().await else {
        return;
    };

    async fn call_identify(app: axum::Router, email: String) -> (StatusCode, serde_json::Value) {
        let response = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/v1/sign-in/identify")
                    .header("content-type", "application/json")
                    .body(Body::from(
                        serde_json::json!({ "email": email }).to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        let status = response.status();
        let body = axum::body::to_bytes(response.into_body(), 1024 * 1024)
            .await
            .unwrap();
        (status, serde_json::from_slice(&body).unwrap())
    }

    let known_email = format!("idfirst-known-{}@test.local", uuid::Uuid::new_v4());
    let unknown_email = format!("idfirst-unknown-{}@test.local", uuid::Uuid::new_v4());

    let (s1, j1) = call_identify(app.clone(), known_email).await;
    let (s2, j2) = call_identify(app, unknown_email).await;

    // Both answer 200 with the identical wire shape.
    assert_eq!(s1, StatusCode::OK);
    assert_eq!(s2, StatusCode::OK);
    for j in [&j1, &j2] {
        assert!(j["continuation_token"].is_string());
        assert!(j["continuation_token"].as_str().unwrap().contains('|'));
        assert!(j["methods"].is_array());
        assert!(j["mfa_required"].is_boolean());
        // password is always among the methods
        assert!(j["methods"]
            .as_array()
            .unwrap()
            .iter()
            .any(|m| m == "password"));
    }
}

#[tokio::test]
async fn identify_rejects_empty_email() {
    let Some((app, _pool)) = spawn_server().await else {
        return;
    };

    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/sign-in/identify")
                .header("content-type", "application/json")
                .body(Body::from(serde_json::json!({ "email": "" }).to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn passkey_sign_in_begin_rejects_invalid_continuation() {
    // A tampered or null-user continuation token must never start a
    // ceremony (401, no challenge rows).
    let Some((app, _pool)) = spawn_server().await else {
        return;
    };

    for token in ["garbage", "a|b|c|d", "\u{1}null\u{1}x"] {
        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/v1/passkey/sign-in/begin")
                    .header("content-type", "application/json")
                    .body(Body::from(
                        serde_json::json!({ "continuation_token": token }).to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(
            response.status(),
            StatusCode::UNAUTHORIZED,
            "tampered token '{token}' must 401"
        );
    }
}

#[tokio::test]
async fn oauth_authorize_missing_response_type_rejected() {
    let Some((app, _pool)) = spawn_server().await else {
        return;
    };

    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/oauth/authorize?response_type=token&client_id=test&redirect_uri=http://localhost:3000/callback")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn users_sign_up_empty_email_rejected() {
    let Some((app, _pool)) = spawn_server().await else {
        return;
    };

    let body = serde_json::json!({
        "email": "",
        "password": "test_password_123",
    });

    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/sign-up")
                .header("content-type", "application/json")
                .header("x-forwarded-for", unique_ip())
                .body(Body::from(serde_json::to_vec(&body).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn users_sign_in_empty_fields_rejected() {
    let Some((app, _pool)) = spawn_server().await else {
        return;
    };

    let body = serde_json::json!({
        "email": "",
        "password": "",
    });

    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/sign-in")
                .header("content-type", "application/json")
                .header("x-forwarded-for", unique_ip())
                .body(Body::from(serde_json::to_vec(&body).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn admin_roles_create_roundtrip() {
    let Some((app, _pool, state)) = spawn_server_with_state().await else {
        return;
    };
    let token = admin_token(&state);
    // The guard requires target_env_id (auth is env-scoped).
    const ADMIN_Q: &str = "?target_env_id=00000000-0000-0000-0000-000000000002";

    let body = serde_json::json!({
        "org_id": "00000000-0000-0000-0000-000000000001",
        "env_id": "00000000-0000-0000-0000-000000000002",
        "name": format!("test-role-{}", uuid::Uuid::new_v4().simple()),
        "permissions": ["read:all", "write:all"],
    });

    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!("/v1/admin/roles{ADMIN_Q}"))
                .header("content-type", "application/json")
                .header("authorization", format!("Bearer {token}"))
                .body(Body::from(serde_json::to_vec(&body).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::CREATED);
}

#[tokio::test]
async fn admin_api_keys_create_roundtrip() {
    let Some((app, _pool, state)) = spawn_server_with_state().await else {
        return;
    };
    let token = admin_token(&state);
    // The guard requires target_env_id (auth is env-scoped).
    const ADMIN_Q: &str = "?target_env_id=00000000-0000-0000-0000-000000000002";

    let body = serde_json::json!({
        "org_id": "00000000-0000-0000-0000-000000000001",
        "env_id": "00000000-0000-0000-0000-000000000002",
        "name": format!("test-key-{}", uuid::Uuid::new_v4().simple()),
        "scopes": ["read:data"],
    });

    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!("/v1/admin/api-keys{ADMIN_Q}"))
                .header("content-type", "application/json")
                .header("authorization", format!("Bearer {token}"))
                .body(Body::from(serde_json::to_vec(&body).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::CREATED);

    let resp_body = axum::body::to_bytes(response.into_body(), 1024 * 1024)
        .await
        .unwrap();
    let json: serde_json::Value = serde_json::from_slice(&resp_body).unwrap();
    assert!(json["key"].as_str().unwrap().starts_with("sentin8_"));
    assert!(json["key_prefix"].is_string());
}
// ── First-Party Consent Bypass ───────────────────────────

#[tokio::test]
async fn consent_bypass_client_consent_required_true_serves_consent() {
    // Register a client with consent_required = true (the default).
    // The /oauth/authorize redirect URL should include consent_required=true.
    let Some((app, _pool)) = spawn_server().await else {
        return;
    };

    let dcr_body = serde_json::json!({
        "client_name": format!("test-consent-true-{}", uuid::Uuid::new_v4().simple()),
        "redirect_uris": ["https://app.example.com/callback"],
        "grant_types": ["authorization_code", "refresh_token"],
        "response_types": ["code"],
        "token_endpoint_auth_method": "none",
        "scope": "openid profile email",
        "application_type": "web",
        "consent_required": true,
    });

    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/oauth/register")
                .header("content-type", "application/json")
                .body(Body::from(serde_json::to_vec(&dcr_body).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(resp.status(), StatusCode::CREATED);
    let body = axum::body::to_bytes(resp.into_body(), 1024 * 1024)
        .await
        .unwrap();
    let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(json["consent_required"], true);
    let client_id = json["client_id"].as_str().unwrap().to_string();

    // Call /oauth/authorize with PAR (Pushed Authorization Request).
    // RFC 9126 - PAR is form-encoded, not JSON.
    let form_body = format!(
        "response_type=code&client_id={}&redirect_uri={}&scope={}&state={}&code_challenge={}&code_challenge_method=S256",
        urlencode(&client_id),
        urlencode("https://app.example.com/callback"),
        urlencode("openid profile email"),
        urlencode("test-state-123"),
        urlencode("E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"),
    );
    let par_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/oauth/par")
                .header("content-type", "application/x-www-form-urlencoded")
                .body(Body::from(form_body))
                .unwrap(),
        )
        .await
        .unwrap();

    // PAR should succeed and return a request_uri.
    if !par_resp.status().is_success() {
        let status = par_resp.status();
        let b = axum::body::to_bytes(par_resp.into_body(), 1024 * 1024)
            .await
            .unwrap();
        panic!(
            "PAR failed: {status} - body: {}",
            String::from_utf8_lossy(&b)
        );
    }
    // RFC 9126 - the PAR response is 200 OK (201 was never the contract).
    let par_body = axum::body::to_bytes(par_resp.into_body(), 1024 * 1024)
        .await
        .unwrap();
    let par_json: serde_json::Value = serde_json::from_slice(&par_body).unwrap();
    let request_uri = par_json["request_uri"].as_str().unwrap().to_string();

    // Call /oauth/authorize with the request_uri - should redirect to sign-in
    // with consent_required=true in the URL.
    // RFC 9126 - the authorize request carries client_id + request_uri
    // (SEC- - they must match; the old flow overrode silently).
    let auth_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri(format!(
                    "/oauth/authorize?client_id={}&request_uri={}",
                    urlencode(&client_id),
                    urlencode(&request_uri)
                ))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();

    if auth_resp.status() != StatusCode::FOUND {
        let status = auth_resp.status();
        let b = axum::body::to_bytes(auth_resp.into_body(), 1024 * 1024)
            .await
            .unwrap();
        panic!(
            "authorize failed: {status} - body: {}",
            String::from_utf8_lossy(&b)
        );
    }
    assert_eq!(auth_resp.status(), StatusCode::FOUND);
    let location = auth_resp
        .headers()
        .get("location")
        .unwrap()
        .to_str()
        .unwrap();
    assert!(
        location.contains("consent_required=true"),
        "redirect URL should contain consent_required=true: {location}"
    );
}

#[tokio::test]
async fn consent_bypass_client_consent_required_false_skips_consent() {
    // Register a first-party client with consent_required = false.
    // The /oauth/authorize redirect URL should include consent_required=false.
    let Some((app, _pool)) = spawn_server().await else {
        return;
    };

    let dcr_body = serde_json::json!({
        "client_name": format!("test-consent-false-{}", uuid::Uuid::new_v4().simple()),
        "redirect_uris": ["https://app.example.com/callback"],
        "grant_types": ["authorization_code", "refresh_token"],
        "response_types": ["code"],
        "token_endpoint_auth_method": "none",
        "scope": "openid profile email",
        "application_type": "web",
        "consent_required": false,
    });

    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/oauth/register")
                .header("content-type", "application/json")
                .body(Body::from(serde_json::to_vec(&dcr_body).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(resp.status(), StatusCode::CREATED);
    let body = axum::body::to_bytes(resp.into_body(), 1024 * 1024)
        .await
        .unwrap();
    let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(json["consent_required"], false);
    let client_id = json["client_id"].as_str().unwrap().to_string();

    // PAR request - RFC 9126 form-encoded (not JSON).
    let form_body = format!(
        "response_type=code&client_id={}&redirect_uri={}&scope={}&state={}&code_challenge={}&code_challenge_method=S256",
        urlencode(&client_id),
        urlencode("https://app.example.com/callback"),
        urlencode("openid profile email"),
        urlencode("test-state-123"),
        urlencode("E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"),
    );
    let par_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/oauth/par")
                .header("content-type", "application/x-www-form-urlencoded")
                .body(Body::from(form_body))
                .unwrap(),
        )
        .await
        .unwrap();

    // RFC 9126 - the PAR endpoint answers 201 Created (the resource
    // - the request_uri - was created).
    assert_eq!(par_resp.status(), StatusCode::CREATED);
    let par_body = axum::body::to_bytes(par_resp.into_body(), 1024 * 1024)
        .await
        .unwrap();
    let par_json: serde_json::Value = serde_json::from_slice(&par_body).unwrap();
    let request_uri = par_json["request_uri"].as_str().unwrap().to_string();

    // /oauth/authorize should redirect with consent_required=false. The
    // request carries client_id + request_uri (RFC 9126 - client binding).
    let auth_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri(format!(
                    "/oauth/authorize?client_id={}&request_uri={}",
                    urlencode(&client_id),
                    urlencode(&request_uri)
                ))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(auth_resp.status(), StatusCode::FOUND);
    let location = auth_resp
        .headers()
        .get("location")
        .unwrap()
        .to_str()
        .unwrap();
    assert!(
        location.contains("consent_required=false"),
        "redirect URL should contain consent_required=false: {location}"
    );
}

#[tokio::test]
async fn consent_bypass_dcr_default_is_consent_required() {
    // DCR without consent_required should default to true (safe default).
    let Some((app, _pool)) = spawn_server().await else {
        return;
    };

    let dcr_body = serde_json::json!({
        "client_name": format!("test-consent-default-{}", uuid::Uuid::new_v4().simple()),
        "redirect_uris": ["https://app.example.com/callback"],
        "grant_types": ["authorization_code", "refresh_token"],
        "response_types": ["code"],
        "token_endpoint_auth_method": "none",
        "scope": "openid profile email",
        "application_type": "web",
    });

    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/oauth/register")
                .header("content-type", "application/json")
                .body(Body::from(serde_json::to_vec(&dcr_body).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(resp.status(), StatusCode::CREATED);
    let body = axum::body::to_bytes(resp.into_body(), 1024 * 1024)
        .await
        .unwrap();
    let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
    // Default should be true (consent required).
    assert_eq!(json["consent_required"], true);
}

#[tokio::test]
async fn consent_bypass_dcr_update_applies_new_setting() {
    // Register a client with consent_required = true, then update to false via PUT.
    let Some((app, _pool)) = spawn_server().await else {
        return;
    };

    // Register.
    let dcr_body = serde_json::json!({
        "client_name": format!("test-consent-update-{}", uuid::Uuid::new_v4().simple()),
        "redirect_uris": ["https://app.example.com/callback"],
        "grant_types": ["authorization_code", "refresh_token"],
        "response_types": ["code"],
        "token_endpoint_auth_method": "none",
        "scope": "openid profile email",
        "application_type": "web",
        "consent_required": true,
    });

    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/oauth/register")
                .header("content-type", "application/json")
                .body(Body::from(serde_json::to_vec(&dcr_body).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(resp.status(), StatusCode::CREATED);
    let body = axum::body::to_bytes(resp.into_body(), 1024 * 1024)
        .await
        .unwrap();
    let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(json["consent_required"], true);
    let client_id = json["client_id"].as_str().unwrap().to_string();
    let rat = json["registration_access_token"]
        .as_str()
        .unwrap()
        .to_string();

    // Update consent_required to false.
    let update_body = serde_json::json!({
        "consent_required": false,
    });

    let update_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("PUT")
                .uri(format!("/oauth/register/{}", client_id))
                .header("content-type", "application/json")
                .header("authorization", &format!("Bearer {}", rat))
                .body(Body::from(serde_json::to_vec(&update_body).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(update_resp.status(), StatusCode::OK);
    let update_body = axum::body::to_bytes(update_resp.into_body(), 1024 * 1024)
        .await
        .unwrap();
    let update_json: serde_json::Value = serde_json::from_slice(&update_body).unwrap();
    assert_eq!(update_json["consent_required"], false);
}

/// Simple URL-encoding helper for test query params.
fn urlencode(s: &str) -> String {
    s.chars()
        .map(|c| match c {
            'A'..='Z' | 'a'..='z' | '0'..='9' | '-' | '.' | '_' | '~' => c.to_string(),
            _ => format!("%{:02X}", c as u8),
        })
        .collect()
}

// ── - certificate-bound DCR scope gate (auth design
// target state) ─────────────────────────────────────────────────────────

/// POST /oauth/register with `client_credentials` + platform scopes and a
/// certificate CN that has NO grant row: rejected with 400 (fail-closed -
/// tests provision exactly what they exercise).
#[tokio::test]
async fn dcr_m2m_platform_scope_rejected_without_grant() {
    let Some((app, _pool, _state)) = spawn_server_with_state().await else {
        return;
    };
    let dcr_body = serde_json::json!({
        "client_name": format!("gate-test-{}", uuid::Uuid::new_v4().simple()),
        "grant_types": ["client_credentials"],
        "token_endpoint_auth_method": "self_signed_tls_client_auth",
        "scope": "sentin8:sys:instances:read sentin8:flow:write",
    });
    // The TLS layer injects the thumbprint only for CA-verified certs; the
    // Subject CN here names a workload with NO grant row → gate rejects.
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/oauth/register")
                .header("content-type", "application/json")
                .header("x-sentin8-client-cert-thumbprint", "ungranted-cert-thumb")
                .header("x-sentin8-client-cert-subject", "gate-test")
                .body(Body::from(serde_json::to_vec(&dcr_body).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(
        resp.status(),
        StatusCode::BAD_REQUEST,
        "workload without a grant row must be rejected"
    );
}

/// POST /oauth/register with `client_credentials` + platform scopes and a
/// cert whose CN HAS a grant row → accepted. The test seeds its own grant
/// row (no scout rows, no env fallback - is fail-closed in every
/// environment; tests provision exactly what they exercise).
#[tokio::test]
async fn dcr_m2m_platform_scope_granted_thumbprint_accepted() {
    let Some((app, _pool, _state)) = spawn_server_with_state().await else {
        return;
    };
    // Seed a grant row for this test's workload CN (unique per run). The
    // grant is keyed by service_name - the cert Subject CN the gate matches.
    // SEEDING, not what the test exercises: the service role holds
    // SELECT-only on auth.m2m_scope_grants by design (the gate reads; rows
    // are provisioned by `vertical enroll`), so the fixture uses the
    // superuser DSN (DATABASE_URL) - never the harness pool.
    let workload = format!("gate-granted-{}", uuid::Uuid::new_v4().simple());
    let scopes: Vec<String> = vec!["sentin8:sys:instances:read".into()];
    let super_dsn = std::env::var("DATABASE_URL")
        .or_else(|_| std::env::var("SENTIN8_TEST_FIXTURE_DSN"))
        .unwrap_or_else(|_| "postgres://sentin8@localhost:5432/sentin8".into());
    let fixture_pool = sqlx::PgPool::connect(&super_dsn)
        .await
        .expect("connect fixture pool (superuser DSN)");
    sqlx::query(
        r#"INSERT INTO auth.m2m_scope_grants
             (service_name, allowed_scopes)
           VALUES ($1, $2)
           ON CONFLICT (service_name) DO UPDATE SET
             allowed_scopes = EXCLUDED.allowed_scopes"#,
    )
    .bind(&workload)
    .bind(&scopes)
    .execute(&fixture_pool)
    .await
    .expect("seed grant row");

    let dcr_body = serde_json::json!({
        "client_name": workload,
        "grant_types": ["client_credentials"],
        "token_endpoint_auth_method": "self_signed_tls_client_auth",
        "self_signed_tls_client_auth_thumbprint": format!("thumb-{}", uuid::Uuid::new_v4().simple()),
        "scope": "sentin8:sys:instances:read",
    });
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/oauth/register")
                .header("content-type", "application/json")
                .header(
                    "x-sentin8-client-cert-thumbprint",
                    format!("granted-thumb-{}", uuid::Uuid::new_v4().simple()),
                )
                .header(
                    "x-sentin8-client-cert-subject",
                    // The TLS layer reports the full CN - Acme mints
                    // `CN=m2m-{workload}`; the gate strips the reserved
                    // `m2m-` prefix before matching the grant row.
                    format!("m2m-{workload}"),
                )
                .body(Body::from(serde_json::to_vec(&dcr_body).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(
        resp.status(),
        StatusCode::CREATED,
        "granted workload CN must admit the granted scope set"
    );

    // Cleanup via the SAME superuser identity (the pool role can't DELETE).
    let _ = sqlx::query("DELETE FROM auth.m2m_scope_grants WHERE service_name = $1")
        .bind(&workload)
        .execute(
            &sqlx::PgPool::connect(&super_dsn)
                .await
                .expect("connect fixture pool (cleanup)"),
        )
        .await;
}

/// POST /oauth/register with `client_credentials` + platform scopes and NO
/// certificate → rejected (fail-closed everywhere; there is no env fallback).
#[tokio::test]
async fn dcr_m2m_platform_scope_rejected_certless() {
    let Some((app, _pool, _state)) = spawn_server_with_state().await else {
        return;
    };
    let dcr_body = serde_json::json!({
        "client_name": format!("gate-certless-{}", uuid::Uuid::new_v4().simple()),
        "grant_types": ["client_credentials"],
        "token_endpoint_auth_method": "self_signed_tls_client_auth",
        "scope": "sentin8:sys:instances:read",
    });
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/oauth/register")
                .header("content-type", "application/json")
                .body(Body::from(serde_json::to_vec(&dcr_body).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(
        resp.status(),
        StatusCode::BAD_REQUEST,
        "cert-less M2M registration with platform scopes must be rejected"
    );
}

/// PUT /oauth/register/{id} on an M2M-only client requesting a scope that is
/// NOT in the certificate's grant → rejected (closes the RFC 7592 escalation
/// route: register OIDC-only, then PUT platform scopes on).
#[tokio::test]
async fn dcr_m2m_update_scope_escalation_rejected() {
    let Some((app, _pool, _state)) = spawn_server_with_state().await else {
        return;
    };
    // 1. Register an OIDC-only interactive client (no gate - baseline only).
    let dcr_body = serde_json::json!({
        "client_name": format!("escalate-{}", uuid::Uuid::new_v4().simple()),
        "redirect_uris": ["https://app.example.com/callback"],
        "grant_types": ["authorization_code", "refresh_token"],
        "response_types": ["code"],
        "token_endpoint_auth_method": "none",
        "scope": "openid profile email",
    });
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/oauth/register")
                .header("content-type", "application/json")
                .body(Body::from(serde_json::to_vec(&dcr_body).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::CREATED);
    let body = axum::body::to_bytes(resp.into_body(), 1024 * 1024)
        .await
        .unwrap();
    let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
    let client_id = json["client_id"].as_str().unwrap().to_string();
    let rat = json["registration_access_token"]
        .as_str()
        .unwrap()
        .to_string();

    // 2. PUT grant_types → client_credentials + platform scopes. The merged
    // client is now M2M-only with platform scopes → the gate must fire.
    let update_body = serde_json::json!({
        "grant_types": ["client_credentials"],
        "token_endpoint_auth_method": "self_signed_tls_client_auth",
        "scope": "openid profile email sentin8:sys:instances:read",
    });
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("PUT")
                .uri(format!("/oauth/register/{client_id}"))
                .header("content-type", "application/json")
                .header("authorization", format!("Bearer {rat}"))
                .header("x-sentin8-client-cert-thumbprint", "ungranted-cert-thumb")
                .body(Body::from(serde_json::to_vec(&update_body).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(
        resp.status(),
        StatusCode::BAD_REQUEST,
        "PUT escalation to platform scopes without a grant must be rejected"
    );
}

/// POST /oauth/register interactive client with platform scopes in `scope`:
/// NOT gated (interactive clients keep the RFC 7591 default - the scopes are
/// recorded but the client cannot use them without a user grant flow).
#[tokio::test]
async fn dcr_interactive_client_platform_scope_not_gated() {
    let Some((app, _pool, _state)) = spawn_server_with_state().await else {
        return;
    };
    let dcr_body = serde_json::json!({
        "client_name": format!("interactive-{}", uuid::Uuid::new_v4().simple()),
        "redirect_uris": ["https://app.example.com/callback"],
        "grant_types": ["authorization_code", "refresh_token"],
        "response_types": ["code"],
        "token_endpoint_auth_method": "none",
        "scope": "openid profile email sentin8:app:store:read",
    });
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/oauth/register")
                .header("content-type", "application/json")
                .body(Body::from(serde_json::to_vec(&dcr_body).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(
        resp.status(),
        StatusCode::CREATED,
        "interactive clients are not mTLS-gated (body: {})",
        axum::body::to_bytes(resp.into_body(), 1024 * 1024)
            .await
            .map(|b| String::from_utf8_lossy(&b).to_string())
            .unwrap_or_else(|e| format!("<body read failed: {e}>"))
    );
}

/// Seed the test engine with the same enforced scope-mirror set the enroll
/// path seeds for sentin8:auth (mirrors production: without it the
/// fail-closed empty-env deny rejects every admin request).
fn seeded_auth_engine() -> std::sync::Arc<sentin8_auth_server::policy::Engine> {
    use sentin8::shield::{PolicyMode, PolicyOrigin, PolicySetRecord};
    let engine = sentin8_auth_server::policy::Engine::new("sentin8:auth");
    let record = PolicySetRecord {
        id: uuid::Uuid::nil(),
 // The engine evaluates per-request env - seed under the SYSTEM env
 // (the env admin tokens in these tests carry).
        env_id: uuid::Uuid::parse_str("00000000-0000-0000-0000-000000000002")
            .expect("static uuid"),
        service: "sentin8:auth".into(),
        policy_set_name: "scope-mirror".into(),
        description: String::new(),
        policies: concat!(
            "permit(principal, action == Action::\"sentin8:auth:admin:read\", resource) when { principal.scopes.contains(\"sentin8:auth:admin:read\") };\n",
            "permit(principal, action == Action::\"sentin8:auth:admin:write\", resource) when { principal.scopes.contains(\"sentin8:auth:admin:write\") };\n",
            "permit(principal, action == Action::\"sentin8:auth:admin:read\", resource) when { principal.scopes.contains(\"sentin8:dash:admin\") };\n",
            "permit(principal, action == Action::\"sentin8:auth:admin:write\", resource) when { principal.scopes.contains(\"sentin8:dash:admin\") };\n",
            "permit(principal, action == Action::\"sentin8:auth:admin:read\", resource) when { principal.scopes.contains(\"sentin8:sys:admin\") };\n",
            "permit(principal, action == Action::\"sentin8:auth:admin:write\", resource) when { principal.scopes.contains(\"sentin8:sys:admin\") };\n",
            "permit(principal, action == Action::\"sentin8:auth:admin:read\", resource) when { principal.scopes.contains(\"sentin8:sys:org:admin\") };\n",
            "permit(principal, action == Action::\"sentin8:auth:admin:write\", resource) when { principal.scopes.contains(\"sentin8:sys:org:admin\") };\n",
            "permit(principal, action == Action::\"sentin8:auth:admin:read\", resource) when { principal.scopes.contains(\"sentin8:sys:env:admin\") };\n",
            "permit(principal, action == Action::\"sentin8:auth:admin:write\", resource) when { principal.scopes.contains(\"sentin8:sys:env:admin\") };",
        ).to_string(),
        schema: None,
        origin: PolicyOrigin::Platform,
        mode: PolicyMode::Enforced,
        version: 1,
        enabled: true,
    };
    engine.upsert(record).expect("seed auth scope-mirror set");
    std::sync::Arc::new(engine)
}

/// MFA-SYNC (auth DESIGN §3 "Session pending-MFA contract"): for a
/// TOTP-enrolled user, the password step yields `needs_mfa` + a
/// `pending_token_id` whose session row is `pending_mfa` - it is NOT a
/// session. Until the TOTP challenge is consumed:
///   - `/device/verify` with the pending token answers 401 `mfa required`
///     (a password alone can never approve a device);
///   - after the TOTP step the SAME token decides devices normally.
#[tokio::test]
async fn mfa_pending_session_cannot_approve_device_until_totp_consumed() {
    let Some((app, _pool)) = spawn_server().await else {
        return;
    };

    // 1. Create + fully sign in a user, then enroll and ACTIVATE a TOTP
    //    factor (the enrollment flow's own verify activates the factor).
    let email = format!(
        "devmfa_{}@test.local.sentin8.dev",
        uuid::Uuid::new_v4().simple()
    );
    let signup_body = serde_json::json!({
        "email": email,
        "password": "test_password_123",
    });
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/sign-up")
                .header("content-type", "application/json")
                .header("x-forwarded-for", unique_ip())
                .body(Body::from(serde_json::to_vec(&signup_body).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::CREATED);
    let signin_body = serde_json::json!({ "email": email, "password": "test_password_123" });
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/sign-in")
                .header("content-type", "application/json")
                .header("x-forwarded-for", unique_ip())
                .body(Body::from(serde_json::to_vec(&signin_body).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let bytes = axum::body::to_bytes(resp.into_body(), 64 * 1024)
        .await
        .unwrap();
    let signin: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    let enroll_session = signin["token"].as_str().unwrap().to_string();

    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/mfa/enroll")
                .header("content-type", "application/json")
                .header("authorization", format!("Bearer {enroll_session}"))
                .body(Body::from("{}"))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let bytes = axum::body::to_bytes(resp.into_body(), 64 * 1024)
        .await
        .unwrap();
    let enroll: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    let secret_b32 = enroll["secret"].as_str().expect("secret").to_string();
    let factor_id = enroll["factor_id"].as_str().unwrap().to_string();

    let code = support::mk_totp_code(&secret_b32);
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/mfa/verify")
                .header("content-type", "application/json")
                .header("authorization", format!("Bearer {enroll_session}"))
                .body(Body::from(
                    serde_json::to_vec(&serde_json::json!({
                        "factor_id": factor_id,
                        "code": code,
                    }))
                    .unwrap(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(
        resp.status(),
        StatusCode::OK,
        "enrollment verify activates the factor"
    );

    // 2. Sign in again - the ACTIVE factor now holds the session pending.
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/sign-in")
                .header("content-type", "application/json")
                .header("x-forwarded-for", unique_ip())
                .body(Body::from(serde_json::to_vec(&signin_body).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let bytes = axum::body::to_bytes(resp.into_body(), 64 * 1024)
        .await
        .unwrap();
    let held: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(
        held["status"], "needs_mfa",
        "TOTP user sign-in must be held: {held}"
    );
    let pending_token = held["pending_token_id"]
        .as_str()
        .expect("pending_token_id")
        .to_string();

    // 3. Start a device flow and try to approve with the PENDING token -
    //    must answer 401 mfa required (the MFA bypass via the device
    //    grant is closed).
    let form = "client_id=sentin8-cli&scope=openid";
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/oauth/device")
                .header("content-type", "application/x-www-form-urlencoded")
                .body(Body::from(form.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let bytes = axum::body::to_bytes(resp.into_body(), 64 * 1024)
        .await
        .unwrap();
    let device: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    let user_code = device["user_code"].as_str().unwrap().to_string();

    let approve_body = serde_json::json!({ "user_code": user_code, "action": "approve" });
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/device/verify")
                .header("content-type", "application/json")
                .header("authorization", format!("Bearer {pending_token}"))
                .body(Body::from(serde_json::to_vec(&approve_body).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(
        resp.status(),
        StatusCode::UNAUTHORIZED,
        "a pending-MFA session must not decide a device"
    );
    let bytes = axum::body::to_bytes(resp.into_body(), 64 * 1024)
        .await
        .unwrap();
    let text = String::from_utf8_lossy(&bytes);
    assert!(
        text.contains("mfa required"),
        "expected the actionable mfa-required answer, got: {text}"
    );

    // 4. Consume the TOTP challenge with the SAME pending token - the
    //    session activates, and the decision now succeeds.
    let code = support::mk_totp_code(&secret_b32);
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/mfa/verify")
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::to_vec(&serde_json::json!({
                        "pending_token_id": pending_token,
                        "code": code,
                    }))
                    .unwrap(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(
        resp.status(),
        StatusCode::OK,
        "TOTP consumption activates the session"
    );

    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/device/verify")
                .header("content-type", "application/json")
                .header("authorization", format!("Bearer {pending_token}"))
                .body(Body::from(serde_json::to_vec(&approve_body).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(
        resp.status(),
        StatusCode::OK,
        "the ACTIVATED session decides the device normally"
    );
    let bytes = axum::body::to_bytes(resp.into_body(), 64 * 1024)
        .await
        .unwrap();
    let decided: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(decided["status"], "approved");
}

/// Sign-up is a per-client policy: a client registered with
/// `allow_signup = false` (the employee-app posture) refuses a
/// self-registration that names it, and the client's display metadata
/// carries the flag so the hosted UI can hide the door.
#[tokio::test]
async fn sign_up_refused_for_client_without_signup() {
    let Some((app, _pool)) = spawn_server().await else {
        return;
    };

    let dcr_body = serde_json::json!({
        "client_name": format!("test-no-signup-{}", uuid::Uuid::new_v4().simple()),
        "redirect_uris": ["https://staff.example.com/auth/callback"],
        "grant_types": ["authorization_code", "refresh_token"],
        "response_types": ["code"],
        "token_endpoint_auth_method": "none",
        "scope": "openid profile email",
        "application_type": "web",
        "allow_signup": false,
    });
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/oauth/register")
                .header("content-type", "application/json")
                .body(Body::from(serde_json::to_vec(&dcr_body).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::CREATED);
    let body = axum::body::to_bytes(resp.into_body(), 1024 * 1024)
        .await
        .unwrap();
    let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(
        json["allow_signup"], false,
        "the registration echoes the flag"
    );
    let client_id = json["client_id"].as_str().unwrap().to_string();

    // The display metadata carries the flag so the hosted UI hides Sign up.
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri(format!(
                    "/v1/auth/client/display?client_id={}",
                    urlencode(&client_id)
                ))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let body = axum::body::to_bytes(resp.into_body(), 1024 * 1024)
        .await
        .unwrap();
    let display: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(display["allow_signup"], false);

    // A sign-up naming that client is refused - the hidden link is not the
    // only guard.
    let email = format!(
        "signup_denied_{}@test.local.sentin8.dev",
        uuid::Uuid::new_v4().simple()
    );
    let signup_body = serde_json::json!({
        "email": email,
        "password": "test_password_123",
        "client_id": client_id,
    });
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/sign-up")
                .header("content-type", "application/json")
                .header("x-forwarded-for", unique_ip())
                .body(Body::from(serde_json::to_vec(&signup_body).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(
        resp.status(),
        StatusCode::FORBIDDEN,
        "a client that does not admit sign-up must refuse the self-registration"
    );
}

/// A client registered with `allow_signup` absent keeps the historical
/// behaviour: self-registration naming it is allowed.
#[tokio::test]
async fn sign_up_allowed_for_default_client() {
    let Some((app, _pool)) = spawn_server().await else {
        return;
    };

    let dcr_body = serde_json::json!({
        "client_name": format!("test-signup-default-{}", uuid::Uuid::new_v4().simple()),
        "redirect_uris": ["https://customer.example.com/auth/callback"],
        "grant_types": ["authorization_code", "refresh_token"],
        "response_types": ["code"],
        "token_endpoint_auth_method": "none",
        "scope": "openid profile email",
        "application_type": "web",
    });
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/oauth/register")
                .header("content-type", "application/json")
                .body(Body::from(serde_json::to_vec(&dcr_body).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::CREATED);
    let body = axum::body::to_bytes(resp.into_body(), 1024 * 1024)
        .await
        .unwrap();
    let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(json["allow_signup"], true);
    let client_id = json["client_id"].as_str().unwrap().to_string();

    let email = format!(
        "signup_allowed_{}@test.local.sentin8.dev",
        uuid::Uuid::new_v4().simple()
    );
    let signup_body = serde_json::json!({
        "email": email,
        "password": "test_password_123",
        "first_name": "Test",
        "last_name": "User",
        "client_id": client_id,
    });
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/sign-up")
                .header("content-type", "application/json")
                .header("x-forwarded-for", unique_ip())
                .body(Body::from(serde_json::to_vec(&signup_body).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(
        resp.status(),
        StatusCode::CREATED,
        "a default client still admits self-registration"
    );
}

/// The hosted sign-up door is refused at /oauth/authorize for a client that
/// does not admit self-registration: `?screen_hint=signup` answers 403 with
/// the unavailable notice instead of redirecting to the sign-up page.
#[tokio::test]
async fn authorize_screen_hint_signup_refused_for_client_without_signup() {
    let Some((app, _pool)) = spawn_server().await else {
        return;
    };

    let dcr_body = serde_json::json!({
        "client_name": format!("test-staff-authorize-{}", uuid::Uuid::new_v4().simple()),
        "redirect_uris": ["https://staff.example.com/auth/callback"],
        "grant_types": ["authorization_code", "refresh_token"],
        "response_types": ["code"],
        "token_endpoint_auth_method": "none",
        "scope": "openid profile email",
        "application_type": "web",
        "allow_signup": false,
    });
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/oauth/register")
                .header("content-type", "application/json")
                .body(Body::from(serde_json::to_vec(&dcr_body).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::CREATED);
    let body = axum::body::to_bytes(resp.into_body(), 1024 * 1024)
        .await
        .unwrap();
    let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
    let client_id = json["client_id"].as_str().unwrap().to_string();

    // PAR first when the env profile requires it; either way the authorize
    // step carries `screen_hint=signup`.
    let form_body = format!(
        "response_type=code&client_id={}&redirect_uri={}&scope={}&state={}&code_challenge={}&code_challenge_method=S256",
        urlencode(&client_id),
        urlencode("https://staff.example.com/auth/callback"),
        urlencode("openid profile email"),
        urlencode("test-state-staff"),
        urlencode("E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"),
    );
    let par_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/oauth/par")
                .header("content-type", "application/x-www-form-urlencoded")
                .body(Body::from(form_body))
                .unwrap(),
        )
        .await
        .unwrap();
    let par_body = axum::body::to_bytes(par_resp.into_body(), 1024 * 1024)
        .await
        .unwrap();
    let par_json: serde_json::Value = serde_json::from_slice(&par_body).unwrap();
    let request_uri = par_json["request_uri"].as_str().unwrap().to_string();

    let auth_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri(format!(
                    "/oauth/authorize?client_id={}&request_uri={}&screen_hint=signup",
                    urlencode(&client_id),
                    urlencode(&request_uri)
                ))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(
        auth_resp.status(),
        StatusCode::FORBIDDEN,
        "screen_hint=signup must be refused for a client that does not admit sign-up"
    );
    let notice = axum::body::to_bytes(auth_resp.into_body(), 1024 * 1024)
        .await
        .unwrap();
    let notice = String::from_utf8_lossy(&notice);
    assert!(
        notice.contains("Sign-up is not available"),
        "the refusal renders the unavailable notice: {notice}"
    );
}
