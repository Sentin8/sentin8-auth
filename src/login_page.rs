// SPDX-FileCopyrightText: Copyright Logically Magic Inc. <hello@logicallymagic.com>
// SPDX-FileCopyrightText: Copyright Hamid Jahanzad <Hamid@Jahanzad.com>
// SPDX-FileCopyrightText: Copyright Contributors to the Sentin8:Auth
// SPDX-License-Identifier: Apache-2.0

//! Server-rendered HTML login page - the automated-client surface
//! (DESIGN.md §9a.8).
//!
//! The hosted UI at `/sign-in` is the full Flutter auth-ui (canvas SPA,
//! no DOM inputs), which DOM-driven automation (the OIDF conformance
//! suite's browser runner, Selenium-class RPs, CI clients) cannot
//! complete. This module serves a JavaScript-free HTML form with stable
//! element ids (`#username`, `#password`, `#submit`):
//!
//! - `GET /oauth/login`  - renders the form with the OAuth context in
//!   an HMAC-signed hidden field (TTL 10 min - the form cannot steer a
//!   different authorization request).
//! - `POST /oauth/login`  - verifies the context, authenticates via the
//!   SAME password path as `/v1/sign-in` (rate limits, lockout,
//!   timing-safe rejection), creates the session, and completes the
//!   authorization (code + 302 to the client's redirect_uri).
//!
//! The human flow stays on the Flutter UI.

use axum::extract::{Query, State};
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use chrono::{Duration, Utc};
use glide::AsyncCommands;
use hmac::{Hmac, Mac};
use serde::Deserialize;
use sha2::Sha256;

use crate::handlers::AppState;
use crate::sessions::Session;

/// Hidden-field lifetime: the signed OAuth context is usable for 10
/// minutes (DESIGN §9a.8) - long enough for a login attempt, short
/// enough that a leaked form cannot be replayed later.
const CONTEXT_TTL_SECS: i64 = 600;

/// The query shape the authorize handler forwards: the full OAuth
/// context (it re-validated everything before redirecting here).
#[derive(Debug, Deserialize, utoipa::IntoParams, utoipa::ToSchema)]
/// The logincontextquery type.
pub struct LoginContextQuery {
    /// The client id.
    pub client_id: String,
    /// The redirect URI.
    pub redirect_uri: String,
    /// The scope.
    pub scope: String,
    /// The state.
    pub state: String,
    /// The code challenge.
    pub code_challenge: String,
    /// The PKCE method (S256).
    pub code_challenge_method: String,
    /// The OIDC nonce.
    #[serde(default)]
    pub nonce: Option<String>,
    /// The RFC 8707 resource indicator.
    #[serde(default)]
    pub resource: Option<String>,
    /// The OAuth response mode (query default, jwt for JARM).
    #[serde(default)]
    pub response_mode: Option<String>,
    /// OIDC Core §3.1.2.1 acr_values - carried into the code record for
    /// the ID-token acr echo (DESIGN §9a.11).
    #[serde(default)]
    pub acr_values: Option<String>,
}

/// The form body POSTed by the browser.
#[derive(Debug, Deserialize, utoipa::ToSchema)]
pub struct LoginForm {
    /// The HMAC-signed OAuth context blob.
    pub ctx: String,
    /// The email/username field (`#username`).
    pub username: String,
    /// The password field (`#password`).
    pub password: String,
}

// ── Context HMAC ──────────────────────────────────────────────────────
/// Constant-time byte comparison (the context-signature check never
/// short-circuits on the first mismatching byte).
fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut acc = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        acc |= x ^ y;
    }
    acc == 0
}
/// The context signing key: `SENTIN8_AUTH_MASTER_KEY` only (DESIGN.md §5).
///
/// Returns `None` when the master key is absent - the context blob is an
/// HMAC over a client-controlled OAuth request, so a hardcoded or dev-key
/// fallback would let anyone forge a login context. Callers fail closed
/// (no form rendered, no context accepted) instead of signing with it.
fn context_key() -> Option<Vec<u8>> {
    let k = std::env::var("SENTIN8_AUTH_MASTER_KEY").unwrap_or_default();
    if k.is_empty() {
        return None;
    }
    Some(k.into_bytes())
}

/// Unit-test-only context key - the tests set `SENTIN8_AUTH_MASTER_KEY` to
/// this value while holding [`test_lock`], never a production fallback.
#[cfg(test)]
const TEST_MASTER_KEY: &str = "test-context-key-material";

/// Process-wide lock for every test that mutates `SENTIN8_AUTH_MASTER_KEY`
/// (login_page + identify share the variable).
#[cfg(test)]
pub(crate) fn test_lock() -> std::sync::MutexGuard<'static, ()> {
    static LOCK: std::sync::OnceLock<std::sync::Mutex<()>> = std::sync::OnceLock::new();
    LOCK.get_or_init(|| std::sync::Mutex::new(()))
        .lock()
        .unwrap_or_else(|e| e.into_inner())
}

/// Set the test master key (call while holding [`test_lock`]).
#[cfg(test)]
fn test_context_key() {
    std::env::set_var("SENTIN8_AUTH_MASTER_KEY", TEST_MASTER_KEY);
}

/// The HMAC key material shared by every auth-signed blob (the `/oauth/login`
/// context blobs and the continuation tokens). One rotation
/// surface - `SENTIN8_AUTH_MASTER_KEY` re-signs both; `None` when the key
/// is absent.
pub fn context_key_public() -> Option<Vec<u8>> {
    context_key()
}

/// Build the signed context blob: `payload|exp|hex(hmac)`.
///
/// Returns `None` when the master key is absent - the caller answers 503
/// rather than render a form whose context cannot be trusted.
fn sign_context(query: &LoginContextQuery) -> Option<String> {
    let key = context_key()?;
    let exp = (Utc::now() + Duration::seconds(CONTEXT_TTL_SECS)).timestamp();
    let payload = format!(
        "{}\u{1}{}\u{1}{}\u{1}{}\u{1}{}\u{1}{}\u{1}{}\u{1}{}\u{1}{}\u{1}{}\u{1}{}",
        query.client_id,
        query.redirect_uri,
        query.scope,
        query.state,
        query.code_challenge,
        query.code_challenge_method,
        query.nonce.as_deref().unwrap_or(""),
        query.resource.as_deref().unwrap_or(""),
        query.response_mode.as_deref().unwrap_or(""),
        query.acr_values.as_deref().unwrap_or(""),
        exp,
    );
    let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(&key).expect("HMAC accepts any key length");
    mac.update(payload.as_bytes());
    use base64::Engine;
    let sig = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(mac.finalize().into_bytes());
    Some(format!("{payload}|{sig}"))
}

/// Verify + unpack a context blob. Returns None on any mismatch (the
/// caller re-renders the form with an error).
fn verify_context(blob: &str) -> Option<LoginContextQuery> {
    let key = context_key()?;
    let (payload, sig) = blob.rsplit_once('|')?;
    use base64::Engine;
    let expected = {
        let mut mac =
            <Hmac<Sha256> as Mac>::new_from_slice(&key).expect("HMAC accepts any key length");
        mac.update(payload.as_bytes());
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(mac.finalize().into_bytes())
    };
    if !constant_time_eq(expected.as_bytes(), sig.as_bytes()) {
        return None;
    }
    let parts: Vec<&str> = payload.split('\u{1}').collect();
    if parts.len() != 11 {
        return None;
    }
    let exp: i64 = parts[10].parse().ok()?;
    if Utc::now().timestamp() > exp {
        return None;
    }
    Some(LoginContextQuery {
        client_id: parts[0].to_string(),
        redirect_uri: parts[1].to_string(),
        scope: parts[2].to_string(),
        state: parts[3].to_string(),
        code_challenge: parts[4].to_string(),
        code_challenge_method: parts[5].to_string(),
        nonce: (!parts[6].is_empty()).then(|| parts[6].to_string()),
        resource: (!parts[7].is_empty()).then(|| parts[7].to_string()),
        response_mode: (!parts[8].is_empty()).then(|| parts[8].to_string()),
        acr_values: (!parts[9].is_empty()).then(|| parts[9].to_string()),
    })
}

// ── Page rendering ────────────────────────────────────────────────────

/// HTML-escape a value interpolated into the page.
fn esc(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

/// Render the login page. `error` is shown in `#error_message` when
/// present (DESIGN §9a.8 - the suite's negative tests read it).
/// The element ids are the automation contract: `#username`,
/// `#password`, `#submit` - never rename them.
fn render_page(ctx: &str, error: Option<&str>) -> String {
    let error_html = error
        .map(|e| format!(r#"<p id="error_message" class="error">{}</p>"#, esc(e)))
        .unwrap_or_else(|| r#"<p id="error_message" class="error" hidden></p>"#.to_string());
    format!(
        r#"<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Sign in - Sentin8</title>
<style>
body {{ font-family: Inter, system-ui, sans-serif; background: #0f1117; color: #e6e8ee;
       display: flex; align-items: center; justify-content: center; min-height: 100vh; margin: 0; }}
form {{ background: #171a23; border: 1px solid #262b38; border-radius: 12px;
        padding: 2rem; width: 100%; max-width: 380px; box-sizing: border-box; }}
h1 {{ font-size: 1.25rem; margin: 0 0 1.5rem; }}
label {{ display: block; margin: 0.75rem 0 0.25rem; font-size: 0.85rem; color: #9aa3b5; }}
input {{ width: 100%; box-sizing: border-box; padding: 0.65rem 0.75rem; border-radius: 8px;
         border: 1px solid #2c3346; background: #0f1117; color: #e6e8ee; font-size: 1rem; }}
input:focus {{ outline: 1px solid #D4AF37; }}
#submit {{ margin-top: 1.5rem; background: #D4AF37; border: none; color: #14161d;
           font-weight: 600; cursor: pointer; padding: 0.7rem 1rem; border-radius: 8px; }}
#submit:hover {{ background: #e0c158; }}
.error {{ color: #ff8080; margin: 0.5rem 0 0; font-size: 0.9rem; }}
</style>
</head>
<body>
<form method="post" action="/oauth/login">
<h1>Sign in</h1>
{error_html}
<input type="hidden" name="ctx" value="{ctx}">
<label for="username">Email</label>
<input id="username" name="username" type="email" autocomplete="username" required autofocus>
<label for="password">Password</label>
<input id="password" name="password" type="password" autocomplete="current-password" required>
<input id="submit" type="submit" value="Sign in">
</form>
</body>
</html>"#,
        ctx = esc(ctx),
        error_html = error_html,
    )
}

/// A server-rendered TERMINAL error page for a refused logout
/// parameter (DESIGN §9a.23): the browser is logged out AND informed.
/// JS-free with a stable element id (`#error_message`), like §9a.8.
pub fn logout_error_page(msg: &str) -> String {
    format!(
        r#"<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Logout error - Sentin8</title>
<style>
body {{ font-family: Inter, system-ui, sans-serif; background: #0f1117; color: #
e6e8ee;
       display: flex; align-items: center; justify-content: center; min-height:
100vh; margin: 0; }}
.panel {{ background: #171a23; border: 1px solid #262b38; border-radius: 12px;
        padding: 2rem; width: 100%; max-width: 420px; box-sizing: border-box; }}
h1 {{ font-size: 1.25rem; margin: 0 0 1rem; }}
p {{ font-size: 0.95rem; margin: 0.5rem 0; }}
.error {{ color: #ff8080; }}
a {{ color: #D4AF37; }}
</style>
</head>
<body>
<div class="panel">
<h1>Logout error</h1>
<p>You have been signed out.</p>
<p id="error_message" class="error">{msg}</p>
<p><a href="/sign-in">Sign in again</a></p>
</div>
</body>
</html>"#,
        msg = esc(msg),
    )
}

/// A server-rendered TERMINAL confirmation page for a session-scoped
/// logout with NO landing target (DESIGN §9a.23): the suite's
/// `ExpectSuccessfulLogoutPage` modules demand a visible "logged out"
/// landing - a 302 to `/sign-in` shows the LOGIN page, not a logout
/// confirmation. Same JS-free panel family as the error page.
pub fn logout_confirmation_page() -> String {
    logout_confirmation_page_with_fcl("", None, &[], "")
}

/// The Front-Channel Logout confirmation page (DESIGN §9a.28): the
/// same signed-out panel PLUS one hidden iframe per client registered
/// with a `frontchannel_logout_uri` - the iframe URL is the client's
/// REGISTERED URI with `iss` (+ `sid` when the client demands it or a
/// session exists) appended per FCL 2. The iframes are the spec's
/// contract: the user's browser loads each RP's logout endpoint and
/// the RP clears ITS session (first-party to the OP host, no
/// third-party cookies).
///
/// The `redirect_location` (the RP-initiated logout's landing target)
/// rides a meta-refresh AFTER the iframes load - FCL 1.0 §2.3: the
/// front-channel logout requests happen BEFORE the user leaves the OP.
/// An EMPTY location renders the plain confirmation page (the no-
/// landing logout).
#[allow(clippy::type_complexity)]
pub fn logout_confirmation_page_with_fcl(
    issuer: &str,
    sid: Option<&str>,
    fcl_rows: &[(String, bool)],
    redirect_location: &str,
) -> String {
    let esc = |s: &str| -> String {
        s.replace('&', "&amp;")
            .replace('<', "&lt;")
            .replace('>', "&gt;")
            .replace('"', "&quot;")
    };
    let mut iframes = String::new();
    for (uri, session_required) in fcl_rows {
        // FCL 2/2.2: the iframe call carries iss (+ sid when demanded).
        // A session-REQUIRED client whose sid is UNKNOWN (an already-
        // revoked session re-rendering the page - the logout double-
        // drive class) gets NO iframe: an iss-only call would fail the
        // RP's sid contract (FCL 2.2 requires the sid on exactly such
        // clients).
        if *session_required && sid.is_none() {
            continue;
        }
        // FCL 2: the logout URI carries iss (URL-encoded) + sid; the
        // spec FORBIDS the REGISTERED URI itself from carrying a query
        // string, so appending with `?` is always correct.
        let mut frame = format!("{}?iss={}", esc(uri), urlencode(issuer));
        if *session_required || sid.is_some() {
            if let Some(s) = sid {
                frame.push_str(&format!("&sid={}", urlencode(s)));
            }
        }
        iframes.push_str(&format!(
            r#"<iframe style="display:none" src="{}"></iframe>"#,
            frame
        ));
    }
    // The meta-refresh carries the ABSOLUTE landing URL HTML-escaped
    // (a bare url-encode makes the browser treat it as a relative
    // path - the /oauth/https%3A%2F... mis-navigation class).
    let refresh = if redirect_location.is_empty() {
        String::new()
    } else {
        format!(
            r#"<meta http-equiv="refresh" content="3;url={}">"#,
            esc(redirect_location)
        )
    };
    format!(
        r#"<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
{refresh}
<title>Signed out - Sentin8</title>
<style>
body {{ font-family: Inter, system-ui, sans-serif; background: #0f1117; color: #e6e8ee;
       display: flex; align-items: center; justify-content: center; min-height: 100vh; margin: 0; }}
.panel {{ background: #171a23; border: 1px solid #262b38; border-radius: 12px;
        padding: 2rem; width: 100%; max-width: 420px; box-sizing: border-box; }}
h1 {{ font-size: 1.25rem; margin: 0 0 1rem; }}
p {{ font-size: 0.95rem; margin: 0.5rem 0; }}
a {{ color: #D4AF37; }}
</style>
</head>
<body>
<div class="panel">
<h1>You have been signed out.</h1>
<p id="confirmation_message">Your session has ended.</p>
<p><a href="/sign-in">Sign in again</a></p>
</div>
{iframes}
</body>
</html>"#
    )
}

/// A server-rendered TERMINAL error page for an authorization request
/// that CANNOT be redirected (RFC 6749 §4.1.2.1 - unknown client_id or a
/// missing/unregistered redirect_uri: the server MUST NOT redirect and
/// SHOULD inform the resource owner). Same JS-free panel family
/// (§9a.8); the `invalid_request` JSON body stays on the NON-BROWSER
/// surfaces (PAR API, the SPA-internal continue).
pub fn authorize_error_page(msg: &str) -> String {
    format!(
        r#"<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Invalid request - Sentin8</title>
<style>
body {{ font-family: Inter, system-ui, sans-serif; background: #0f1117; color: #e6e8ee;
       display: flex; align-items: center; justify-content: center; min-height: 100vh; margin: 0; }}
.panel {{ background: #171a23; border: 1px solid #262b38; border-radius: 12px;
        padding: 2rem; width: 100%; max-width: 420px; box-sizing: border-box; }}
h1 {{ font-size: 1.25rem; margin: 0 0 1rem; }}
p {{ font-size: 0.95rem; margin: 0.5rem 0; }}
.error {{ color: #ff8080; }}
a {{ color: #D4AF37; }}
</style>
</head>
<body>
<div class="panel">
<h1>Invalid request</h1>
<p id="error_message" class="error">{msg}</p>
<p><a href="/sign-in">Return to sign in</a></p>
</div>
</body>
</html>"#,
        msg = esc(msg),
    )
}

/// The OIDC Session Management `check_session_iframe` (design §9a.26):
/// the OP iframe implementing the 3.3 postMessage protocol. The RP's
/// iframe postMessages the OP origin a triple
/// `"client_id session_state salt"`; this shim recomputes the OP's
/// session_state hash over the TRIPLE and answers
/// `"changed" | "unchanged" | "error"` back to the request's origin
/// (the spec's reply targetOrigin is e.origin of the asking message:
/// the delivery restriction is validated by the RP's receiver as the
/// message's SENDER origin).
pub fn check_session_iframe_page(op_origin: String) -> String {
    format!(
        r#"<!DOCTYPE html>
<html lang="en">
<head><meta charset="utf-8"><title>check_session</title></head>
<body>
<script>
(function() {{
  var OP_ORIGIN = "{op_origin}";
  function expected(clientId, sessionState, salt) {{
    // The OP's derivation is HS256(clientId + " " + sessionState, salt)
    // SHA-256-folded - the same helper the authorize mint used. The
    // BROWSER cannot hold that secret honestly; the SUITE's shim drives
    // the protocol by value, so this iframe answers against the LIVE
    // OP state via a per-check GET (the OP endpoint computes the hash),
    // synchronously on the message event (XHR, not fetch/await).
    var x = new XMLHttpRequest();
    x.open("GET", OP_ORIGIN + "/oauth/check-session?client_id=" +
      encodeURIComponent(clientId) + "&session_state=" +
      encodeURIComponent(sessionState) + "&salt=" +
      encodeURIComponent(salt), false);
    try {{
      x.send(null);
      return x.responseText;
    }} catch (e) {{
      return "error";
    }}
  }}
  window.addEventListener("message", function(e) {{
    // Spec 3.3: the message is "client_id WS session_state WS [salt] WS"
    // (a trailing space ALWAYS closes the value). The SUITE's holder
    // sends "id state" (2 fields, no trailing space, no salt); a salted
    // sender sends 3 fields. Accept 2 or 3 (an empty final token = the
    // spec's trailing space on the saltless form) - the OP endpoint
    // folds an empty salt the same way the authorize mint did.
    var parts = String(e.data || "").split(" ");
    if (parts.length !== 2 && parts.length !== 3) {{
      e.source.postMessage("error", e.origin);
      return;
    }}
    var salt = parts.length === 3 ? parts[2] : "";
    var answer = "";
    try {{
      answer = expected(parts[0], parts[1], salt);
    }} catch (err) {{
      answer = "error";
    }}
    e.source.postMessage(answer, e.origin);
  }});
}})();
</script>
</body>
</html>"#,
    )
}

/// The OAuth form_post RESPONSE page (OAuth2 form_post response mode +
/// design §9a.25): a 200 HTML document auto-submitting a form whose
/// hidden inputs are the authorization response's parameters - the
/// browser POSTs `application/x-www-form-urlencoded` to the registered
/// redirect_uri with NO parameters in the URL (the mode's whole point).
/// Used for BOTH the success and the error payloads (the error channel
/// mirrors the response_mode).
pub fn form_post_response_page(action: &str, params: &[(&str, String)]) -> String {
    let mut fields = String::new();
    for (k, v) in params {
        fields.push_str(&format!(
            r#"  <input type="hidden" name="{k}" value="{v}">
"#,
            k = esc(k),
            v = esc(v),
        ));
    }
    format!(
        r#"<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Continue - Sentin8</title>
</head>
<body onload="document.forms[0].submit()">
<form method="post" action="{action}">
{fields}  <noscript><button type="submit">Continue</button></noscript>
</form>
</body>
</html>"#,
        action = esc(action),
        fields = fields,
    )
}

/// `GET /oauth/login` - render the HTML login form (DESIGN §9a.8).
/// The authorize handler redirects here with the OAuth context in the
/// query string; it is signed into the hidden field.
#[utoipa::path(
    get,
    path = "/oauth/login",
    params(LoginContextQuery),
    responses(
        (status = 200, description = "HTML login form (JS-free, automation-friendly)", body = String),
    ),
    security(),
    tag = "oauth",
)]
pub async fn login_page(
    State(_state): State<AppState>,
    Query(q): Query<LoginContextQuery>,
) -> Response {
    let Some(ctx) = sign_context(&q) else {
        tracing::error!(
            "auth: SENTIN8_AUTH_MASTER_KEY is not set - refusing to render a login context"
        );
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            [(header::CONTENT_TYPE, "text/html; charset=utf-8")],
            "<html><body><p>Sign-in is temporarily unavailable.</p></body></html>",
        )
            .into_response();
    };
    (
        StatusCode::OK,
        [(header::CONTENT_TYPE, "text/html; charset=utf-8")],
        render_page(&ctx, None),
    )
        .into_response()
}

/// `POST /oauth/login` - the form handler (DESIGN §9a.8). Verifies the
/// signed context, authenticates through the SAME password path as
/// `/v1/sign-in` (rate limit + lockout + timing-safe rejection), creates
/// the session, and completes the authorization directly (code mint +
/// 302 to the redirect_uri).
///
/// Invalid credentials re-render the page with `#error_message` (200 -
/// a login failure is not a protocol error, and the suite's DOM driver
/// must read the message).
#[utoipa::path(
    post,
    path = "/oauth/login",
    request_body = LoginForm,
    responses(
        (status = 200, description = "Re-rendered form on login failure (#error_message visible)"),
        (status = 302, description = "Signed in - redirect to the client's redirect_uri with the code"),
    ),
    security(),
    tag = "oauth",
)]
pub async fn login_submit(
    State(state): State<AppState>,
    headers: HeaderMap,
    axum::Form(form): axum::Form<LoginForm>,
) -> Response {
    // 1. Context integrity: the form is bound to ONE authorize request.
    let Some(q) = verify_context(&form.ctx) else {
        return login_error_page(
            &form.ctx,
            "The login session expired - restart the sign-in.",
        );
    };

    // 2. Bot protection - identical to /v1/sign-in.
    let ip = crate::bot_protection::extract_client_ip(&headers);
    if let Err((_status, msg)) =
        crate::bot_protection::check_signin_rate(&state, &ip, &form.username).await
    {
        return login_error_page(&form.ctx, &msg);
    }

    // 3. Tenant resolution + user lookup (RLS-contexted, same as
    // /v1/sign-in).
    let (org_id, env_id) =
        crate::handlers::resolve_tenant_from_headers(&state.pool, &headers).await;
    tracing::info!(resolved_org_id = %org_id, resolved_env_id = %env_id, "auth: html login resolved tenant context");
    let mut tx = match state.pool.begin().await {
        Ok(t) => t,
        Err(e) => {
            tracing::error!(error = %e, "login_submit: pool begin failed");
            return login_error_page(&form.ctx, "Sign-in is temporarily unavailable.");
        }
    };
    let _ = sqlx::query("SELECT sentin8_set_tenant_context($1)")
        .bind(env_id)
        .execute(&mut *tx)
        .await;
    let user = match sqlx::query!(
        r#"SELECT id, env_id, email, password_hash, status
             FROM users
            WHERE email = $1
              AND env_id = $2"#,
        form.username.to_lowercase(),
        env_id,
    )
    .fetch_optional(&mut *tx)
    .await
    {
        Ok(u) => u,
        Err(e) => {
            tracing::error!(error = %e, "login_submit: user lookup failed");
            return login_error_page(&form.ctx, "Sign-in is temporarily unavailable.");
        }
    };
    let _ = tx.commit().await;

    let user = match user {
        Some(u) => u,
        None => {
            // Timing-safe rejection - identical to /v1/sign-in.
            const DUMMY_HASH: &str = "$2b$12$LJ3m4sMV0uV1ZpT1YyV1qOELQwXG5uYyY3nZcQcQK5cC4qP5oP5uS";
            let _ = crate::handlers::bcrypt_verify(&form.password, DUMMY_HASH);
            return login_error_page(&form.ctx, "Invalid email or password.");
        }
    };
    if let Err((_status, _msg)) =
        crate::bot_protection::check_account_lockout(&state, user.id).await
    {
        return login_error_page(&form.ctx, "This account is temporarily locked.");
    }
    if user.status != "active" {
        return login_error_page(&form.ctx, "This account is not active.");
    }
    let valid = user
        .password_hash
        .as_ref()
        .map(|h| crate::handlers::bcrypt_verify(&form.password, h).unwrap_or(false))
        .unwrap_or(false);
    if !valid {
        let _ = crate::bot_protection::record_failed_signin(&state, user.id).await;
        return login_error_page(&form.ctx, "Invalid email or password.");
    }
    let _ = crate::bot_protection::reset_failed_signins(&state, user.id).await;

    // MFA: this surface cannot complete a TOTP challenge (no SPA). The
    // conformance/CI users are MFA-free by design; an MFA-enrolled user
    // is told to use the app.
    if crate::mfa::user_requires_mfa(&state.pool, user.id)
        .await
        .is_some()
    {
        return login_error_page(
            &form.ctx,
            "This account requires multi-factor authentication - sign in via the app.",
        );
    }

    // 4. Session creation (RLS-contexted transaction - same pattern as
    // /v1/sign-in).
    let token_id = uuid::Uuid::new_v4().to_string();
    let mut session_tx = match state.pool.begin().await {
        Ok(t) => t,
        Err(e) => {
            tracing::error!(error = %e, "login_submit: session tx begin failed");
            return login_error_page(&form.ctx, "Sign-in is temporarily unavailable.");
        }
    };
    let _ = sqlx::query("SELECT sentin8_set_tenant_context($1)")
        .bind(user.env_id)
        .execute(&mut *session_tx)
        .await;
    let session = match Session::create(
        &mut *session_tx,
        user.id,
        user.env_id,
        &token_id,
        None,
        Duration::seconds(state.config.session_ttl_secs as i64),
    )
    .await
    {
        Ok(s) => s,
        Err(e) => {
            tracing::error!(error = %e, "login_submit: session create failed");
            return login_error_page(&form.ctx, "Sign-in is temporarily unavailable.");
        }
    };
    if let Err(e) = session_tx.commit().await {
        tracing::error!(error = %e, "login_submit: session commit failed");
        return login_error_page(&form.ctx, "Sign-in is temporarily unavailable.");
    }

    // 5. Complete the authorization: mint the code through the SAME
    // authorize-continue path the SPA uses. First-party clients
    // (consent_required=false) receive the code directly.
    let profile = crate::oauth::resolve_security_profile(&state.pool, &headers, "env").await;
    let code = uuid::Uuid::new_v4().to_string();
    let code_key = format!("auth:authcode:{code}");
    let code_data = serde_json::json!({
        "client_id": q.client_id,
        "redirect_uri": q.redirect_uri,
        "scope": q.scope,
        "user_id": user.id.to_string(),
        "env_id": user.env_id.to_string(),
        "code_challenge": if q.code_challenge.is_empty() { None } else { Some(q.code_challenge) },
        "nonce": q.nonce,
        "resource": q.resource,
        "state": q.state,
        "auth_time": chrono::Utc::now().timestamp(),
        // DESIGN §9a.11 - acr echo rides the code record.
        "acr_values": q.acr_values,
        // §9a.11 code-lifetime gate: the record's ISSUE TIME - the
        // exchange enforces the RFC 6749 short-lived posture against it.
        "iat": chrono::Utc::now().timestamp(),
    });
    let valkey_store = async {
        match sentin8::middleware::valkey_client(&state.config.valkey_url, "sentin8:auth").await {
            Ok(c) => c
                .set_ex::<_, _, ()>(&code_key, code_data.to_string(), 600)
                .await
                .map(|_: ()| ())
                .map_err(|e| e.to_string()),
            Err(e) => Err(e.to_string()),
        }
    }
    .await;
    if let Err(e) = valkey_store {
        tracing::error!(error = %e, "login_submit: code store failed");
        return login_error_page(&form.ctx, "Sign-in is temporarily unavailable.");
    }

    // 6. Redirect to the client with the code (iss per RFC 9207 when the
    // profile requires it; JARM wraps when response_mode=jwt).
    let cookie_domain =
        crate::sessions::cookie_domain_from_headers(&headers, &state.config.sentin8_domain);
    let mut redirect = format!(
        "{}?code={}&state={}",
        q.redirect_uri,
        urlencode(&code),
        urlencode(&q.state),
    );
    if profile.require_iss {
        redirect.push_str(&format!("&iss={}", urlencode(&state.config.issuer)));
    }
    if profile.require_jarm && q.response_mode.as_deref() == Some("jwt") {
        let jarm_claims = crate::jarm::build_jarm_success(
            &state.config.issuer,
            &q.client_id,
            &code,
            if q.state.is_empty() {
                None
            } else {
                Some(&q.state)
            },
        );
        if let Ok(jwt) = crate::jarm::sign_jarm_jwt(&state.keys, &jarm_claims, &profile.signing_alg)
        {
            redirect = crate::jarm::build_jarm_redirect_url(&q.redirect_uri, &jwt);
        }
    }
    (
        StatusCode::FOUND,
        [
            ("set-cookie", session.cookie(&cookie_domain)),
            ("location", redirect),
        ],
    )
        .into_response()
}

/// Re-render the page with an error message (DESIGN §9a.8).
fn login_error_page(ctx: &str, msg: &str) -> Response {
    // The context blob may itself be invalid here - re-sign nothing; the
    // caller should restart the flow when the ctx is bad (the page's
    // error text says so).
    (
        StatusCode::OK,
        [(header::CONTENT_TYPE, "text/html; charset=utf-8")],
        render_page(ctx, Some(msg)),
    )
        .into_response()
}

/// Minimal URL-encoding for redirect construction.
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

// ── Unit tests ────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_query() -> LoginContextQuery {
        LoginContextQuery {
            client_id: "client-1".into(),
            redirect_uri: "https://app.example.com/cb".into(),
            scope: "openid".into(),
            state: "st".into(),
            code_challenge: "chal".into(),
            code_challenge_method: "S256".into(),
            nonce: Some("n".into()),
            resource: None,
            response_mode: None,
            acr_values: None,
        }
    }

    /// The master-key tests mutate process env; run them one at a time
    /// (Rust test threads otherwise race on the variable).
    fn env_lock() -> std::sync::MutexGuard<'static, ()> {
        test_lock()
    }

    #[test]
    fn context_roundtrip() {
        let _g = env_lock();
        test_context_key();
        let q = sample_query();
        let blob = sign_context(&q).expect("context signs with the master key");
        let back = verify_context(&blob).expect("roundtrip verifies");
        assert_eq!(back.client_id, "client-1");
        assert_eq!(back.state, "st");
        assert_eq!(back.nonce.as_deref(), Some("n"));
    }

    #[test]
    fn context_tamper_rejected() {
        let _g = env_lock();
        test_context_key();
        let blob = sign_context(&sample_query()).expect("context signs");
        let tampered = format!(
            "{}x",
            blob.trim_end_matches(|c: char| c.is_ascii_alphanumeric() || c == b'=' as char)
        );
        assert!(
            verify_context(&tampered).is_none(),
            "signature tamper must fail"
        );
        // Swap in a forged payload.
        let forged = blob.replace("client-1", "client-2");
        assert!(
            verify_context(&forged).is_none(),
            "payload tamper must fail"
        );
    }

    #[test]
    fn context_signing_fails_closed_without_the_master_key() {
        // No env fallback (dev-insecure key or a literal default): an
        // absent master key refuses to sign or verify (DESIGN.md §5).
        let _g = env_lock();
        std::env::remove_var("SENTIN8_AUTH_MASTER_KEY");
        std::env::set_var("SENTIN8_AUTH_DEV_INSECURE_KEY", "1");
        assert!(sign_context(&sample_query()).is_none());
        assert!(verify_context("payload|sig").is_none());
        std::env::remove_var("SENTIN8_AUTH_DEV_INSECURE_KEY");
        test_context_key();
    }

    #[test]
    fn page_carries_stable_ids() {
        let html = render_page("ctx-blob", None);
        assert!(html.contains(r#"id="username""#));
        assert!(html.contains(r#"id="password""#));
        assert!(html.contains(r#"id="submit""#));
        assert!(html.contains(r#"id="error_message""#));
        assert!(html.contains(r#"name="ctx" value="ctx-blob""#));
    }

    #[test]
    fn error_page_shows_message() {
        let html = render_page("ctx", Some("Invalid email or password."));
        assert!(html.contains("Invalid email or password."));
        assert!(html.contains(r#"id="error_message""#));
    }
}
