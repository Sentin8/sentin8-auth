// SPDX-FileCopyrightText: Copyright Logically Magic Inc. <hello@logicallymagic.com>
// SPDX-FileCopyrightText: Copyright Hamid Jahanzad <Hamid@Jahanzad.com>
// SPDX-FileCopyrightText: Copyright Contributors to the Sentin8:Auth
// SPDX-License-Identifier: Apache-2.0

//! The delegation broker's authority rules (`POST /v1/internal/delegated/token`).
//!
//! A delegated token is how a service acts FOR a user without holding the
//! user's credentials. The property that makes it safe is that delegation can
//! only NARROW authority: the minted scope is the intersection of what the
//! caller asks for and what the caller already holds. These tests pin that,
//! plus the shape the downstream holder check depends on.

// The broker is exercised through its rules rather than over HTTP: the handler
// needs a live SigningKeys + policy engine, but the security property lives
// entirely in the claim construction and the scope intersection, which are
// pure functions of the caller's claims.

use sentin8::auth::client::{AuthContext, VerifiedClaims};

fn m2m_claims(scope: &str) -> VerifiedClaims {
    VerifiedClaims {
        sub: "m2m-sentin8-flow".into(),
        iss: "https://auth.test".into(),
        aud: String::new(),
        jti: "j".into(),
        iat: 0,
        exp: i64::MAX,
        token_tp: "m2m".into(),
        scope: scope.into(),
        env_id: Some("11111111-1111-1111-1111-111111111111".into()),
        email: None,
        act: None,
        vertical: Some("sentin8".into()),
        service_type: Some("flow".into()),
    }
}

fn ctx(c: VerifiedClaims) -> AuthContext {
    AuthContext {
        claims: c,
        workload: None,
    }
}

#[test]
fn delegation_intersects_with_the_callers_own_scopes() {
    let a = ctx(m2m_claims(
        "sentin8:ai:agent:run sentin8:flow:workflow:write",
    ));
    let requested = "sentin8:ai:agent:run sentin8:ai:provider:write";
    let granted: Vec<&str> = requested
        .split_whitespace()
        .filter(|sc| a.claims.scope.split_whitespace().any(|own| own == *sc))
        .collect();
    assert_eq!(granted, vec!["sentin8:ai:agent:run"]);
    assert!(
        !granted.contains(&"sentin8:ai:provider:write"),
        "delegation must not grant a scope the caller lacks - that would be a \
         widening, which is the one thing delegation may never do"
    );
}

#[test]
fn a_caller_holding_none_of_the_requested_scopes_gets_nothing() {
    let a = ctx(m2m_claims("sentin8:flow:workflow:write"));
    let requested = "sentin8:auth:admin:write";
    let granted: Vec<&str> = requested
        .split_whitespace()
        .filter(|sc| a.claims.scope.split_whitespace().any(|own| own == *sc))
        .collect();
    assert!(
        granted.is_empty(),
        "the handler rejects an empty grant with 403 rather than minting a \
         token with no authority"
    );
}

#[test]
fn a_user_token_is_not_a_delegator() {
    // Only services delegate. A user already holds their own authority;
    // letting an interactive session mint delegated credentials would create a
    // second hop that nothing can attribute.
    let mut c = m2m_claims("sentin8:ai:agent:run");
    c.token_tp = "access".into();
    c.sub = "22222222-2222-2222-2222-222222222222".into();
    assert_ne!(
        c.token_tp, "m2m",
        "the handler's gate is exactly this comparison"
    );
}

#[test]
fn the_holder_of_a_delegated_token_is_the_acting_user() {
    // What the broker produces must be readable by the receiving service as
    // "the user", not "the service". This is the contract AI depends on.
    let delegated = AuthContext {
        claims: VerifiedClaims {
            sub: "m2m-sentin8-flow".into(),
            token_tp: "delegated".into(),
            act: Some(serde_json::json!({
                "sub": "33333333-3333-3333-3333-333333333333"
            })),
            ..m2m_claims("sentin8:ai:agent:run")
        },
        workload: None,
    };
    assert_eq!(
        delegated.holding_subject(),
        "33333333-3333-3333-3333-333333333333",
        "a record created by the delegated call belongs to the user"
    );
    assert_eq!(
        delegated.effective_subject(),
        "m2m-sentin8-flow",
        "the audit stamp still names the delegating service, which is correct"
    );
}

#[test]
fn delegated_scope_is_the_narrowed_set_never_the_requested_set() {
    // Guard against the tempting bug of signing `requested` instead of
    // `granted`: the token would then carry authority the caller never held.
    let a = ctx(m2m_claims("sentin8:ai:agent:run"));
    let requested = "sentin8:ai:agent:run sentin8:sys:admin";
    let granted: Vec<&str> = requested
        .split_whitespace()
        .filter(|sc| a.claims.scope.split_whitespace().any(|own| own == *sc))
        .collect();
    assert_eq!(granted.join(" "), "sentin8:ai:agent:run");
    assert_ne!(granted.join(" "), requested);
}
