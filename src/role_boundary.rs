// SPDX-FileCopyrightText: Copyright Logically Magic Inc. <hello@logicallymagic.com>
// SPDX-FileCopyrightText: Copyright Hamid Jahanzad <Hamid@Jahanzad.com>
// SPDX-FileCopyrightText: Copyright Contributors to the Sentin8:Auth
// SPDX-License-Identifier: Apache-2.0

//! Operator-only scope boundary (hardening §3.23.1, §3.23.2).
//!
//! The platform-admin marker (`sentin8:sys:admin`) and the fleet-operator
//! service admin scopes (Captain, Proxy, Web, CLI, delegate) are the
//! platform operator's authority. They are carried by the operator chain
//! (`sentin8:sys:admin` and `sentin8:org:sys:admin`), seeded only in the
//! SYSTEM env realm. A tenant role - `sentin8:org:owner`, `sentin8:org:admin`,
//! `sentin8:env:admin`, any tenant service-admin role or any custom tenant
//! role - must never carry them, and a non-platform-admin must never attach
//! them.
//!
//! Tenant org roles live in the SYSTEM env realm too (sys provisions the
//! org access model there), so the realm cannot distinguish operator from
//! tenant: the ROLE NAME does. This module is the single list of operator
//! scopes and roles and the predicates every write path uses.

/// Roles that carry the operator chain. Only these may hold an
/// operator-only scope; every other role (tenant org/env/service/custom)
/// may not.
pub const OPERATOR_ROLES: &[&str] = &[
    "sentin8:sys:admin",
    "sentin8:org:sys:admin",
    "sentin8:sys:policy:admin",
];

/// Roles with fleet authority that are never nested under a tenant role.
pub const OPERATOR_ONLY_ROLES: &[&str] = &[
    "sentin8:sys:admin",
    "sentin8:org:sys:admin",
    "sentin8:sys:policy:admin",
    "sentin8:captain:admin",
    "sentin8:proxy:admin",
    "sentin8:web:admin",
    "sentin8:cli:admin",
    "sentin8:delegate",
];

/// Operator-only scopes. A role other than an [`OPERATOR_ROLES`] member may
/// not carry any of these.
pub const OPERATOR_ONLY_SCOPES: &[&str] = &[
    "sentin8:sys:admin",
    "sentin8:sys:policy:read",
    "sentin8:sys:policy:write",
    "sentin8:captain:admin",
    "sentin8:proxy:admin",
    "sentin8:web:admin",
    "sentin8:cli:admin",
    "sentin8:delegate:read",
    "sentin8:auth:users:read",
    "sentin8:auth:users:write",
];

/// True when `scope` is operator-only.
pub fn is_operator_only_scope(scope: &str) -> bool {
    OPERATOR_ONLY_SCOPES.contains(&scope)
}

/// True when `name` is an operator-only role.
pub fn is_operator_only_role(name: &str) -> bool {
    OPERATOR_ONLY_ROLES.contains(&name)
}

/// True when `name` is part of the operator chain (may hold operator scopes).
pub fn is_operator_role(name: &str) -> bool {
    OPERATOR_ROLES.contains(&name)
}

/// Validate that `permissions` may be written on the role named `role_name`.
///
/// # Errors
/// `403` naming the refused scope when the role is not an operator-chain
/// role and the set contains an operator-only scope, unless the caller is a
/// platform admin.
pub fn validate_role_permissions(
    role_name: &str,
    permissions: &[String],
    caller_is_platform_admin: bool,
) -> Result<(), (axum::http::StatusCode, String)> {
    // An operator-only role is the platform operator's; only a platform
    // admin may create or modify it.
    if !caller_is_platform_admin && is_operator_only_role(role_name) {
        return Err((
            axum::http::StatusCode::FORBIDDEN,
            format!("role '{role_name}' is platform-operator-only"),
        ));
    }
    if caller_is_platform_admin || is_operator_role(role_name) {
        return Ok(());
    }
    if let Some(offending) = permissions.iter().find(|s| is_operator_only_scope(s)) {
        return Err((
            axum::http::StatusCode::FORBIDDEN,
            format!(
                "scope '{offending}' is platform-operator-only; role '{role_name}' cannot carry it"
            ),
        ));
    }
    Ok(())
}

/// Validate a role-nesting edge `parent` -> `child` given the child's
/// permission set.
///
/// A child that is an operator-only role, or that carries an operator-only
/// scope, may not be nested under a parent outside the operator chain.
///
/// # Errors
/// `403` when the edge would give a non-operator parent operator authority.
pub fn validate_role_nesting(
    parent_name: &str,
    child_name: &str,
    child_permissions: &[String],
    caller_is_platform_admin: bool,
) -> Result<(), (axum::http::StatusCode, String)> {
    if caller_is_platform_admin || is_operator_role(parent_name) {
        return Ok(());
    }
    let child_operator = is_operator_only_role(child_name)
        || child_permissions.iter().any(|s| is_operator_only_scope(s));
    if child_operator {
        return Err((
            axum::http::StatusCode::FORBIDDEN,
            format!(
                "role '{child_name}' is platform-operator-only; it cannot be nested under '{parent_name}'"
            ),
        ));
    }
    Ok(())
}

/// Validate that a non-platform-admin may attach the role named
/// `role_name` to a user, group or another role.
///
/// # Errors
/// `403` when the role is operator-only and the caller is not a platform
/// admin.
pub fn validate_role_attach(
    role_name: &str,
    caller_is_platform_admin: bool,
) -> Result<(), (axum::http::StatusCode, String)> {
    if caller_is_platform_admin || !is_operator_only_role(role_name) {
        return Ok(());
    }
    Err((
        axum::http::StatusCode::FORBIDDEN,
        format!("role '{role_name}' is platform-operator-only"),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn operator_scopes_are_refused_on_tenant_roles() {
        for s in OPERATOR_ONLY_SCOPES {
            let perms = vec![(*s).to_string()];
            assert!(
                validate_role_permissions("sentin8:org:owner", &perms, false).is_err(),
                "{s} must be refused on a tenant role"
            );
            // An operator-only role is the operator's: a non-platform-admin
            // cannot write it at all; a platform admin can.
            assert!(
                validate_role_permissions("sentin8:sys:admin", &perms, false).is_err(),
                "{s} on an operator-only role requires a platform admin"
            );
            assert!(
                validate_role_permissions("sentin8:sys:admin", &perms, true).is_ok(),
                "{s} is allowed for a platform admin"
            );
            assert!(
                validate_role_permissions("sentin8:org:owner", &perms, true).is_ok(),
                "{s} is allowed for a platform admin"
            );
        }
    }

    #[test]
    fn tenant_scopes_are_admitted() {
        let perms = vec![
            "sentin8:auth:admin:read".to_string(),
            "sentin8:sys:org:admin".to_string(),
            "sentin8:sys:env:admin".to_string(),
            "sentin8:storage:env:write".to_string(),
        ];
        assert!(validate_role_permissions("sentin8:org:owner", &perms, false).is_ok());
    }

    #[test]
    fn operator_child_cannot_nest_under_tenant_parent() {
        assert!(validate_role_nesting(
            "sentin8:org:owner",
            "sentin8:sys:admin",
            &["sentin8:sys:admin".into()],
            false
        )
        .is_err());
        assert!(validate_role_nesting(
            "sentin8:org:owner",
            "sentin8:sys:admin",
            &["sentin8:sys:admin".into()],
            true
        )
        .is_ok());
        assert!(validate_role_nesting(
            "sentin8:org:owner",
            "sentin8:acme:admin",
            &["sentin8:acme:admin".into()],
            false
        )
        .is_ok());
        assert!(validate_role_nesting(
            "sentin8:sys:admin",
            "sentin8:captain:admin",
            &["sentin8:captain:admin".into()],
            false
        )
        .is_ok());
    }

    #[test]
    fn operator_roles_cannot_be_attached_by_tenants() {
        assert!(validate_role_attach("sentin8:sys:admin", false).is_err());
        assert!(validate_role_attach("sentin8:sys:admin", true).is_ok());
        assert!(validate_role_attach("sentin8:acme:admin", false).is_ok());
    }
}
