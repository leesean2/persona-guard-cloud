//! Just-in-time user provisioning from SSO tokens.
//!
//! The identity provider is the source of truth for *who* someone is and *what role* they hold;
//! the `users` table mirrors it so foreign keys (reporter, case actor, audit actor, assignee) have
//! something to point at. On a user's first request a row is created from the token; later the row
//! follows the token's role and name. The one thing the database controls is `users.is_active`:
//! an admin can switch an account off and a still-valid token stops working.
//!
//! To keep this off the hot path, a successful sync is remembered in memory for `ttl`. A role that
//! differs from the remembered one is re-synced immediately; deactivation takes effect within `ttl`.

use std::{
    collections::HashMap,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use serde_json::json;
use sqlx::{PgPool, Row};
use uuid::Uuid;

use crate::{auth::Claims, db, domain::Role, error::AppError, AppState};

/// Upper bound on remembered users; the map is simply cleared when it is reached.
const MAX_REMEMBERED: usize = 20_000;

#[derive(Clone)]
pub struct Provisioning {
    enabled: bool,
    ttl: Duration,
    seen: Arc<Mutex<HashMap<Uuid, (Role, Instant)>>>,
}

impl Provisioning {
    pub fn new(enabled: bool, ttl: Duration) -> Self {
        Self {
            enabled,
            ttl,
            seen: Arc::default(),
        }
    }

    /// No database access at all: users must already exist (and `is_active` is not checked).
    pub fn disabled() -> Self {
        Self::new(false, Duration::from_secs(60))
    }

    fn seen(&self) -> std::sync::MutexGuard<'_, HashMap<Uuid, (Role, Instant)>> {
        self.seen.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn is_fresh(&self, id: Uuid, role: Role) -> bool {
        self.seen()
            .get(&id)
            .is_some_and(|(r, at)| *r == role && at.elapsed() < self.ttl)
    }

    fn remember(&self, id: Uuid, role: Role) {
        let mut m = self.seen();
        if m.len() >= MAX_REMEMBERED {
            m.clear();
        }
        m.insert(id, (role, Instant::now()));
    }

    fn forget(&self, id: Uuid) {
        self.seen().remove(&id);
    }
}

/// Display data taken from the token, already sanitised.
#[derive(Debug, PartialEq, Eq)]
pub struct Identity {
    pub email: Option<String>,
    pub name: Option<String>,
}

pub fn identity(claims: &Claims) -> Identity {
    let email = claims
        .email
        .as_deref()
        .map(str::trim)
        .map(str::to_lowercase)
        .filter(|e| e.len() <= 320 && !e.chars().any(|c| c.is_whitespace() || c.is_control()))
        .filter(|e| {
            e.split_once('@')
                .is_some_and(|(l, d)| !l.is_empty() && d.contains('.'))
        });
    let name = claims
        .name
        .as_deref()
        .map(|n| n.chars().filter(|c| !c.is_control()).collect::<String>())
        .map(|n| n.trim().to_string())
        .filter(|n| !n.is_empty())
        .map(|n| n.chars().take(200).collect());
    Identity { email, name }
}

/// Stand-in e-mail when the token has none or the real one belongs to another account.
/// `.invalid` is reserved (RFC 2606), so it can never collide with a real address.
pub fn placeholder_email(sub: Uuid) -> String {
    format!("{sub}@sso.invalid")
}

fn default_name(sub: Uuid, email: Option<&str>) -> String {
    match email.and_then(|e| e.split_once('@')) {
        Some((local, _)) => local.to_string(),
        None => format!("user-{}", &sub.to_string()[..8]),
    }
}

#[derive(Debug, PartialEq, Eq)]
enum Outcome {
    Active,
    Inactive,
}

fn is_email_conflict(e: &sqlx::Error) -> bool {
    e.as_database_error()
        .is_some_and(|d| d.is_unique_violation() && d.constraint() == Some("users_email_key"))
}

async fn insert_if_missing(
    pool: &PgPool,
    claims: &Claims,
    id: &Identity,
) -> Result<bool, sqlx::Error> {
    let name = id
        .name
        .clone()
        .unwrap_or_else(|| default_name(claims.sub, id.email.as_deref()));
    let attempt = |email: String| {
        let name = name.clone();
        async move {
            sqlx::query(
                "INSERT INTO users (id, email, display_name, role)
                 VALUES ($1, $2, $3, $4::text::user_role)
                 ON CONFLICT (id) DO NOTHING",
            )
            .bind(claims.sub)
            .bind(email)
            .bind(name)
            .bind(claims.role.as_str())
            .execute(pool)
            .await
            .map(|r| r.rows_affected() == 1)
        }
    };
    match &id.email {
        Some(email) => match attempt(email.clone()).await {
            Err(e) if is_email_conflict(&e) => {
                // A different account already owns this address (e.g. the user was re-created at
                // the IdP). Don't lock them out; keep them distinct and leave a trace.
                tracing::warn!(sub = %claims.sub, "token e-mail belongs to another user; using placeholder");
                attempt(placeholder_email(claims.sub)).await
            }
            other => other,
        },
        None => attempt(placeholder_email(claims.sub)).await,
    }
}

async fn sync(pool: &PgPool, claims: &Claims) -> Result<Outcome, sqlx::Error> {
    let id = identity(claims);
    let inserted = insert_if_missing(pool, claims, &id).await?;
    if inserted {
        db::audit_as(
            pool,
            Some(claims.sub),
            "PROVISION_USER",
            "user",
            Some(claims.sub),
            json!({ "role": claims.role.as_str(), "email_from_token": id.email.is_some() }),
        )
        .await;
        return Ok(Outcome::Active);
    }

    let row =
        sqlx::query("SELECT role::text AS role, is_active, display_name FROM users WHERE id = $1")
            .bind(claims.sub)
            .fetch_one(pool)
            .await?;
    if !row.try_get::<bool, _>("is_active")? {
        return Ok(Outcome::Inactive);
    }

    let stored_role: String = row.try_get("role")?;
    if stored_role != claims.role.as_str() {
        sqlx::query("UPDATE users SET role = $2::text::user_role WHERE id = $1")
            .bind(claims.sub)
            .bind(claims.role.as_str())
            .execute(pool)
            .await?;
        db::audit_as(
            pool,
            Some(claims.sub),
            "SYNC_ROLE",
            "user",
            Some(claims.sub),
            json!({ "from": stored_role, "to": claims.role.as_str() }),
        )
        .await;
    }
    if let Some(name) = &id.name {
        if row.try_get::<String, _>("display_name")? != *name {
            sqlx::query("UPDATE users SET display_name = $2 WHERE id = $1")
                .bind(claims.sub)
                .bind(name)
                .execute(pool)
                .await?;
        }
    }
    if let Some(email) = &id.email {
        // Best effort: an address taken by someone else just stays as it was.
        let res = sqlx::query("UPDATE users SET email = $2 WHERE id = $1 AND email <> $2")
            .bind(claims.sub)
            .bind(email)
            .execute(pool)
            .await;
        if let Err(e) = res {
            if !is_email_conflict(&e) {
                return Err(e);
            }
        }
    }
    Ok(Outcome::Active)
}

/// Called by the `Auth` extractor after the token has been verified.
pub async fn ensure(st: &AppState, claims: &Claims) -> Result<(), AppError> {
    let p = &st.provisioning;
    if !p.enabled || p.is_fresh(claims.sub, claims.role) {
        return Ok(());
    }
    match sync(&st.pool, claims).await? {
        Outcome::Active => {
            p.remember(claims.sub, claims.role);
            Ok(())
        }
        Outcome::Inactive => {
            p.forget(claims.sub);
            Err(AppError::Forbidden)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn claims(email: Option<&str>, name: Option<&str>) -> Claims {
        Claims {
            sub: Uuid::new_v4(),
            role: Role::Member,
            exp: 0,
            email: email.map(Into::into),
            name: name.map(Into::into),
        }
    }

    #[test]
    fn email_is_trimmed_lowercased_and_validated() {
        assert_eq!(
            identity(&claims(Some("  Jane.Doe@Corp.Example "), None))
                .email
                .as_deref(),
            Some("jane.doe@corp.example")
        );
        for bad in [
            "",
            "nope",
            "@corp.example",
            "a@b",
            "a b@corp.example",
            "a\0b@corp.example",
        ] {
            assert_eq!(identity(&claims(Some(bad), None)).email, None, "{bad:?}");
        }
        assert_eq!(
            identity(&claims(
                Some(&format!("{}@corp.example", "a".repeat(400))),
                None
            ))
            .email,
            None
        );
    }

    #[test]
    fn name_is_cleaned_and_capped() {
        assert_eq!(
            identity(&claims(None, Some("  Jane\u{0}\n Doe ")))
                .name
                .as_deref(),
            Some("Jane Doe")
        );
        assert_eq!(identity(&claims(None, Some("   "))).name, None);
        assert_eq!(
            identity(&claims(None, Some(&"x".repeat(500))))
                .name
                .unwrap()
                .chars()
                .count(),
            200
        );
    }

    #[test]
    fn defaults_are_stable_and_never_collide() {
        let a = Uuid::new_v4();
        assert_eq!(default_name(a, Some("jane@corp.example")), "jane");
        assert!(default_name(a, None).starts_with("user-"));
        assert_ne!(placeholder_email(a), placeholder_email(Uuid::new_v4()));
        assert!(placeholder_email(a).ends_with("@sso.invalid"));
    }

    #[test]
    fn cache_honours_role_change_and_ttl() {
        let p = Provisioning::new(true, Duration::from_millis(40));
        let id = Uuid::new_v4();
        assert!(!p.is_fresh(id, Role::Member));
        p.remember(id, Role::Member);
        assert!(p.is_fresh(id, Role::Member));
        assert!(
            !p.is_fresh(id, Role::Admin),
            "a different role must force a resync"
        );
        std::thread::sleep(Duration::from_millis(60));
        assert!(!p.is_fresh(id, Role::Member), "entries expire");
        p.remember(id, Role::Member);
        p.forget(id);
        assert!(!p.is_fresh(id, Role::Member));
    }
}
