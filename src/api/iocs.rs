use axum::{
    extract::{Query, State},
    http::StatusCode,
    Json,
};
use chrono::{DateTime, Utc};
use serde::Deserialize;
use serde_json::{json, Value};
use sqlx::Row;
use uuid::Uuid;

use crate::{
    auth::Auth,
    db,
    detection::{host_of, is_ip_host},
    domain::{check_text_bounds, normalize_handle, Role},
    error::AppError,
    AppState,
};

const TYPES: [&str; 6] = ["DOMAIN", "URL", "FILE_HASH", "WALLET", "EMAIL", "HANDLE"];
const MAX_IMPORT: usize = 1000;

#[derive(Deserialize)]
pub struct IocInput {
    #[serde(rename = "type")]
    kind: String,
    value: String,
    source: String,
    confidence: Option<i16>,
    expires_at: Option<DateTime<Utc>>,
}

/// Canonical form of an indicator value, so the unique key and rule matching agree.
/// Only DOMAIN and HANDLE indicators are consulted by the rule engine today; the other types are
/// stored for analysts and later rules.
pub fn normalize_ioc(kind: &str, value: &str) -> Result<String, AppError> {
    check_text_bounds(value, "value", 1, 2000)?;
    if value.chars().any(char::is_control) {
        return Err(AppError::bad_request("value contains invalid characters"));
    }
    let v = value.trim();
    match kind {
        "DOMAIN" => {
            let host = host_of(v.trim_start_matches("*."))
                .ok_or_else(|| AppError::bad_request("invalid domain"))?;
            if host.len() > 253 || is_ip_host(&host) || !host.contains('.') {
                return Err(AppError::bad_request("invalid domain"));
            }
            Ok(host)
        }
        "HANDLE" => Ok(normalize_handle(v)),
        "EMAIL" => {
            if !v.contains('@') {
                return Err(AppError::bad_request("invalid email"));
            }
            Ok(v.to_lowercase())
        }
        "FILE_HASH" => {
            let h = v.to_lowercase();
            if ![32, 40, 64].contains(&h.len()) || !h.chars().all(|c| c.is_ascii_hexdigit()) {
                return Err(AppError::bad_request(
                    "file hash must be md5, sha1 or sha256 hex",
                ));
            }
            Ok(h)
        }
        // Wallet addresses can be case-sensitive (base58); keep as given.
        "WALLET" | "URL" => Ok(v.to_string()),
        _ => Err(AppError::bad_request("unknown ioc type")),
    }
}

fn validate(i: &IocInput) -> Result<String, AppError> {
    if !TYPES.contains(&i.kind.as_str()) {
        return Err(AppError::bad_request("unknown ioc type"));
    }
    check_text_bounds(&i.source, "source", 1, 300)?;
    if i.source.chars().any(char::is_control) {
        return Err(AppError::bad_request("source contains invalid characters"));
    }
    if i.confidence.is_some_and(|c| !(0..=100).contains(&c)) {
        return Err(AppError::bad_request(
            "confidence must be between 0 and 100",
        ));
    }
    normalize_ioc(&i.kind, &i.value)
}

async fn upsert(
    e: impl sqlx::PgExecutor<'_>,
    i: &IocInput,
    value: &str,
) -> Result<Uuid, sqlx::Error> {
    sqlx::query_scalar(
        "INSERT INTO ioc_indicators (type, value, source, confidence, expires_at)
         VALUES ($1::text::ioc_type, $2, $3, $4, $5)
         ON CONFLICT (type, value) DO UPDATE
           SET source = EXCLUDED.source, confidence = EXCLUDED.confidence,
               expires_at = EXCLUDED.expires_at
         RETURNING id",
    )
    .bind(&i.kind)
    .bind(value)
    .bind(i.source.trim())
    .bind(i.confidence)
    .bind(i.expires_at)
    .fetch_one(e)
    .await
}

#[derive(Deserialize)]
pub struct ListParams {
    #[serde(rename = "type")]
    kind: Option<String>,
    limit: Option<i64>,
}

/// `GET /iocs` — analysts+.
pub async fn list(
    State(st): State<AppState>,
    Auth(claims): Auth,
    Query(p): Query<ListParams>,
) -> Result<Json<Value>, AppError> {
    claims.role.require(Role::Analyst)?;
    if p.kind.as_deref().is_some_and(|k| !TYPES.contains(&k)) {
        return Err(AppError::bad_request("unknown ioc type"));
    }
    let rows = sqlx::query(
        "SELECT id, type::text AS kind, value, source, confidence, added_at, expires_at
         FROM ioc_indicators
         WHERE ($1::text IS NULL OR type::text = $1)
         ORDER BY added_at DESC LIMIT $2",
    )
    .bind(p.kind)
    .bind(p.limit.unwrap_or(100).clamp(1, 500))
    .fetch_all(&st.pool)
    .await?;
    let items = rows
        .iter()
        .map(|r| -> Result<Value, sqlx::Error> {
            Ok(json!({
                "id": r.try_get::<Uuid, _>("id")?,
                "type": r.try_get::<String, _>("kind")?,
                "value": r.try_get::<String, _>("value")?,
                "source": r.try_get::<String, _>("source")?,
                "confidence": r.try_get::<Option<i16>, _>("confidence")?,
                "added_at": r.try_get::<DateTime<Utc>, _>("added_at")?,
                "expires_at": r.try_get::<Option<DateTime<Utc>>, _>("expires_at")?,
            }))
        })
        .collect::<Result<Vec<_>, _>>()?;
    db::audit(
        &st.pool,
        claims.sub,
        "LIST_IOCS",
        "ioc",
        None,
        json!({ "count": items.len() }),
    )
    .await;
    Ok(Json(json!({ "items": items })))
}

/// `POST /iocs` — add or refresh one indicator (analysts+).
pub async fn create(
    State(st): State<AppState>,
    Auth(claims): Auth,
    Json(body): Json<IocInput>,
) -> Result<(StatusCode, Json<Value>), AppError> {
    claims.role.require(Role::Analyst)?;
    let value = validate(&body)?;
    let id = upsert(&st.pool, &body, &value).await?;
    db::audit(
        &st.pool,
        claims.sub,
        "ADD_IOC",
        "ioc",
        Some(id),
        json!({ "type": body.kind, "source": body.source.trim() }),
    )
    .await;
    Ok((
        StatusCode::CREATED,
        Json(json!({ "id": id, "type": body.kind, "value": value })),
    ))
}

#[derive(Deserialize)]
pub struct ImportBody {
    items: Vec<IocInput>,
}

/// `POST /iocs/import` — bulk threat-intel feed import (admin). All-or-nothing: one invalid
/// entry rejects the whole batch and names its index.
pub async fn import(
    State(st): State<AppState>,
    Auth(claims): Auth,
    Json(body): Json<ImportBody>,
) -> Result<Json<Value>, AppError> {
    claims.role.require(Role::Admin)?;
    if body.items.is_empty() || body.items.len() > MAX_IMPORT {
        return Err(AppError::bad_request(format!(
            "items must contain 1-{MAX_IMPORT} entries"
        )));
    }
    let mut prepared = Vec::with_capacity(body.items.len());
    for (idx, item) in body.items.iter().enumerate() {
        let value = validate(item).map_err(|e| match e {
            AppError::BadRequest(m) => AppError::bad_request(format!("items[{idx}]: {m}")),
            other => other,
        })?;
        prepared.push(value);
    }

    let mut tx = st.pool.begin().await?;
    for (item, value) in body.items.iter().zip(&prepared) {
        upsert(&mut *tx, item, value).await?;
    }
    tx.commit().await?;

    db::audit(
        &st.pool,
        claims.sub,
        "IMPORT_IOCS",
        "ioc",
        None,
        json!({ "count": prepared.len() }),
    )
    .await;
    Ok(Json(json!({ "imported": prepared.len() })))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn domains_are_reduced_to_lowercase_hosts() {
        assert_eq!(
            normalize_ioc("DOMAIN", "https://Evil.Example.com/path").unwrap(),
            "evil.example.com"
        );
        assert_eq!(normalize_ioc("DOMAIN", "*.evil.test").unwrap(), "evil.test");
        assert!(normalize_ioc("DOMAIN", "localhost").is_err());
        assert!(normalize_ioc("DOMAIN", "127.0.0.1").is_err());
        assert!(normalize_ioc("DOMAIN", "[::1]").is_err());
        assert!(normalize_ioc("URL", "https://evil.test/\0bad").is_err());
    }

    #[test]
    fn hashes_and_handles_are_validated() {
        assert!(normalize_ioc("FILE_HASH", "zz").is_err());
        let sha256 = "A".repeat(64);
        assert_eq!(normalize_ioc("FILE_HASH", &sha256).unwrap(), "a".repeat(64));
        assert_eq!(
            normalize_ioc("HANDLE", " @Fake-Recruiter/ ").unwrap(),
            "fake-recruiter"
        );
        assert!(normalize_ioc("NOPE", "x").is_err());
    }
}
