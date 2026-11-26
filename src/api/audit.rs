use axum::{
    extract::{Query, State},
    Json,
};
use chrono::{DateTime, Utc};
use serde::Deserialize;
use serde_json::{json, Value};
use sqlx::Row;
use uuid::Uuid;

use crate::{auth::Auth, domain::Role, error::AppError, AppState};

#[derive(Deserialize)]
pub struct Params {
    action: Option<String>,
    actor_id: Option<Uuid>,
    /// Keyset pagination: return rows with `id < before_id` (newest first).
    before_id: Option<i64>,
    limit: Option<i64>,
}

/// `GET /audit-logs` — admin only. Reading the log is itself not logged, to keep it append-only
/// with respect to business actions.
pub async fn list(
    State(st): State<AppState>,
    Auth(claims): Auth,
    Query(p): Query<Params>,
) -> Result<Json<Value>, AppError> {
    claims.role.require(Role::Admin)?;
    if let Some(a) = &p.action {
        if a.len() > 100 || a.chars().any(char::is_control) {
            return Err(AppError::bad_request("invalid action filter"));
        }
    }
    let limit = p.limit.unwrap_or(100).clamp(1, 500);
    let rows = sqlx::query(
        "SELECT id, actor_id, action, target_type, target_id, ip_address::text AS ip_address,
                detail, created_at
         FROM audit_logs
         WHERE ($1::text IS NULL OR action = $1)
           AND ($2::uuid IS NULL OR actor_id = $2)
           AND ($3::bigint IS NULL OR id < $3)
         ORDER BY id DESC LIMIT $4",
    )
    .bind(p.action)
    .bind(p.actor_id)
    .bind(p.before_id)
    .bind(limit)
    .fetch_all(&st.pool)
    .await?;

    let items = rows
        .iter()
        .map(|r| -> Result<Value, sqlx::Error> {
            Ok(json!({
                "id": r.try_get::<i64, _>("id")?,
                "actor_id": r.try_get::<Option<Uuid>, _>("actor_id")?,
                "action": r.try_get::<String, _>("action")?,
                "target_type": r.try_get::<Option<String>, _>("target_type")?,
                "target_id": r.try_get::<Option<Uuid>, _>("target_id")?,
                "ip_address": r.try_get::<Option<String>, _>("ip_address")?,
                "detail": r.try_get::<Option<Value>, _>("detail")?,
                "created_at": r.try_get::<DateTime<Utc>, _>("created_at")?,
            }))
        })
        .collect::<Result<Vec<_>, _>>()?;
    let next = (items.len() as i64 == limit)
        .then(|| items.last().and_then(|i| i["id"].as_i64()))
        .flatten();
    Ok(Json(json!({ "items": items, "next_before_id": next })))
}
