//! Admin view of webhook alert deliveries (`alert_deliveries`, see `notify`).

use axum::{
    extract::{Path, Query, State},
    Json,
};
use chrono::{DateTime, Utc};
use serde::Deserialize;
use serde_json::{json, Value};
use sqlx::Row;
use uuid::Uuid;

use crate::{auth::Auth, db, domain::Role, error::AppError, notify, queue::JobStatus, AppState};

#[derive(Deserialize)]
pub struct ListParams {
    status: Option<String>,
    /// `ASSESSMENT` (report reached the alert level) or `VERDICT` (analyst closed the case).
    kind: Option<String>,
    limit: Option<i64>,
}

/// `GET /alerts` — admin only. Includes the last error and HTTP status; never the webhook url.
pub async fn list(
    State(st): State<AppState>,
    Auth(claims): Auth,
    Query(p): Query<ListParams>,
) -> Result<Json<Value>, AppError> {
    claims.role.require(Role::Admin)?;
    if p.status
        .as_deref()
        .is_some_and(|s| JobStatus::parse(s).is_none())
    {
        return Err(AppError::bad_request("unknown status"));
    }
    if p.kind
        .as_deref()
        .is_some_and(|k| ![notify::KIND_ASSESSMENT, notify::KIND_VERDICT].contains(&k))
    {
        return Err(AppError::bad_request("kind must be ASSESSMENT or VERDICT"));
    }
    let rows = sqlx::query(
        "SELECT id, report_id, kind, status, attempts, max_attempts, run_after, last_error, last_status,
                created_at, finished_at
         FROM alert_deliveries
         WHERE ($1::text IS NULL OR status = $1) AND ($2::text IS NULL OR kind = $2)
         ORDER BY created_at DESC LIMIT $3",
    )
    .bind(p.status)
    .bind(p.kind)
    .bind(p.limit.unwrap_or(50).clamp(1, 200))
    .fetch_all(&st.pool)
    .await?;
    let items = rows
        .iter()
        .map(|r| -> Result<Value, sqlx::Error> {
            Ok(json!({
                "id": r.try_get::<Uuid, _>("id")?,
                "report_id": r.try_get::<Uuid, _>("report_id")?,
                "kind": r.try_get::<String, _>("kind")?,
                "status": r.try_get::<String, _>("status")?,
                "attempts": r.try_get::<i32, _>("attempts")?,
                "max_attempts": r.try_get::<i32, _>("max_attempts")?,
                "run_after": r.try_get::<DateTime<Utc>, _>("run_after")?,
                "last_error": r.try_get::<Option<String>, _>("last_error")?,
                "last_status": r.try_get::<Option<i32>, _>("last_status")?,
                "created_at": r.try_get::<DateTime<Utc>, _>("created_at")?,
                "finished_at": r.try_get::<Option<DateTime<Utc>>, _>("finished_at")?,
            }))
        })
        .collect::<Result<Vec<_>, _>>()?;
    Ok(Json(json!({ "items": items })))
}

/// `POST /alerts/:id/retry` — admin requeues a FAILED delivery (for example after fixing the
/// webhook url) with a fresh attempt budget. The same delivery id is reused, so receivers that
/// de-duplicate on `Idempotency-Key` still see one alert.
pub async fn retry(
    State(st): State<AppState>,
    Auth(claims): Auth,
    Path(id): Path<Uuid>,
) -> Result<Json<Value>, AppError> {
    claims.role.require(Role::Admin)?;
    let report_id: Uuid = sqlx::query_scalar(
        "UPDATE alert_deliveries
         SET status = 'PENDING', attempts = 0, run_after = now(), last_error = NULL,
             last_status = NULL, finished_at = NULL, locked_at = NULL
         WHERE id = $1 AND status = 'FAILED'
         RETURNING report_id",
    )
    .bind(id)
    // Only FAILED deliveries can be retried; anything else is indistinguishable from "not found".
    .fetch_optional(&st.pool)
    .await?
    .ok_or(AppError::NotFound)?;
    db::audit(
        &st.pool,
        claims.sub,
        "RETRY_ALERT",
        "report",
        Some(report_id),
        json!({ "alert_id": id }),
    )
    .await;
    Ok(Json(json!({ "id": id, "status": "PENDING" })))
}
