use axum::{
    extract::{Path, Query, State},
    Json,
};
use chrono::{DateTime, Utc};
use serde::Deserialize;
use serde_json::{json, Value};
use sqlx::Row;
use uuid::Uuid;

use crate::{auth::Auth, db, domain::Role, error::AppError, AppState};

#[derive(Deserialize)]
pub struct ListParams {
    limit: Option<i64>,
}

/// `GET /clusters` — largest first. Clusters only ever contain accounts that were reported.
pub async fn list(
    State(st): State<AppState>,
    Auth(claims): Auth,
    Query(p): Query<ListParams>,
) -> Result<Json<Value>, AppError> {
    claims.role.require(Role::Analyst)?;
    let rows = sqlx::query(
        "SELECT c.id, c.label, c.reason, c.created_at, count(m.account_id)::bigint AS members
         FROM clusters c JOIN cluster_members m ON m.cluster_id = c.id
         GROUP BY c.id ORDER BY members DESC, c.created_at DESC LIMIT $1",
    )
    .bind(p.limit.unwrap_or(50).clamp(1, 200))
    .fetch_all(&st.pool)
    .await?;
    let items = rows
        .iter()
        .map(|r| -> Result<Value, sqlx::Error> {
            Ok(json!({
                "id": r.try_get::<Uuid, _>("id")?,
                "label": r.try_get::<Option<String>, _>("label")?,
                "reason": r.try_get::<String, _>("reason")?,
                "member_count": r.try_get::<i64, _>("members")?,
                "created_at": r.try_get::<DateTime<Utc>, _>("created_at")?,
            }))
        })
        .collect::<Result<Vec<_>, _>>()?;
    Ok(Json(json!({ "items": items })))
}

/// `GET /clusters/:id` — members with the evidence that links them, and their reports' levels.
pub async fn get_one(
    State(st): State<AppState>,
    Auth(claims): Auth,
    Path(id): Path<Uuid>,
) -> Result<Json<Value>, AppError> {
    claims.role.require(Role::Analyst)?;
    let c = sqlx::query("SELECT label, reason, created_at FROM clusters WHERE id = $1")
        .bind(id)
        .fetch_optional(&st.pool)
        .await?
        .ok_or(AppError::NotFound)?;

    let rows = sqlx::query(
        "SELECT a.id, a.platform::text AS platform, a.handle, m.link_evidence,
                (SELECT count(*) FROM reports r WHERE r.account_id = a.id)::bigint AS reports,
                (SELECT x.level::text FROM assessments x WHERE x.account_id = a.id
                 ORDER BY x.created_at DESC LIMIT 1) AS latest_level
         FROM cluster_members m JOIN external_accounts a ON a.id = m.account_id
         WHERE m.cluster_id = $1 ORDER BY a.first_seen_at",
    )
    .bind(id)
    .fetch_all(&st.pool)
    .await?;
    let members = rows
        .iter()
        .map(|r| -> Result<Value, sqlx::Error> {
            Ok(json!({
                "account_id": r.try_get::<Uuid, _>("id")?,
                "platform": r.try_get::<String, _>("platform")?,
                "handle": r.try_get::<String, _>("handle")?,
                "link_evidence": r.try_get::<Value, _>("link_evidence")?,
                "reports": r.try_get::<i64, _>("reports")?,
                "latest_level": r.try_get::<Option<String>, _>("latest_level")?,
            }))
        })
        .collect::<Result<Vec<_>, _>>()?;

    db::audit(
        &st.pool,
        claims.sub,
        "VIEW_CLUSTER",
        "cluster",
        Some(id),
        json!({}),
    )
    .await;
    Ok(Json(json!({
        "id": id,
        "label": c.try_get::<Option<String>, _>("label")?,
        "reason": c.try_get::<String, _>("reason")?,
        "created_at": c.try_get::<DateTime<Utc>, _>("created_at")?,
        "members": members,
    })))
}
