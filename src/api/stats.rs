use axum::{extract::State, Json};
use serde_json::{json, Map, Value};
use sqlx::{postgres::PgRow, Row};

use crate::{auth::Auth, domain::Role, error::AppError, AppState};

fn counts(rows: &[PgRow]) -> Result<Map<String, Value>, sqlx::Error> {
    let mut m = Map::new();
    for r in rows {
        m.insert(
            r.try_get::<String, _>("k")?,
            json!(r.try_get::<i64, _>("n")?),
        );
    }
    Ok(m)
}

#[derive(serde::Deserialize)]
pub struct TopParams {
    limit: Option<i64>,
}

/// `GET /stats/top-signals` — most frequently fired rules (latest assessment per report only),
/// with analyst verdict counts so noisy rules stand out when tuning weights.
pub async fn top_signals(
    State(st): State<AppState>,
    Auth(claims): Auth,
    axum::extract::Query(p): axum::extract::Query<TopParams>,
) -> Result<Json<Value>, AppError> {
    claims.role.require(Role::Analyst)?;
    let rows = sqlx::query(
        "SELECT d.code, d.category::text AS category, count(*)::bigint AS fired,
                count(*) FILTER (WHERE c.verdict = 'TRUE_POSITIVE')::bigint AS true_positive,
                count(*) FILTER (WHERE c.verdict = 'FALSE_POSITIVE')::bigint AS false_positive,
                count(*) FILTER (WHERE f.judgement = 'CORRECT')::bigint AS marked_correct,
                count(*) FILTER (WHERE f.judgement = 'WRONG')::bigint AS marked_wrong
         FROM signals s
         JOIN detection_rules d ON d.id = s.rule_id
         JOIN assessments a ON a.id = s.assessment_id
         JOIN cases c ON c.report_id = a.report_id
         LEFT JOIN signal_feedback f ON f.case_id = c.id AND f.rule_code = d.code
         WHERE a.id = (SELECT x.id FROM assessments x
                       WHERE x.report_id = a.report_id ORDER BY x.created_at DESC LIMIT 1)
         GROUP BY d.code, d.category
         ORDER BY fired DESC, d.code
         LIMIT $1",
    )
    .bind(p.limit.unwrap_or(10).clamp(1, 50))
    .fetch_all(&st.pool)
    .await?;
    let items = rows
        .iter()
        .map(|r| -> Result<Value, sqlx::Error> {
            Ok(json!({
                "rule": r.try_get::<String, _>("code")?,
                "category": r.try_get::<String, _>("category")?,
                "fired": r.try_get::<i64, _>("fired")?,
                "true_positive": r.try_get::<i64, _>("true_positive")?,
                "false_positive": r.try_get::<i64, _>("false_positive")?,
                // per-signal feedback: was the signal's own claim true, whatever the verdict
                "marked_correct": r.try_get::<i64, _>("marked_correct")?,
                "marked_wrong": r.try_get::<i64, _>("marked_wrong")?,
            }))
        })
        .collect::<Result<Vec<_>, _>>()?;
    Ok(Json(json!({ "items": items })))
}

/// `GET /stats/summary` — queue health: latest level per report, case status, analyst verdicts.
pub async fn summary(
    State(st): State<AppState>,
    Auth(claims): Auth,
) -> Result<Json<Value>, AppError> {
    claims.role.require(Role::Analyst)?;

    let levels = sqlx::query(
        "SELECT level::text AS k, count(*)::bigint AS n FROM (
             SELECT DISTINCT ON (report_id) level FROM assessments
             ORDER BY report_id, created_at DESC
         ) t GROUP BY level",
    )
    .fetch_all(&st.pool)
    .await?;
    let statuses =
        sqlx::query("SELECT status::text AS k, count(*)::bigint AS n FROM cases GROUP BY status")
            .fetch_all(&st.pool)
            .await?;
    let verdicts = sqlx::query(
        "SELECT verdict::text AS k, count(*)::bigint AS n FROM cases
         WHERE verdict IS NOT NULL GROUP BY verdict",
    )
    .fetch_all(&st.pool)
    .await?;

    let verdicts = counts(&verdicts)?;
    let n = |k: &str| verdicts.get(k).and_then(Value::as_i64).unwrap_or(0);
    let (tp, fp) = (n("TRUE_POSITIVE"), n("FALSE_POSITIVE"));
    let false_positive_rate = (tp + fp > 0).then(|| fp as f64 / (tp + fp) as f64);

    Ok(Json(json!({
        "by_level": counts(&levels)?,
        "by_status": counts(&statuses)?,
        "verdicts": verdicts,
        "false_positive_rate": false_positive_rate,
    })))
}
