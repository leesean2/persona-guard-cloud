//! Data minimisation: raw messages and profile snapshots are deleted once `retention_until`
//! passes. Assessments and verdicts are kept (without the personal detail) for rule tuning.

use std::time::Duration;

use sqlx::PgPool;

pub async fn purge_expired(pool: &PgPool) -> Result<(u64, u64), sqlx::Error> {
    let messages = sqlx::query(
        "DELETE FROM report_messages WHERE retention_until IS NOT NULL AND retention_until < now()",
    )
    .execute(pool)
    .await?
    .rows_affected();
    // assessments.snapshot_id is ON DELETE SET NULL, so history survives.
    let snapshots = sqlx::query(
        "DELETE FROM account_snapshots WHERE retention_until IS NOT NULL AND retention_until < now()",
    )
    .execute(pool)
    .await?
    .rows_affected();
    Ok((messages, snapshots))
}

/// Delivered alerts are only bookkeeping once the receiver has them.
pub const DELIVERED_ALERT_DAYS: i32 = 30;
/// Failed alerts stay longer so an admin can notice them and resend (`POST /alerts/:id/retry`).
pub const FAILED_ALERT_DAYS: i32 = 90;

/// Removes finished webhook deliveries (`alert_deliveries`) past their keep period. Rows still
/// PENDING or RUNNING are never touched. Alerts carry no personal data; this only bounds growth.
pub async fn purge_finished_alerts(pool: &PgPool) -> Result<u64, sqlx::Error> {
    Ok(sqlx::query(
        "DELETE FROM alert_deliveries
         WHERE (status = 'DONE'   AND finished_at < now() - make_interval(days => $1))
            OR (status = 'FAILED' AND finished_at < now() - make_interval(days => $2))",
    )
    .bind(DELIVERED_ALERT_DAYS)
    .bind(FAILED_ALERT_DAYS)
    .execute(pool)
    .await?
    .rows_affected())
}

/// Registry answers are refreshed while in use; one nobody needed for a year is just clutter.
pub const DOMAIN_CHECK_DAYS: i32 = 365;

pub async fn purge_stale_domain_checks(pool: &PgPool) -> Result<u64, sqlx::Error> {
    Ok(sqlx::query(
        "DELETE FROM domain_checks WHERE checked_at < now() - make_interval(days => $1)",
    )
    .bind(DOMAIN_CHECK_DAYS)
    .execute(pool)
    .await?
    .rows_affected())
}

pub fn spawn(pool: PgPool) {
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(Duration::from_secs(3600));
        loop {
            tick.tick().await;
            match purge_expired(&pool).await {
                Ok((m, s)) if m + s > 0 => {
                    tracing::info!(messages = m, snapshots = s, "purged expired data")
                }
                Ok(_) => {}
                Err(e) => tracing::error!(error = ?e, "retention purge failed"),
            }
            match purge_finished_alerts(&pool).await {
                Ok(n) if n > 0 => tracing::info!(alerts = n, "purged finished alert deliveries"),
                Ok(_) => {}
                Err(e) => tracing::error!(error = ?e, "alert purge failed"),
            }
            match purge_stale_domain_checks(&pool).await {
                Ok(n) if n > 0 => tracing::info!(domains = n, "purged stale domain checks"),
                Ok(_) => {}
                Err(e) => tracing::error!(error = ?e, "domain check purge failed"),
            }
        }
    });
}
