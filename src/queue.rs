//! Asynchronous evaluation queue backed by Postgres.
//!
//! `POST /reports` stores the report and an `evaluation_jobs` row in one transaction, so a report
//! can never exist without its evaluation being scheduled. In-process workers claim jobs with
//! `FOR UPDATE SKIP LOCKED`, evaluate from stored data (see [`crate::replay`]) and write the
//! assessment together with the job's `DONE` mark in one transaction.
//!
//! * Retries: a failed attempt goes back to `PENDING` with exponential backoff, then `FAILED`
//!   after `max_attempts`; an admin can requeue it.
//! * Crash recovery: a `RUNNING` job whose lease is older than [`STALE_AFTER_SECS`] is reclaimed.
//! * No double results: `locked_at` is a fencing token. A worker that lost its lease (it was slow,
//!   not dead) finds the `DONE` update matching zero rows and rolls its assessment back.

use std::time::{Duration, Instant};

use anyhow::anyhow;
use chrono::{DateTime, Utc};
use serde_json::json;
use sqlx::{PgExecutor, PgPool, Row};
use uuid::Uuid;

use crate::{cluster, db, detection::Engine, domain::RiskLevel, notify, replay, AppState};

/// A `RUNNING` job untouched for this long is assumed to belong to a dead worker.
pub const STALE_AFTER_SECS: f64 = 300.0;
const IDLE_POLL: Duration = Duration::from_secs(2);
const MAX_BACKOFF_SECS: f64 = 300.0;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JobStatus {
    Pending,
    Running,
    Done,
    Failed,
}

impl JobStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "PENDING",
            Self::Running => "RUNNING",
            Self::Done => "DONE",
            Self::Failed => "FAILED",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        Some(match s {
            "PENDING" => Self::Pending,
            "RUNNING" => Self::Running,
            "DONE" => Self::Done,
            "FAILED" => Self::Failed,
            _ => return None,
        })
    }

    pub fn is_final(self) -> bool {
        matches!(self, Self::Done | Self::Failed)
    }
}

/// Seconds to wait before attempt `n + 1`, after `n` failed attempts.
pub fn backoff_secs(attempts: i32) -> f64 {
    let exp = (attempts.max(1) - 1).min(16) as u32;
    (5.0 * f64::from(2u32.pow(exp))).min(MAX_BACKOFF_SECS)
}

pub async fn enqueue(e: impl PgExecutor<'_>, report_id: Uuid) -> Result<Uuid, sqlx::Error> {
    sqlx::query_scalar("INSERT INTO evaluation_jobs (report_id) VALUES ($1) RETURNING id")
        .bind(report_id)
        .fetch_one(e)
        .await
}

/// Queues a re-evaluation unless one is already waiting or running for the report.
/// Returns whether a job was added.
pub async fn enqueue_if_idle(e: impl PgExecutor<'_>, report_id: Uuid) -> Result<bool, sqlx::Error> {
    let added = sqlx::query(
        "INSERT INTO evaluation_jobs (report_id)
         SELECT $1 WHERE NOT EXISTS (
             SELECT 1 FROM evaluation_jobs
             WHERE report_id = $1 AND status IN ('PENDING', 'RUNNING'))",
    )
    .bind(report_id)
    .execute(e)
    .await?
    .rows_affected();
    Ok(added > 0)
}

struct Claimed {
    id: Uuid,
    report_id: Uuid,
    attempts: i32,
    max_attempts: i32,
    /// Lease marker; every later write for this attempt must still match it.
    locked_at: DateTime<Utc>,
}

async fn claim(pool: &PgPool) -> Result<Option<Claimed>, sqlx::Error> {
    let row = sqlx::query(
        "UPDATE evaluation_jobs SET status = 'RUNNING', locked_at = now(), attempts = attempts + 1
         WHERE id = (
             SELECT id FROM evaluation_jobs
             WHERE (status = 'PENDING' AND run_after <= now())
                OR (status = 'RUNNING' AND locked_at < now() - make_interval(secs => $1::float8))
             ORDER BY run_after, created_at
             FOR UPDATE SKIP LOCKED LIMIT 1)
         RETURNING id, report_id, attempts, max_attempts, locked_at",
    )
    .bind(STALE_AFTER_SECS)
    .fetch_optional(pool)
    .await?;
    row.map(|r| {
        Ok(Claimed {
            id: r.try_get("id")?,
            report_id: r.try_get("report_id")?,
            attempts: r.try_get("attempts")?,
            max_attempts: r.try_get("max_attempts")?,
            locked_at: r.try_get("locked_at")?,
        })
    })
    .transpose()
}

/// Gives the job back after a failed attempt: retry with backoff, or `FAILED` once exhausted.
async fn release_failed(
    pool: &PgPool,
    job: &Claimed,
    error: &str,
) -> Result<JobStatus, sqlx::Error> {
    let msg: String = error.chars().take(500).collect();
    let status: Option<String> = sqlx::query_scalar(
        "UPDATE evaluation_jobs SET
             status = CASE WHEN attempts >= max_attempts THEN 'FAILED' ELSE 'PENDING' END,
             run_after = now() + make_interval(secs => $3::float8),
             finished_at = CASE WHEN attempts >= max_attempts THEN now() END,
             locked_at = NULL, last_error = $4
         WHERE id = $1 AND status = 'RUNNING' AND locked_at = $2
         RETURNING status",
    )
    .bind(job.id)
    .bind(job.locked_at)
    .bind(backoff_secs(job.attempts))
    .bind(msg)
    .fetch_optional(pool)
    .await?;
    Ok(status
        .as_deref()
        .and_then(JobStatus::parse)
        .unwrap_or(JobStatus::Failed))
}

async fn process(st: &AppState, job: &Claimed) -> anyhow::Result<()> {
    let mut inputs = replay::load_inputs(&st.pool, job.report_id)
        .await?
        .ok_or_else(|| anyhow!("report no longer exists"))?;
    replay::refresh_domain_checks(&st.pool, st.domain_checker.as_deref(), &mut inputs).await?;
    let rules = db::load_rules(&st.pool).await?;
    let iocs = db::load_iocs(&st.pool).await?;
    let configs = db::rule_configs(&rules);
    let engine = Engine::new(&configs);
    let reuse =
        replay::template_reuse_accounts(&st.pool, &inputs, replay::template_distance(&configs))
            .await?;
    let eval = replay::evaluate(&engine, &inputs, &iocs, reuse);

    let mut tx = st.pool.begin().await?;
    // A report can be evaluated more than once (a registry answer arrived later, an admin retried
    // the job). Alert only when it *reaches* the alert level: if the previous assessment already
    // alerted, the analysts know, and a second webhook for the same report is noise. Read before
    // the new assessment is inserted, in the same transaction.
    let previous_level: Option<String> = sqlx::query_scalar(
        "SELECT level::text FROM assessments WHERE report_id = $1 ORDER BY created_at DESC LIMIT 1",
    )
    .bind(job.report_id)
    .fetch_optional(&mut *tx)
    .await?;
    let already_alerted = previous_level
        .as_deref()
        .and_then(RiskLevel::parse)
        .is_some_and(|l| notify::should_alert(l, st.alert_min_level));
    let assessment_id = db::persist_assessment(
        &mut tx,
        &rules,
        job.report_id,
        inputs.stored.account_id,
        inputs.stored.snapshot_id,
        &eval,
    )
    .await?;
    let marked = sqlx::query(
        "UPDATE evaluation_jobs
         SET status = 'DONE', assessment_id = $3, finished_at = now(), locked_at = NULL,
             last_error = NULL
         WHERE id = $1 AND status = 'RUNNING' AND locked_at = $2",
    )
    .bind(job.id)
    .bind(job.locked_at)
    .bind(assessment_id)
    .execute(&mut *tx)
    .await?
    .rows_affected();
    if marked == 0 {
        // Lease was taken over while we worked; the other attempt owns the result.
        tx.rollback().await?;
        tracing::warn!(job = %job.id, "evaluation lease lost, discarding result");
        return Ok(());
    }
    // The alert is part of the result: queued in the same transaction, so it exists exactly when
    // the assessment does (see `notify`). Without a webhook there is nothing to queue.
    let alert = notify::should_alert(eval.level, st.alert_min_level) && !already_alerted;
    if alert && st.webhook_url.is_some() {
        let case_id: Option<Uuid> = sqlx::query_scalar("SELECT id FROM cases WHERE report_id = $1")
            .bind(job.report_id)
            .fetch_optional(&mut *tx)
            .await?;
        if let Some(case_id) = case_id {
            let body = notify::payload(
                job.report_id,
                case_id,
                eval.level,
                eval.score,
                &eval.signals,
                st.alert_detail,
            );
            notify::enqueue(&mut *tx, job.report_id, &body).await?;
        }
    }
    tx.commit().await?;
    if alert {
        tracing::warn!(report_id = %job.report_id, level = eval.level.as_str(), "high-risk report filed");
    }

    // Side effects happen only after the result is durable, and never fail the job.
    cluster::refresh_logged(&st.pool, inputs.stored.account_id).await;
    db::audit_as(
        &st.pool,
        None,
        "ASSESS_REPORT",
        "report",
        Some(job.report_id),
        json!({ "level": eval.level.as_str(), "score": eval.score, "job_id": job.id, "attempt": job.attempts }),
    )
    .await;
    Ok(())
}

/// Claims and runs one job. `Ok(true)` means a job was handled (whatever its outcome).
pub async fn run_one(st: &AppState) -> Result<bool, sqlx::Error> {
    let Some(job) = claim(&st.pool).await? else {
        return Ok(false);
    };
    if job.attempts > job.max_attempts {
        // Only reachable when earlier attempts died without reporting (worker crashes).
        release_failed(
            &st.pool,
            &Claimed {
                attempts: job.max_attempts,
                ..job
            },
            "exceeded max attempts",
        )
        .await?;
        return Ok(true);
    }
    if let Err(e) = process(st, &job).await {
        tracing::error!(job = %job.id, attempt = job.attempts, error = ?e, "evaluation attempt failed");
        let status = release_failed(&st.pool, &job, &format!("{e:#}")).await?;
        if status == JobStatus::Failed {
            tracing::error!(job = %job.id, report = %job.report_id, "evaluation job failed permanently");
        }
    }
    Ok(true)
}

/// Starts `n` workers. They stop with the process; unfinished work is picked up on restart
/// through the stale-lease rule.
///
/// When `shutdown` turns `true` (or its sender is dropped) a worker finishes the job it is
/// running, claims no further job and exits. Await the returned handles to wait for that. A job
/// that is cut off anyway (the process is killed) is still recovered by the stale-lease rule.
pub fn spawn_workers(
    st: AppState,
    n: usize,
    shutdown: tokio::sync::watch::Receiver<bool>,
) -> Vec<tokio::task::JoinHandle<()>> {
    (0..n)
        .map(|worker| {
            let st = st.clone();
            let mut shutdown = shutdown.clone();
            tokio::spawn(async move {
                tracing::info!(worker, "evaluation worker started");
                while !*shutdown.borrow() {
                    match run_one(&st).await {
                        Ok(true) => continue,
                        Ok(false) => {}
                        Err(e) => tracing::error!(error = ?e, "queue poll failed"),
                    }
                    tokio::select! {
                        _ = st.queue_wake.notified() => {}
                        _ = tokio::time::sleep(IDLE_POLL) => {}
                        // Err means the sender is gone, which also means "stop".
                        r = shutdown.changed() => if r.is_err() { break },
                    }
                }
                tracing::info!(worker, "evaluation worker stopped");
            })
        })
        .collect()
}

/// Waits until the job reaches `DONE`/`FAILED` or `timeout` passes; returns the last status seen.
pub async fn wait_for(
    pool: &PgPool,
    job_id: Uuid,
    timeout: Duration,
) -> Result<JobStatus, sqlx::Error> {
    let deadline = Instant::now() + timeout;
    loop {
        let s: String = sqlx::query_scalar("SELECT status FROM evaluation_jobs WHERE id = $1")
            .bind(job_id)
            .fetch_one(pool)
            .await?;
        let status = JobStatus::parse(&s).unwrap_or(JobStatus::Pending);
        if status.is_final() || Instant::now() >= deadline {
            return Ok(status);
        }
        tokio::time::sleep(Duration::from_millis(40)).await;
    }
}

/// Status of the newest job for a report; `None` for reports that predate the queue.
pub async fn latest_status(
    pool: &PgPool,
    report_id: Uuid,
) -> Result<Option<JobStatus>, sqlx::Error> {
    let s: Option<String> = sqlx::query_scalar(
        "SELECT status FROM evaluation_jobs WHERE report_id = $1 ORDER BY created_at DESC LIMIT 1",
    )
    .bind(report_id)
    .fetch_optional(pool)
    .await?;
    Ok(s.as_deref().and_then(JobStatus::parse))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn backoff_doubles_and_is_capped() {
        assert_eq!(backoff_secs(1), 5.0);
        assert_eq!(backoff_secs(2), 10.0);
        assert_eq!(backoff_secs(3), 20.0);
        assert_eq!(backoff_secs(10), MAX_BACKOFF_SECS);
        assert_eq!(backoff_secs(0), 5.0);
        assert_eq!(backoff_secs(i32::MAX), MAX_BACKOFF_SECS);
    }

    #[test]
    fn status_round_trips() {
        for s in [
            JobStatus::Pending,
            JobStatus::Running,
            JobStatus::Done,
            JobStatus::Failed,
        ] {
            assert_eq!(JobStatus::parse(s.as_str()), Some(s));
        }
        assert!(JobStatus::Done.is_final() && JobStatus::Failed.is_final());
        assert!(!JobStatus::Pending.is_final() && !JobStatus::Running.is_final());
        assert_eq!(JobStatus::parse("nope"), None);
    }
}
