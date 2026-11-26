//! persona-guard: a defensive triage tool.
//!
//! Organisation members report external accounts that contacted them. The engine scores each
//! report with explainable rules and a human analyst makes the final call. There is deliberately
//! no endpoint for looking up arbitrary accounts that were not reported.

pub mod api;
pub mod auth;
pub mod cluster;
pub mod config;
pub mod db;
pub mod detection;
pub mod domain;
pub mod domaincheck;
pub mod error;
pub mod jwt_crypto;
pub mod notify;
pub mod oidc;
pub mod provision;
pub mod queue;
pub mod quorum;
pub mod replay;
pub mod retention;
pub mod scoring;
pub mod testseed;
pub mod text;

use sqlx::PgPool;

#[derive(Clone)]
pub struct AppState {
    pub pool: PgPool,
    /// HS256 shared secret; empty = HS256 tokens are refused (company SSO only).
    pub jwt_secret: String,
    /// Company SSO (OIDC, RS256/ES256 via JWKS); `None` = only HS256 tokens are accepted.
    pub oidc: Option<std::sync::Arc<oidc::Oidc>>,
    pub retention_days: i64,
    /// Slack-compatible incoming webhook for alerts; `None` disables alerts.
    pub webhook_url: Option<String>,
    /// Lowest risk level that triggers an alert (`ALERT_MIN_LEVEL`, default HIGH).
    pub alert_min_level: domain::RiskLevel,
    /// How much an alert explains (`ALERT_DETAIL`, default `reasons`).
    pub alert_detail: notify::AlertDetail,
    /// Which closed cases announce their verdict (`ALERT_VERDICT`, default `alerted`).
    pub alert_verdict: notify::VerdictAlerts,
    /// Analysts whose votes decide a case (`VERDICT_QUORUM`, odd, 3..=9, default 3; see `quorum`).
    pub verdict_quorum: u32,
    /// Reports one user may file per hour (`REPORTS_PER_HOUR`, default 30; 0 = no limit).
    pub reports_per_hour: u32,
    pub http: reqwest::Client,
    /// Wakes idle evaluation workers right after a job is enqueued (they also poll).
    pub queue_wake: std::sync::Arc<tokio::sync::Notify>,
    /// Creates/refreshes `users` rows from verified SSO tokens (see `provision`).
    pub provisioning: provision::Provisioning,
    /// RDAP lookups for identity domains (see `domaincheck`); `None` = stored answers only.
    pub domain_checker: Option<std::sync::Arc<domaincheck::Checker>>,
}

/// Reads an HTTP response body up to `max_bytes`, failing early on `Content-Length` or while
/// streaming chunks so an adversarial upstream cannot exhaust process memory.
pub(crate) async fn read_bounded_body(
    mut resp: reqwest::Response,
    max_bytes: usize,
) -> Result<Vec<u8>, &'static str> {
    if resp.content_length().is_some_and(|n| n > max_bytes as u64) {
        return Err("response too large");
    }
    let cap = resp
        .content_length()
        .and_then(|n| usize::try_from(n).ok())
        .map_or(8192, |n| n.min(max_bytes));
    let mut body = Vec::with_capacity(cap);
    while let Some(chunk) = resp.chunk().await.map_err(|_| "body read failed")? {
        if body.len().saturating_add(chunk.len()) > max_bytes {
            return Err("response too large");
        }
        body.extend_from_slice(&chunk);
    }
    Ok(body)
}
