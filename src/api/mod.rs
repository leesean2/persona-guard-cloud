use std::time::Duration;

use axum::{
    extract::{DefaultBodyLimit, Request, State},
    http::{header, HeaderValue, StatusCode},
    middleware::{self, Next},
    response::Response,
    routing::{get, post, put},
    Router,
};

const MAX_API_BODY_BYTES: usize = 512 * 1024;
const MAX_IOC_IMPORT_BYTES: usize = 4 * 1024 * 1024;
/// A report may carry the conversation (up to 200 messages); the report form checks the same
/// size before sending and says so in words instead of failing with a bare 413.
pub const MAX_REPORT_BODY_BYTES: usize = 2 * 1024 * 1024;

async fn security_headers(req: Request, next: Next) -> Response {
    let mut res = next.run(req).await;
    let h = res.headers_mut();
    h.entry(header::X_CONTENT_TYPE_OPTIONS)
        .or_insert_with(|| HeaderValue::from_static("nosniff"));
    h.entry(header::X_FRAME_OPTIONS)
        .or_insert_with(|| HeaderValue::from_static("DENY"));
    h.entry(header::REFERRER_POLICY)
        .or_insert_with(|| HeaderValue::from_static("no-referrer"));
    h.entry(header::CACHE_CONTROL)
        .or_insert_with(|| HeaderValue::from_static("no-store"));
    h.insert("x-ui-version", HeaderValue::from_static(ui::ui_version()));
    res
}

use crate::AppState;

mod alerts;
mod audit;
mod cases;
mod clusters;
mod iocs;
mod jobs;
mod labels;
mod reports;
mod rules;
mod stats;
mod ui;

/// `GET /ready` — 200 when a trivial query succeeds within 2 seconds, otherwise 503. The body
/// never says why: this endpoint is unauthenticated and must not leak connection details.
async fn ready(State(st): State<AppState>) -> (StatusCode, &'static str) {
    let ping = sqlx::query("SELECT 1").execute(&st.pool);
    match tokio::time::timeout(Duration::from_secs(2), ping).await {
        Ok(Ok(_)) => (StatusCode::OK, "ready"),
        _ => {
            tracing::warn!("readiness check failed: database unavailable");
            (StatusCode::SERVICE_UNAVAILABLE, "not ready")
        }
    }
}

pub fn router(state: AppState) -> Router {
    let v1 = Router::new()
        .route(
            "/reports",
            post(reports::create)
                .layer(DefaultBodyLimit::max(MAX_REPORT_BODY_BYTES))
                .get(reports::list),
        )
        .route("/reports/{id}", get(reports::get_one))
        .route("/reports/{id}/messages", post(reports::add_message))
        .route("/reports/{id}/reassess", post(reports::reassess))
        .route("/assessments/preview", post(reports::preview))
        .route("/cases", get(cases::list))
        .route("/cases/review-sample", post(cases::review_sample))
        .route("/cases/{id}", get(cases::get_one).patch(cases::patch))
        .route("/cases/{id}/comments", post(cases::comment))
        .route("/cases/{id}/verdict", post(cases::verdict))
        .route("/clusters", get(clusters::list))
        .route("/clusters/{id}", get(clusters::get_one))
        .route("/rules", get(rules::list))
        .route("/rules/simulate", post(rules::simulate))
        .route("/rules/{code}", put(rules::update))
        .route("/iocs", get(iocs::list).post(iocs::create))
        .route(
            "/iocs/import",
            post(iocs::import).layer(DefaultBodyLimit::max(MAX_IOC_IMPORT_BYTES)),
        )
        .route("/jobs", get(jobs::list))
        .route("/jobs/{id}/retry", post(jobs::retry))
        .route("/alerts", get(alerts::list))
        .route("/alerts/{id}/retry", post(alerts::retry))
        .route("/stats/queue", get(jobs::stats))
        .route("/stats/summary", get(stats::summary))
        .route("/stats/top-signals", get(stats::top_signals))
        .route("/stats/labels", get(labels::stats))
        .route("/labels/export", get(labels::export))
        .route("/audit-logs", get(audit::list))
        .layer(DefaultBodyLimit::max(MAX_API_BODY_BYTES));

    Router::new()
        // Liveness: the process answers. Deliberately independent of the database, so an
        // orchestrator does not restart a healthy process just because the database blinked.
        .route("/health", get(|| async { "ok" }))
        // Readiness: this instance can serve requests, i.e. the database answers.
        .route("/ready", get(ready))
        .nest("/api/v1", v1)
        .merge(ui::routes())
        .layer(middleware::from_fn(security_headers))
        .with_state(state)
}
