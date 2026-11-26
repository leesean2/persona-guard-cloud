//! Webhook alert delivery and evaluation-lease behaviour, against a real PostgreSQL and a local
//! HTTP server standing in for the webhook receiver.
//!
//! Run with: `DATABASE_URL=postgres://... cargo test --features db-tests --test alert_delivery`
#![cfg(feature = "db-tests")]

use std::{
    collections::VecDeque,
    sync::{Arc, Mutex},
    time::Duration,
};

use axum::{
    body::Body,
    extract::State,
    http::{header, HeaderMap, Method, Request, StatusCode},
    routing::post,
    Json, Router,
};
use http_body_util::BodyExt;
use jsonwebtoken::{encode, EncodingKey, Header};
use persona_guard::{api, auth::Claims, db, domain::Role, queue, AppState};
use serde_json::{json, Value};
use sqlx::PgPool;
use tower::ServiceExt;
use uuid::Uuid;

const SECRET: &str = "0123456789abcdef0123456789abcdef";

// ---- a fake webhook receiver ---------------------------------------------------------------

#[derive(Clone, Default)]
struct Sink {
    hits: Arc<Mutex<Vec<Received>>>,
    /// Status codes to answer with, in order; once empty the sink answers 200.
    script: Arc<Mutex<VecDeque<u16>>>,
    /// Holds each response this long (after recording the request).
    delay: Arc<Mutex<Duration>>,
}

#[derive(Clone, Debug)]
struct Received {
    idempotency_key: Option<String>,
    body: Value,
}

impl Sink {
    fn count(&self) -> usize {
        self.hits.lock().unwrap().len()
    }
    fn hits(&self) -> Vec<Received> {
        self.hits.lock().unwrap().clone()
    }
}

async fn receive(State(s): State<Sink>, headers: HeaderMap, Json(body): Json<Value>) -> StatusCode {
    s.hits.lock().unwrap().push(Received {
        idempotency_key: headers
            .get("idempotency-key")
            .and_then(|v| v.to_str().ok())
            .map(str::to_string),
        body,
    });
    let code = s.script.lock().unwrap().pop_front().unwrap_or(200);
    let delay = *s.delay.lock().unwrap();
    tokio::time::sleep(delay).await;
    StatusCode::from_u16(code).unwrap()
}

/// Starts the receiver on a free local port and returns its url.
async fn spawn_sink(script: &[u16]) -> (String, Sink) {
    let sink = Sink {
        script: Arc::new(Mutex::new(script.iter().copied().collect())),
        ..Default::default()
    };
    let app = Router::new()
        .route("/hook", post(receive))
        .with_state(sink.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    (format!("http://{addr}/hook"), sink)
}

// ---- app helpers ---------------------------------------------------------------------------

fn state(pool: PgPool, webhook: Option<String>) -> AppState {
    AppState {
        pool,
        jwt_secret: SECRET.into(),
        oidc: None,
        retention_days: 90,
        webhook_url: webhook,
        alert_min_level: persona_guard::notify::DEFAULT_ALERT_MIN_LEVEL,
        alert_detail: persona_guard::notify::AlertDetail::default(),
        alert_verdict: persona_guard::notify::VerdictAlerts::default(),
        // One vote closes a case here so the tests of other features stay short; `Config` refuses
        // a quorum below 3, and the quorum tests set 3 themselves.
        verdict_quorum: 1,
        reports_per_hour: 0,
        http: persona_guard::notify::http_client(),
        queue_wake: Default::default(),
        provisioning: persona_guard::provision::Provisioning::new(true, Duration::ZERO),
        domain_checker: None,
    }
}

async fn setup(pool: PgPool, webhook: Option<String>) -> (AppState, Router) {
    db::seed_rules(&pool).await.expect("seed rules");
    let st = state(pool, webhook);
    let app = api::router(st.clone());
    (st, app)
}

fn bearer(sub: Uuid, role: Role) -> String {
    let claims = Claims {
        sub,
        role,
        exp: (chrono::Utc::now().timestamp() + 3600) as usize,
        email: Some(format!("{sub}@example.com")),
        name: Some("tester".into()),
    };
    // jsonwebtoken fixes its crypto backend on first use; ours must come first.
    persona_guard::jwt_crypto::install();
    let t = encode(
        &Header::default(),
        &claims,
        &EncodingKey::from_secret(SECRET.as_bytes()).unwrap(),
    )
    .unwrap();
    format!("Bearer {t}")
}

async fn call(
    app: &Router,
    method: Method,
    path: &str,
    auth: &str,
    body: Option<Value>,
) -> (StatusCode, Value) {
    let b = Request::builder()
        .method(method)
        .uri(format!("/api/v1{path}"))
        .header(header::AUTHORIZATION, auth);
    let req = match body {
        Some(v) => b
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(v.to_string()))
            .unwrap(),
        None => b.body(Body::empty()).unwrap(),
    };
    let res = app.clone().oneshot(req).await.unwrap();
    let status = res.status();
    let bytes = res.into_body().collect().await.unwrap().to_bytes();
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

/// A report that scores CRITICAL (many request-type signals on a brand-new, senior-claiming account).
fn risky_report(handle: &str, image_hash: &str) -> Value {
    json!({
        "platform": "LINKEDIN", "handle": handle, "channel": "TELEGRAM",
        "summary": "recruiter asked for an external coding test",
        "request_types": ["CODING_TEST", "CHANNEL_MOVE", "FILE_INSTALL", "VIDEO_CALL_AVOID"],
        "attachments_received": true,
        "snapshot": {
            "account_created_at": (chrono::Utc::now() - chrono::Duration::days(5)).to_rfc3339(),
            "followers_count": 12, "post_count": 1,
            "claimed_company": "BigCorp", "claimed_title": "Senior Director",
            "profile_image_hash": image_hash
        }
    })
}

/// A report that stays LOW.
fn calm_report(handle: &str) -> Value {
    json!({
        "platform": "LINKEDIN", "handle": handle, "channel": "LINKEDIN",
        "summary": "colleague asked about a conference talk",
        "request_types": ["COLLAB"], "attachments_received": false,
        "snapshot": { "account_created_at": (chrono::Utc::now() - chrono::Duration::days(2000)).to_rfc3339(),
                      "followers_count": 5000, "post_count": 800 }
    })
}

async fn file_report(app: &Router, body: Value) -> Uuid {
    let (code, r) = call(
        app,
        Method::POST,
        "/reports",
        &bearer(Uuid::new_v4(), Role::Member),
        Some(body),
    )
    .await;
    assert_eq!(code, StatusCode::CREATED, "{r}");
    r["report_id"].as_str().unwrap().parse().unwrap()
}

#[derive(Debug)]
struct AlertRow {
    id: Uuid,
    status: String,
    attempts: i32,
    last_error: Option<String>,
    last_status: Option<i32>,
    due_in_secs: f64,
}

/// id, status, attempts, last_error, last_status, seconds until due
type AlertTuple = (Uuid, String, i32, Option<String>, Option<i32>, f64);

async fn alerts(pool: &PgPool) -> Vec<AlertRow> {
    let rows: Vec<AlertTuple> = sqlx::query_as(
        "SELECT id, status, attempts, last_error, last_status,
                extract(epoch FROM (run_after - now()))::float8
         FROM alert_deliveries ORDER BY created_at",
    )
    .fetch_all(pool)
    .await
    .unwrap();
    rows.into_iter()
        .map(
            |(id, status, attempts, last_error, last_status, due_in_secs)| AlertRow {
                id,
                status,
                attempts,
                last_error,
                last_status,
                due_in_secs,
            },
        )
        .collect()
}

async fn only_alert(pool: &PgPool) -> AlertRow {
    let mut all = alerts(pool).await;
    assert_eq!(all.len(), 1, "{all:?}");
    all.remove(0)
}

/// Skips the backoff wait.
async fn make_due(pool: &PgPool) {
    sqlx::query("UPDATE alert_deliveries SET run_after = now() WHERE status = 'PENDING'")
        .execute(pool)
        .await
        .unwrap();
}

// `&'static str`: sqlx 0.9 accepts only literal SQL (see `SqlSafeStr`).
async fn count(pool: &PgPool, sql: &'static str) -> i64 {
    sqlx::query_scalar(sql).fetch_one(pool).await.unwrap()
}

/// `count` for one report: `sql` binds the report id as `$1`.
async fn count_for(pool: &PgPool, sql: &'static str, report_id: Uuid) -> i64 {
    sqlx::query_scalar(sql)
        .bind(report_id)
        .fetch_one(pool)
        .await
        .unwrap()
}

/// `wait_until` for one report: `sql` binds the report id as `$1`.
async fn wait_for_report(pool: &PgPool, sql: &'static str, report_id: Uuid) {
    for _ in 0..500 {
        if sqlx::query_scalar::<_, bool>(sql)
            .bind(report_id)
            .fetch_one(pool)
            .await
            .unwrap()
        {
            return;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    panic!("condition never became true for report {report_id}: {sql}");
}

/// Polls until `sql` returns true (or fails the test after 10 seconds).
async fn wait_until(pool: &PgPool, sql: &'static str) {
    for _ in 0..500 {
        if sqlx::query_scalar::<_, bool>(sql)
            .fetch_one(pool)
            .await
            .unwrap()
        {
            return;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    panic!("condition never became true: {sql}");
}

// ---- delivery ------------------------------------------------------------------------------

#[sqlx::test(migrations = "./migrations")]
async fn high_risk_alert_is_queued_with_the_assessment_and_delivered_once(pool: PgPool) {
    let (url, sink) = spawn_sink(&[]).await;
    let (st, app) = setup(pool, Some(url)).await;
    let report_id = file_report(&app, risky_report("@deliver", "aaaa000011112222")).await;

    assert!(
        alerts(&st.pool).await.is_empty(),
        "nothing is queued before the evaluation"
    );
    assert!(queue::run_one(&st).await.unwrap());
    let queued = only_alert(&st.pool).await;
    assert_eq!(queued.status, "PENDING");
    assert_eq!(sink.count(), 0, "evaluation no longer sends inline");

    assert!(persona_guard::notify::deliver_one(&st).await.unwrap());
    let done = only_alert(&st.pool).await;
    assert_eq!(
        (done.status.as_str(), done.attempts, done.last_status),
        ("DONE", 1, Some(200))
    );
    assert!(
        !persona_guard::notify::deliver_one(&st).await.unwrap(),
        "nothing left to send"
    );

    let hits = sink.hits();
    assert_eq!(hits.len(), 1);
    let id = queued.id.to_string();
    assert_eq!(hits[0].idempotency_key.as_deref(), Some(id.as_str()));
    assert_eq!(hits[0].body["delivery_id"], id);
    assert_eq!(hits[0].body["report_id"], report_id.to_string());
    assert_eq!(hits[0].body["level"], "CRITICAL");
    for personal in ["handle", "summary", "bio_text", "body"] {
        assert!(
            hits[0].body.get(personal).is_none(),
            "payload must not carry {personal}"
        );
    }
}

/// A report can be evaluated again (a registry answer arrived later, an admin retried the job).
/// It must alert when it *reaches* the alert level, not every time it is evaluated at that level.
#[sqlx::test(migrations = "./migrations")]
async fn a_re_evaluation_alerts_only_when_the_report_newly_reaches_the_alert_level(pool: PgPool) {
    let (url, _sink) = spawn_sink(&[]).await;
    let (st, app) = setup(pool, Some(url)).await;

    // Already CRITICAL on the first evaluation: one alert, and none for the re-evaluation.
    let risky = file_report(&app, risky_report("@again", "bbbb000011112222")).await;
    assert!(queue::run_one(&st).await.unwrap());
    assert_eq!(alerts(&st.pool).await.len(), 1);
    assert!(queue::enqueue_if_idle(&st.pool, risky).await.unwrap());
    assert!(
        !queue::enqueue_if_idle(&st.pool, risky).await.unwrap(),
        "one waiting re-evaluation per report is enough"
    );
    assert!(queue::run_one(&st).await.unwrap());
    assert_eq!(
        count_for(
            &st.pool,
            "SELECT count(*) FROM assessments WHERE report_id = $1",
            risky
        )
        .await,
        2,
        "the report was evaluated twice"
    );
    assert_eq!(alerts(&st.pool).await.len(), 1, "but alerted once");

    // LOW at first, CRITICAL after new information: the escalation alerts.
    let later = file_report(&app, calm_report("@later")).await;
    assert!(queue::run_one(&st).await.unwrap());
    assert_eq!(
        alerts(&st.pool).await.len(),
        1,
        "a LOW report does not alert"
    );
    let (code, body) = call(
        &app,
        Method::POST,
        "/iocs",
        &bearer(Uuid::new_v4(), Role::Analyst),
        Some(json!({ "type": "HANDLE", "value": "@later", "source": "test", "confidence": 90 })),
    )
    .await;
    assert!(code.is_success(), "{code} {body}");
    assert!(queue::enqueue_if_idle(&st.pool, later).await.unwrap());
    assert!(queue::run_one(&st).await.unwrap());
    assert_eq!(
        alerts(&st.pool).await.len(),
        2,
        "reaching CRITICAL later alerts"
    );
}

#[sqlx::test(migrations = "./migrations")]
async fn transient_failures_are_retried_with_backoff_until_delivered(pool: PgPool) {
    let (url, sink) = spawn_sink(&[500, 503, 429]).await;
    let (st, app) = setup(pool, Some(url)).await;
    file_report(&app, risky_report("@flaky_hook", "bbbb000011112222")).await;
    queue::run_one(&st).await.unwrap();

    for (attempt, status) in [(1, 500), (2, 503), (3, 429)] {
        assert!(persona_guard::notify::deliver_one(&st).await.unwrap());
        let a = only_alert(&st.pool).await;
        assert_eq!(
            (a.status.as_str(), a.attempts, a.last_status),
            ("PENDING", attempt, Some(status))
        );
        assert!(a
            .last_error
            .as_deref()
            .unwrap()
            .contains(&status.to_string()));
        assert!(a.due_in_secs > 0.0, "retry waits for backoff");
        assert!(
            !persona_guard::notify::deliver_one(&st).await.unwrap(),
            "not due yet"
        );
        make_due(&st.pool).await;
    }
    assert!(persona_guard::notify::deliver_one(&st).await.unwrap());
    let a = only_alert(&st.pool).await;
    assert_eq!(
        (a.status.as_str(), a.attempts, a.last_status),
        ("DONE", 4, Some(200))
    );
    assert!(a.last_error.is_none());

    let keys: Vec<_> = sink.hits().into_iter().map(|h| h.idempotency_key).collect();
    assert_eq!(keys.len(), 4);
    assert!(
        keys.iter().all(|k| *k == keys[0]),
        "every attempt reuses one idempotency key"
    );
}

#[sqlx::test(migrations = "./migrations")]
async fn retries_are_bounded(pool: PgPool) {
    let (url, sink) = spawn_sink(&[500; 20]).await;
    let (st, app) = setup(pool, Some(url)).await;
    file_report(&app, risky_report("@always_down", "cccc000011112222")).await;
    queue::run_one(&st).await.unwrap();
    sqlx::query("UPDATE alert_deliveries SET max_attempts = 3")
        .execute(&st.pool)
        .await
        .unwrap();

    for _ in 0..3 {
        make_due(&st.pool).await;
        assert!(persona_guard::notify::deliver_one(&st).await.unwrap());
    }
    let a = only_alert(&st.pool).await;
    assert_eq!((a.status.as_str(), a.attempts), ("FAILED", 3));
    make_due(&st.pool).await;
    assert!(
        !persona_guard::notify::deliver_one(&st).await.unwrap(),
        "FAILED is final"
    );
    assert_eq!(sink.count(), 3);
}

#[sqlx::test(migrations = "./migrations")]
async fn configuration_errors_fail_at_once_and_an_admin_can_resend(pool: PgPool) {
    let (url, sink) = spawn_sink(&[404]).await;
    let (st, app) = setup(pool, Some(url)).await;
    file_report(&app, risky_report("@wrong_url", "dddd000011112222")).await;
    queue::run_one(&st).await.unwrap();

    assert!(persona_guard::notify::deliver_one(&st).await.unwrap());
    let a = only_alert(&st.pool).await;
    assert_eq!(
        (a.status.as_str(), a.attempts, a.last_status),
        ("FAILED", 1, Some(404)),
        "404 is not retried"
    );

    // Operators can see it...
    let (code, list) = call(
        &app,
        Method::GET,
        "/alerts?status=FAILED",
        &bearer(Uuid::new_v4(), Role::Admin),
        None,
    )
    .await;
    assert_eq!(code, StatusCode::OK);
    assert_eq!(list["items"][0]["id"], a.id.to_string());
    let (code, _) = call(
        &app,
        Method::GET,
        "/alerts",
        &bearer(Uuid::new_v4(), Role::Analyst),
        None,
    )
    .await;
    assert_eq!(code, StatusCode::FORBIDDEN);

    // ...and, once the receiver is fixed, resend it. Only admins may.
    let path = format!("/alerts/{}/retry", a.id);
    let (code, _) = call(
        &app,
        Method::POST,
        &path,
        &bearer(Uuid::new_v4(), Role::Analyst),
        None,
    )
    .await;
    assert_eq!(code, StatusCode::FORBIDDEN);
    let (code, _) = call(
        &app,
        Method::POST,
        &path,
        &bearer(Uuid::new_v4(), Role::Admin),
        None,
    )
    .await;
    assert_eq!(code, StatusCode::OK);
    let (code, _) = call(
        &app,
        Method::POST,
        &path,
        &bearer(Uuid::new_v4(), Role::Admin),
        None,
    )
    .await;
    assert_eq!(
        code,
        StatusCode::NOT_FOUND,
        "only FAILED deliveries can be resent"
    );

    assert!(persona_guard::notify::deliver_one(&st).await.unwrap());
    let a2 = only_alert(&st.pool).await;
    assert_eq!((a2.id, a2.status.as_str(), a2.attempts), (a.id, "DONE", 1));
    let hits = sink.hits();
    assert_eq!(hits.len(), 2);
    assert_eq!(
        hits[0].idempotency_key, hits[1].idempotency_key,
        "a resend is the same alert"
    );

    let (_, stats) = call(
        &app,
        Method::GET,
        "/stats/queue",
        &bearer(Uuid::new_v4(), Role::Analyst),
        None,
    )
    .await;
    assert_eq!(stats["alerts_by_status"]["DONE"], 1);
    assert_eq!(
        count(
            &st.pool,
            "SELECT count(*) FROM audit_logs WHERE action = 'RETRY_ALERT'"
        )
        .await,
        1
    );
}

#[sqlx::test(migrations = "./migrations")]
async fn an_unreachable_webhook_is_retried_and_its_secret_url_never_logged(pool: PgPool) {
    // Port 1 refuses connections. The path mimics a Slack webhook, whose secret lives in the url.
    let url = "http://127.0.0.1:1/services/T000/B000/SECRETTOKEN123".to_string();
    let (st, app) = setup(pool, Some(url)).await;
    let report_id = file_report(&app, risky_report("@no_route", "eeee000011112222")).await;
    queue::run_one(&st).await.unwrap();

    let job: String = sqlx::query_scalar("SELECT status FROM evaluation_jobs WHERE report_id = $1")
        .bind(report_id)
        .fetch_one(&st.pool)
        .await
        .unwrap();
    assert_eq!(job, "DONE", "a broken webhook never fails the evaluation");

    assert!(persona_guard::notify::deliver_one(&st).await.unwrap());
    let a = only_alert(&st.pool).await;
    assert_eq!((a.status.as_str(), a.last_status), ("PENDING", None));
    let err = a.last_error.unwrap();
    assert!(err.starts_with("request failed"), "{err}");
    assert!(
        !err.contains("SECRETTOKEN123") && !err.contains("/services/"),
        "url leaked: {err}"
    );
}

#[sqlx::test(migrations = "./migrations")]
async fn low_risk_reports_and_missing_webhooks_queue_nothing(pool: PgPool) {
    let (url, sink) = spawn_sink(&[]).await;
    let (st, app) = setup(pool.clone(), Some(url)).await;
    file_report(&app, calm_report("@calm")).await;
    queue::run_one(&st).await.unwrap();
    assert!(alerts(&st.pool).await.is_empty(), "LOW does not alert");

    let (st2, app2) = setup(pool, None).await;
    file_report(&app2, risky_report("@no_hook", "ffff000011112222")).await;
    queue::run_one(&st2).await.unwrap();
    assert!(
        alerts(&st2.pool).await.is_empty(),
        "no webhook configured, nothing to queue"
    );
    assert!(!persona_guard::notify::deliver_one(&st2).await.unwrap());
    assert_eq!(sink.count(), 0);
}

#[sqlx::test(migrations = "./migrations")]
async fn a_dead_deliverers_alert_is_reclaimed_but_a_live_one_is_left_alone(pool: PgPool) {
    let (url, sink) = spawn_sink(&[]).await;
    let (st, app) = setup(pool, Some(url)).await;
    file_report(&app, risky_report("@stale_a", "1010000011112222")).await;
    file_report(&app, risky_report("@stale_b", "2020000011112222")).await;
    while queue::run_one(&st).await.unwrap() {}
    let rows = alerts(&st.pool).await;
    let (dead, live) = (rows[0].id, rows[1].id);
    sqlx::query("UPDATE alert_deliveries SET status='RUNNING', attempts=1, locked_at = now() - interval '10 minutes' WHERE id = $1")
        .bind(dead).execute(&st.pool).await.unwrap();
    sqlx::query("UPDATE alert_deliveries SET status='RUNNING', attempts=1, locked_at = now() - interval '5 seconds' WHERE id = $1")
        .bind(live).execute(&st.pool).await.unwrap();

    assert!(persona_guard::notify::deliver_one(&st).await.unwrap());
    assert!(
        !persona_guard::notify::deliver_one(&st).await.unwrap(),
        "a live lease is not stolen"
    );
    let rows = alerts(&st.pool).await;
    let by_id = |id| rows.iter().find(|r| r.id == id).unwrap();
    assert_eq!(
        (by_id(dead).status.as_str(), by_id(dead).attempts),
        ("DONE", 2)
    );
    assert_eq!(by_id(live).status, "RUNNING");
    assert_eq!(sink.count(), 1);
}

#[sqlx::test(migrations = "./migrations")]
async fn a_crash_looping_alert_is_failed_without_another_send(pool: PgPool) {
    let (url, sink) = spawn_sink(&[]).await;
    let (st, app) = setup(pool, Some(url)).await;
    file_report(&app, risky_report("@crashy", "3030000011112222")).await;
    queue::run_one(&st).await.unwrap();
    // Every earlier attempt died mid-flight without recording anything.
    sqlx::query("UPDATE alert_deliveries SET status='RUNNING', attempts = max_attempts, locked_at = now() - interval '10 minutes'")
        .execute(&st.pool).await.unwrap();

    assert!(persona_guard::notify::deliver_one(&st).await.unwrap());
    let a = only_alert(&st.pool).await;
    assert_eq!(a.status, "FAILED");
    assert_eq!(a.last_error.as_deref(), Some("exceeded max attempts"));
    assert_eq!(sink.count(), 0);
}

// ---- shutdown ------------------------------------------------------------------------------

/// Resolves when `handle` has finished, or fails the test after `secs`.
async fn finishes_within(handle: tokio::task::JoinHandle<()>, secs: u64, what: &str) {
    tokio::time::timeout(Duration::from_secs(secs), handle)
        .await
        .unwrap_or_else(|_| panic!("{what} did not stop within {secs}s"))
        .unwrap();
}

#[sqlx::test(migrations = "./migrations")]
async fn idle_workers_stop_promptly_when_told_to(pool: PgPool) {
    let (url, _sink) = spawn_sink(&[]).await;
    let (st, _app) = setup(pool, Some(url)).await;
    let (tx, rx) = tokio::sync::watch::channel(false);
    let mut handles = queue::spawn_workers(st.clone(), 3, rx.clone());
    handles.push(persona_guard::notify::spawn_deliverer(st.clone(), rx));
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(
        handles.iter().all(|h| !h.is_finished()),
        "they keep running while no signal came"
    );

    tx.send(true).unwrap();
    for h in handles {
        // IDLE_POLL is 2s; waking on the signal must not wait for it.
        finishes_within(h, 1, "an idle worker").await;
    }
}

#[sqlx::test(migrations = "./migrations")]
async fn workers_stop_when_their_controller_disappears(pool: PgPool) {
    let (st, _app) = setup(pool, None).await;
    let (tx, rx) = tokio::sync::watch::channel(false);
    let handles = queue::spawn_workers(st, 2, rx);
    drop(tx); // e.g. main() returned early
    for h in handles {
        finishes_within(h, 1, "an orphaned worker").await;
    }
}

/// A worker that is busy when the signal arrives must finish its job rather than abandon it
/// (an abandoned job would sit RUNNING until its lease expires, 5 minutes later), and must not
/// start another one.
#[sqlx::test(migrations = "./migrations")]
async fn a_busy_worker_finishes_its_job_before_stopping_and_takes_no_more(pool: PgPool) {
    let (st, app) = setup(pool.clone(), None).await;
    let first = file_report(&app, risky_report("@in_flight", "7070000011112222")).await;
    let second = file_report(&app, risky_report("@never_started", "8080000011112222")).await;
    let status_of = |id: Uuid| {
        let pool = pool.clone();
        async move {
            sqlx::query_scalar::<_, String>(
                "SELECT status FROM evaluation_jobs WHERE report_id = $1",
            )
            .bind(id)
            .fetch_one(&pool)
            .await
            .unwrap()
        }
    };

    // Park the worker right after it claims a job (evaluation reads the rule table next).
    let mut gate = pool.begin().await.unwrap();
    sqlx::query("LOCK TABLE detection_rules IN ACCESS EXCLUSIVE MODE")
        .execute(&mut *gate)
        .await
        .unwrap();
    let (tx, rx) = tokio::sync::watch::channel(false);
    let mut handles = queue::spawn_workers(st.clone(), 1, rx);
    wait_until(
        &pool,
        "SELECT EXISTS (SELECT 1 FROM evaluation_jobs WHERE status = 'RUNNING')",
    )
    .await;

    tx.send(true).unwrap();
    tokio::time::sleep(Duration::from_millis(300)).await;
    let worker = handles.pop().unwrap();
    assert!(
        !worker.is_finished(),
        "it is still working on the job it claimed"
    );

    gate.commit().await.unwrap();
    finishes_within(worker, 5, "the busy worker").await;

    let (a, b) = (status_of(first).await, status_of(second).await);
    let mut seen = [a.as_str(), b.as_str()];
    seen.sort();
    assert_eq!(
        seen,
        ["DONE", "PENDING"],
        "one job finished, the other was left untouched"
    );
    assert_eq!(
        count(
            &pool,
            "SELECT count(*) FROM evaluation_jobs WHERE status = 'RUNNING'"
        )
        .await,
        0
    );
    assert_eq!(count(&pool, "SELECT count(*) FROM assessments").await, 1);
}

// ---- cleanup -------------------------------------------------------------------------------

#[sqlx::test(migrations = "./migrations")]
async fn finished_alerts_are_purged_after_their_keep_period_and_open_ones_never(pool: PgPool) {
    let (url, _sink) = spawn_sink(&[]).await;
    let (st, app) = setup(pool.clone(), Some(url)).await;
    for i in 0..7 {
        file_report(
            &app,
            risky_report(&format!("@purge_{i}"), &format!("{:016x}", 0x7000 + i)),
        )
        .await;
    }
    while queue::run_one(&st).await.unwrap() {}
    let ids: Vec<Uuid> = alerts(&pool).await.into_iter().map(|a| a.id).collect();
    assert_eq!(ids.len(), 7);

    // (status, finished this many days ago or NULL, expected to survive)
    let cases: [(&str, Option<i32>, bool); 7] = [
        ("DONE", Some(31), false),    // delivered, past 30 days
        ("DONE", Some(29), true),     // delivered, still within 30 days
        ("FAILED", Some(91), false),  // failed, past 90 days
        ("FAILED", Some(60), true),   // failed, admin still has time to resend
        ("PENDING", None, true),      // waiting for a retry: never purged...
        ("RUNNING", None, true),      // ...nor one in flight
        ("PENDING", Some(400), true), // even with a stale finished_at left behind by a resend
    ];
    for (id, (status, days, _)) in ids.iter().zip(cases.iter()) {
        sqlx::query(
            "UPDATE alert_deliveries SET status = $2,
                    finished_at = CASE WHEN $3::int IS NULL THEN NULL ELSE now() - make_interval(days => $3::int) END,
                    locked_at = CASE WHEN $2 = 'RUNNING' THEN now() END
             WHERE id = $1",
        )
        .bind(id)
        .bind(status)
        .bind(days)
        .execute(&pool)
        .await
        .unwrap();
    }

    assert_eq!(
        persona_guard::retention::purge_finished_alerts(&pool)
            .await
            .unwrap(),
        2
    );
    let left: Vec<Uuid> = alerts(&pool).await.into_iter().map(|a| a.id).collect();
    for (id, (status, days, keep)) in ids.iter().zip(cases.iter()) {
        assert_eq!(
            left.contains(id),
            *keep,
            "{status} finished {days:?} days ago"
        );
    }
    assert_eq!(
        persona_guard::retention::purge_finished_alerts(&pool)
            .await
            .unwrap(),
        0,
        "idempotent"
    );
    // Assessments are untouched by alert cleanup.
    assert_eq!(count(&pool, "SELECT count(*) FROM assessments").await, 7);
}

// ---- evaluation lease ----------------------------------------------------------------------

/// Worker 1 claims a job and stalls. Its lease expires and another worker takes the job over
/// (simulated with the exact update a claim performs, so that worker is guaranteed to still be
/// "busy"). Worker 1 then finishes *first*. It must not record its result: no assessment, no
/// alert, no audit entry, and the job must stay with its new owner.
///
/// The ordering matters. If both workers simply raced, `status = 'RUNNING'` alone would already
/// stop a second DONE, and a broken fencing check would go unnoticed (it did, in a first version
/// of this test, verified by deleting the check).
#[sqlx::test(migrations = "./migrations")]
async fn an_evaluation_that_lost_its_lease_discards_its_result_and_its_alert(pool: PgPool) {
    let (url, sink) = spawn_sink(&[]).await;
    let (st, app) = setup(pool.clone(), Some(url)).await;
    let report_id = file_report(&app, risky_report("@contested", "4040000011112222")).await;
    // Literal SQL with the report bound as $1 (sqlx 0.9 accepts only `&'static str` SQL).
    const ASSESSMENTS: &str = "SELECT count(*) FROM assessments WHERE report_id = $1";
    const ALERTS: &str = "SELECT count(*) FROM alert_deliveries WHERE report_id = $1";
    const AUDITS: &str =
        "SELECT count(*) FROM audit_logs WHERE action = 'ASSESS_REPORT' AND target_id = $1";

    // Evaluation reads the rule table right after claiming; an exclusive lock on it parks the
    // worker at exactly that point.
    let mut gate = pool.begin().await.unwrap();
    sqlx::query("LOCK TABLE detection_rules IN ACCESS EXCLUSIVE MODE")
        .execute(&mut *gate)
        .await
        .unwrap();
    let st1 = st.clone();
    let worker1 = tokio::spawn(async move { queue::run_one(&st1).await });
    wait_for_report(
        &pool,
        "SELECT EXISTS (SELECT 1 FROM evaluation_jobs WHERE report_id = $1 AND status = 'RUNNING' AND attempts = 1)",
        report_id,
    )
    .await;

    // Another worker claims the job (same columns `claim` sets) and is still working on it.
    sqlx::query("UPDATE evaluation_jobs SET locked_at = now(), attempts = attempts + 1 WHERE report_id = $1")
        .bind(report_id).execute(&pool).await.unwrap();

    gate.commit().await.unwrap(); // only worker 1 is waiting; it runs to completion now
    assert!(worker1.await.unwrap().unwrap());

    assert_eq!(
        count_for(&pool, ASSESSMENTS, report_id).await,
        0,
        "the stale worker's assessment was rolled back"
    );
    assert_eq!(
        count_for(&pool, ALERTS, report_id).await,
        0,
        "it queued no alert"
    );
    assert_eq!(
        count_for(&pool, AUDITS, report_id).await,
        0,
        "and logged no assessment"
    );
    assert_eq!(
        count_for(
            &pool,
            "SELECT count(*) FROM evaluation_jobs WHERE report_id = $1 AND status = 'RUNNING' AND attempts = 2",
            report_id
        )
        .await,
        1,
        "the job still belongs to its new owner"
    );

    // The new owner dies too; the next worker reclaims and finishes. Exactly one of everything.
    sqlx::query(
        "UPDATE evaluation_jobs SET locked_at = now() - interval '10 minutes' WHERE report_id = $1",
    )
    .bind(report_id)
    .execute(&pool)
    .await
    .unwrap();
    assert!(queue::run_one(&st).await.unwrap());
    wait_for_report(
        &pool,
        "SELECT EXISTS (SELECT 1 FROM evaluation_jobs WHERE report_id = $1 AND status = 'DONE' AND attempts = 3)",
        report_id,
    )
    .await;
    assert_eq!(count_for(&pool, ASSESSMENTS, report_id).await, 1);
    assert_eq!(count_for(&pool, ALERTS, report_id).await, 1);
    assert_eq!(count_for(&pool, AUDITS, report_id).await, 1);
    assert_eq!(sink.count(), 0, "nothing is sent until the deliverer runs");
}

/// A deliverer whose lease is taken over while its request is in flight must not mark the row:
/// the new owner decides. This is the at-least-once case, so the receiver may see the alert twice
/// (with the same idempotency key).
#[sqlx::test(migrations = "./migrations")]
async fn a_deliverer_that_lost_its_lease_leaves_the_row_to_its_new_owner(pool: PgPool) {
    let (url, sink) = spawn_sink(&[]).await;
    *sink.delay.lock().unwrap() = Duration::from_millis(800);
    let (st, app) = setup(pool.clone(), Some(url)).await;
    file_report(&app, risky_report("@slow_receiver", "6060000011112222")).await;
    queue::run_one(&st).await.unwrap();

    let st1 = st.clone();
    let deliverer1 = tokio::spawn(async move { persona_guard::notify::deliver_one(&st1).await });
    for _ in 0..200 {
        if sink.count() == 1 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(
        sink.count(),
        1,
        "the request reached the receiver, which is still answering"
    );

    // Another deliverer takes the row over while the first request is in flight.
    sqlx::query("UPDATE alert_deliveries SET locked_at = now(), attempts = attempts + 1")
        .execute(&pool)
        .await
        .unwrap();
    assert!(deliverer1.await.unwrap().unwrap());

    let a = only_alert(&pool).await;
    assert_eq!(
        (a.status.as_str(), a.attempts),
        ("RUNNING", 2),
        "the stale deliverer did not mark it DONE"
    );
    assert_eq!(a.last_status, None);

    // Its owner dies; the row is reclaimed and sent again with the same key.
    *sink.delay.lock().unwrap() = Duration::ZERO;
    sqlx::query("UPDATE alert_deliveries SET locked_at = now() - interval '10 minutes'")
        .execute(&pool)
        .await
        .unwrap();
    assert!(persona_guard::notify::deliver_one(&st).await.unwrap());
    assert_eq!(only_alert(&pool).await.status, "DONE");
    let hits = sink.hits();
    assert_eq!(hits.len(), 2, "at least once: the receiver saw it twice");
    assert_eq!(
        hits[0].idempotency_key, hits[1].idempotency_key,
        "and can de-duplicate on the key"
    );
}

#[sqlx::test(migrations = "./migrations")]
async fn a_crash_looping_evaluation_is_failed_instead_of_retried_forever(pool: PgPool) {
    let (st, app) = setup(pool, None).await;
    let report_id = file_report(&app, risky_report("@crash_eval", "5050000011112222")).await;
    sqlx::query("UPDATE evaluation_jobs SET status='RUNNING', attempts = max_attempts, locked_at = now() - interval '10 minutes'")
        .execute(&st.pool).await.unwrap();

    assert!(queue::run_one(&st).await.unwrap());
    let (status, err): (String, Option<String>) =
        sqlx::query_as("SELECT status, last_error FROM evaluation_jobs WHERE report_id = $1")
            .bind(report_id)
            .fetch_one(&st.pool)
            .await
            .unwrap();
    assert_eq!(
        (status.as_str(), err.as_deref()),
        ("FAILED", Some("exceeded max attempts"))
    );
    assert_eq!(count(&st.pool, "SELECT count(*) FROM assessments").await, 0);
}

// ---- final-verdict alerts ------------------------------------------------------------------

use persona_guard::notify::{AlertDetail, VerdictAlerts};

async fn setup_with(
    pool: PgPool,
    webhook: Option<String>,
    tune: impl FnOnce(&mut AppState),
) -> (AppState, Router) {
    db::seed_rules(&pool).await.expect("seed rules");
    let mut st = state(pool, webhook);
    tune(&mut st);
    let app = api::router(st.clone());
    (st, app)
}

async fn case_of(pool: &PgPool, report_id: Uuid) -> Uuid {
    sqlx::query_scalar("SELECT id FROM cases WHERE report_id = $1")
        .bind(report_id)
        .fetch_one(pool)
        .await
        .unwrap()
}

async fn close_case(app: &Router, case_id: Uuid, body: Value) -> (StatusCode, Value) {
    call(
        app,
        Method::POST,
        &format!("/cases/{case_id}/verdict"),
        &bearer(Uuid::new_v4(), Role::Analyst),
        Some(body),
    )
    .await
}

/// (kind, payload) of every queued alert, oldest first.
async fn queued(pool: &PgPool) -> Vec<(String, Value)> {
    sqlx::query_as("SELECT kind, payload FROM alert_deliveries ORDER BY created_at, id")
        .fetch_all(pool)
        .await
        .unwrap()
}

async fn verdict_alerts(pool: &PgPool) -> Vec<Value> {
    queued(pool)
        .await
        .into_iter()
        .filter(|(k, _)| k == "VERDICT")
        .map(|(_, p)| p)
        .collect()
}

#[sqlx::test(migrations = "./migrations")]
async fn a_verdict_on_an_alerted_case_is_queued_with_it_and_delivered_once(pool: PgPool) {
    let (url, sink) = spawn_sink(&[]).await;
    let (st, app) = setup(pool, Some(url)).await;
    let report_id = file_report(&app, risky_report("@verdict_a", "cccc000011112222")).await;
    queue::run_one(&st).await.unwrap();
    let case_id = case_of(&st.pool, report_id).await;
    assert!(persona_guard::notify::deliver_one(&st).await.unwrap());
    assert_eq!(sink.count(), 1, "the assessment alert went out first");

    let (code, r) = close_case(
        &app,
        case_id,
        json!({
            "verdict": "TRUE_POSITIVE",
            "note": "실명 홍길동 010-1234-5678",
            "signal_feedback": { "REQ_FILE_INSTALL": "CORRECT", "REQ_CHANNEL_MOVE": "CORRECT" }
        }),
    )
    .await;
    assert_eq!(code, StatusCode::OK, "{r}");
    assert_eq!(
        r["alert_queued"], true,
        "the screen tells the analyst an alert went out: {r}"
    );

    let all = queued(&st.pool).await;
    assert_eq!(
        all.iter().map(|(k, _)| k.as_str()).collect::<Vec<_>>(),
        ["ASSESSMENT", "VERDICT"]
    );
    assert!(persona_guard::notify::deliver_one(&st).await.unwrap());
    assert!(!persona_guard::notify::deliver_one(&st).await.unwrap());

    let hits = sink.hits();
    assert_eq!(hits.len(), 2);
    let b = &hits[1].body;
    assert_eq!(b["kind"], "VERDICT");
    assert_eq!(b["verdict"], "TRUE_POSITIVE");
    assert_eq!(b["case_id"], case_id.to_string());
    assert_eq!(b["report_id"], report_id.to_string());
    assert_eq!(b["initial_level"], "CRITICAL");
    assert_eq!(b["signal_feedback"], json!({ "correct": 2, "wrong": 0 }));
    let text = b["text"].as_str().unwrap();
    assert!(
        text.contains("🔴") && text.contains(&case_id.to_string()),
        "{text}"
    );
    assert!(text.contains("신호 피드백: 정탐 2건 / 오탐 0건"), "{text}");
    assert!(
        !b.to_string().contains("홍길동"),
        "the analyst note stays out unless ALERT_DETAIL=full: {b}"
    );
    assert_ne!(hits[1].idempotency_key, hits[0].idempotency_key);

    // A closed case refuses further verdicts (Option B: reopen first) and announces nothing.
    let (code, again) = close_case(&app, case_id, json!({ "verdict": "TRUE_POSITIVE" })).await;
    assert_eq!(code, StatusCode::CONFLICT, "{again}");
    assert!(!persona_guard::notify::deliver_one(&st).await.unwrap());
}

#[sqlx::test(migrations = "./migrations")]
async fn full_detail_adds_the_note_but_names_no_analyst(pool: PgPool) {
    let (url, sink) = spawn_sink(&[]).await;
    let (st, app) = setup_with(pool, Some(url), |s| s.alert_detail = AlertDetail::Full).await;
    let report_id = file_report(&app, risky_report("@verdict_full", "cccc000011112223")).await;
    queue::run_one(&st).await.unwrap();
    let case_id = case_of(&st.pool, report_id).await;
    let (code, r) = close_case(
        &app,
        case_id,
        json!({ "verdict": "FALSE_POSITIVE", "note": "채용 담당자 본인 확인됨" }),
    )
    .await;
    assert_eq!(code, StatusCode::OK, "{r}");
    while persona_guard::notify::deliver_one(&st).await.unwrap() {}
    let b = sink.hits().pop().unwrap().body;
    let text = b["text"].as_str().unwrap();
    assert!(
        text.contains("🟢") && text.contains("분석가 메모: `채용 담당자 본인 확인됨`"),
        "{text}"
    );
    assert_eq!(b["note"], "채용 담당자 본인 확인됨");
    assert!(
        b.get("assignee").is_none() && !text.contains("담당자:"),
        "a quorum verdict belongs to no single analyst: {b}"
    );
    assert_eq!(b["round"], 1);
    assert_eq!(b["votes"]["cast"], 1);
}

#[sqlx::test(migrations = "./migrations")]
async fn a_closed_case_refuses_verdicts_until_an_analyst_reopens_it(pool: PgPool) {
    let (url, _sink) = spawn_sink(&[]).await;
    let (st, app) = setup(pool, Some(url)).await;
    let report_id = file_report(&app, risky_report("@verdict_dup", "cccc000011112224")).await;
    queue::run_one(&st).await.unwrap();
    let case_id = case_of(&st.pool, report_id).await;
    let verdict = |v: &str| json!({ "verdict": v });

    let (code, _) = close_case(&app, case_id, verdict("FALSE_POSITIVE")).await;
    assert_eq!(code, StatusCode::OK);
    for v in ["FALSE_POSITIVE", "TRUE_POSITIVE"] {
        let (code, _) = close_case(&app, case_id, verdict(v)).await;
        assert_eq!(
            code,
            StatusCode::CONFLICT,
            "a closed case cannot be re-judged without reopening"
        );
    }
    assert_eq!(
        verdict_alerts(&st.pool).await.len(),
        1,
        "rejected attempts on a closed case send nothing"
    );

    // An admin cannot reopen a closed case; an analyst can (with a reason), which starts a new
    // voting round.
    let (code, _) = call(
        &app,
        Method::PATCH,
        &format!("/cases/{case_id}"),
        &bearer(Uuid::new_v4(), Role::Admin),
        Some(json!({ "status": "IN_REVIEW", "reason": "신고자가 추가 증거를 제출함" })),
    )
    .await;
    assert_eq!(code, StatusCode::FORBIDDEN);
    let (code, _) = call(
        &app,
        Method::PATCH,
        &format!("/cases/{case_id}"),
        &bearer(Uuid::new_v4(), Role::Analyst),
        Some(json!({ "status": "IN_REVIEW", "reason": "신고자가 추가 증거를 제출함" })),
    )
    .await;
    assert_eq!(code, StatusCode::OK);
    let (code, _) = close_case(&app, case_id, verdict("TRUE_POSITIVE")).await;
    assert_eq!(code, StatusCode::OK);
    let all = verdict_alerts(&st.pool).await;
    assert_eq!(all.len(), 2);
    assert_eq!(
        all.iter()
            .map(|p| p["verdict"].as_str().unwrap())
            .collect::<Vec<_>>(),
        ["FALSE_POSITIVE", "TRUE_POSITIVE"]
    );
    // The second alert says it is a re-review and what it replaces; the first does not.
    assert_eq!(all[0]["round"], 1);
    assert!(all[0].get("previous_verdict").is_none());
    assert!(!all[0]["text"].as_str().unwrap().contains("재검토"));
    assert_eq!(all[1]["round"], 2);
    assert_eq!(all[1]["previous_verdict"], "FALSE_POSITIVE");
    let text = all[1]["text"].as_str().unwrap();
    assert!(
        text.contains("재검토(2차) 최종 판정")
            && text.contains("이전 판정 오탐 → 이번 판정 정탐 (변경)"),
        "{text}"
    );
}

#[sqlx::test(migrations = "./migrations")]
async fn quorum_voting_closes_on_a_majority_with_final_blind_votes(pool: PgPool) {
    let (url, _sink) = spawn_sink(&[]).await;
    let (st, app) = setup_with(pool, Some(url), |s| s.verdict_quorum = 3).await;
    let a1 = bearer(Uuid::new_v4(), Role::Analyst);
    let a2 = bearer(Uuid::new_v4(), Role::Analyst);
    let a3 = bearer(Uuid::new_v4(), Role::Analyst);
    let admin = bearer(Uuid::new_v4(), Role::Admin);

    let vote = |who: &str, case_id: Uuid, body: Value| {
        let app = app.clone();
        let who = who.to_string();
        async move {
            call(
                &app,
                Method::POST,
                &format!("/cases/{case_id}/verdict"),
                &who,
                Some(body),
            )
            .await
        }
    };
    let reopen = |who: &str, case_id: Uuid, body: Value| {
        let app = app.clone();
        let who = who.to_string();
        async move {
            call(
                &app,
                Method::PATCH,
                &format!("/cases/{case_id}"),
                &who,
                Some(body),
            )
            .await
        }
    };

    // ---- 1. 2:1 — the first two analysts disagree, the third decides
    let r1 = file_report(&app, risky_report("@quorum_2to1", "dddd111122223331")).await;
    queue::run_one(&st).await.unwrap();
    let c1 = case_of(&st.pool, r1).await;

    let (code, v1) = vote(
        &a1,
        c1,
        json!({
            "verdict": "TRUE_POSITIVE",
            "note": "공식 채널로 확인: 사칭",
            "signal_feedback": { "REQ_FILE_INSTALL": "CORRECT", "REQ_CHANNEL_MOVE": "CORRECT" }
        }),
    )
    .await;
    assert_eq!(code, StatusCode::OK, "{v1}");
    assert_eq!(v1["status"], "IN_REVIEW");
    assert!(v1["verdict"].is_null());
    assert_eq!(v1["alert_queued"], false);
    assert_eq!(v1["votes"]["cast"], 1);
    assert_eq!(v1["votes"]["quorum"], 3);
    assert_eq!(v1["votes"]["majority"], 2);
    assert_eq!(v1["votes"]["remaining"], 2);
    assert_eq!(v1["votes"]["my_verdict"], "TRUE_POSITIVE");
    assert!(
        v1["votes"]["tally"].is_null(),
        "votes are secret while the case is open: {v1}"
    );
    assert!(
        verdict_alerts(&st.pool).await.is_empty(),
        "no alert while voting is in progress"
    );

    // A vote is final: the same analyst cannot vote again, neither to change it nor to add one.
    for again in ["FALSE_POSITIVE", "TRUE_POSITIVE"] {
        let (code, b) = vote(&a1, c1, json!({ "verdict": again })).await;
        assert_eq!(code, StatusCode::CONFLICT, "{b}");
    }
    let (_, list_a1) = call(&app, Method::GET, "/cases", &a1, None).await;
    assert_eq!(list_a1["items"][0]["votes"]["cast"], 1, "still one vote");
    assert_eq!(list_a1["items"][0]["votes"]["my_verdict"], "TRUE_POSITIVE");

    // Blind voting: the next analyst sees that one vote was cast, not which way it went --
    // neither in the list, nor in the case, nor in its timeline.
    let (_, list_a2) = call(&app, Method::GET, "/cases", &a2, None).await;
    assert!(list_a2["items"][0]["votes"]["my_verdict"].is_null());
    assert_eq!(list_a2["items"][0]["votes"]["cast"], 1);
    assert!(list_a2["items"][0]["votes"]["tally"].is_null());
    let (_, open_a2) = call(&app, Method::GET, &format!("/cases/{c1}"), &a2, None).await;
    assert!(open_a2["votes"]["tally"].is_null());
    assert!(open_a2["votes"]["ballots"].is_null());
    let vote_events: Vec<&Value> = open_a2["events"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|e| e["type"] == "VOTE")
        .collect();
    assert_eq!(vote_events.len(), 1, "the refused votes left no trace");
    assert!(vote_events[0]["body"].is_null());
    assert!(
        !open_a2.to_string().contains("TRUE_POSITIVE") && !open_a2.to_string().contains("사칭"),
        "nothing in an open case reveals another analyst's vote or note: {open_a2}"
    );

    // Nor in the audit log: admins read it while the case is open.
    let (code, logs) = call(&app, Method::GET, "/audit-logs?limit=50", &admin, None).await;
    assert_eq!(code, StatusCode::OK, "{logs}");
    let vote_logs: Vec<&Value> = logs["items"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|l| l["action"] == "CASE_VOTE" && l["target_id"] == c1.to_string())
        .collect();
    assert_eq!(vote_logs.len(), 1, "{logs}");
    assert!(
        !vote_logs[0].to_string().contains("TRUE_POSITIVE"),
        "an open vote's verdict is not in the audit log: {}",
        vote_logs[0]
    );

    // While the case is being voted on its report is not re-assessed.
    let (code, b) = call(
        &app,
        Method::POST,
        &format!("/reports/{r1}/reassess"),
        &a2,
        None,
    )
    .await;
    assert_eq!(code, StatusCode::CONFLICT, "{b}");

    // Second analyst disagrees (1 TP, 1 FP): still open (2/3, 1 remaining), no alert.
    let (code, v2) = vote(
        &a2,
        c1,
        json!({
            "verdict": "FALSE_POSITIVE",
            "note": "채용 공고가 실제로 있음",
            "signal_feedback": { "REQ_FILE_INSTALL": "WRONG" }
        }),
    )
    .await;
    assert_eq!(code, StatusCode::OK, "{v2}");
    assert_eq!(v2["status"], "IN_REVIEW");
    assert_eq!(v2["votes"]["cast"], 2);
    assert_eq!(v2["votes"]["remaining"], 1);
    assert!(verdict_alerts(&st.pool).await.is_empty());

    // Third analyst votes TRUE_POSITIVE -> 2:1, closes and queues 1 alert.
    let (code, v3) = vote(
        &a3,
        c1,
        json!({
            "verdict": "TRUE_POSITIVE",
            "signal_feedback": { "REQ_FILE_INSTALL": "CORRECT" }
        }),
    )
    .await;
    assert_eq!(code, StatusCode::OK, "{v3}");
    assert_eq!(v3["status"], "CLOSED");
    assert_eq!(v3["verdict"], "TRUE_POSITIVE");
    assert_eq!(v3["verdict_basis"], "MAJORITY");
    assert_eq!(v3["alert_queued"], true);
    assert_eq!(
        v3["signal_feedback"], 2,
        "REQ_FILE_INSTALL won 2:1, REQ_CHANNEL_MOVE 1:0"
    );
    let alerts1 = verdict_alerts(&st.pool).await;
    assert_eq!(alerts1.len(), 1);
    assert_eq!(alerts1[0]["verdict"], "TRUE_POSITIVE");
    assert_eq!(alerts1[0]["verdict_basis"], "MAJORITY");
    assert_eq!(
        alerts1[0]["votes"],
        json!({ "quorum": 3, "cast": 3,
                "tally": { "TRUE_POSITIVE": 2, "FALSE_POSITIVE": 1, "UNDETERMINED": 0 } })
    );
    assert!(
        alerts1[0]["text"]
            .as_str()
            .unwrap()
            .contains("분석가 투표 3명: 정탐 2 · 오탐 1 · 판단 불가 0"),
        "{}",
        alerts1[0]
    );
    // Once closed, the tally and each analyst's vote and note are open for comparison.
    let (_, closed_a2) = call(&app, Method::GET, &format!("/cases/{c1}"), &a2, None).await;
    assert_eq!(
        closed_a2["votes"]["tally"],
        json!({ "TRUE_POSITIVE": 2, "FALSE_POSITIVE": 1, "UNDETERMINED": 0 })
    );
    let ballots = closed_a2["votes"]["ballots"].as_array().unwrap();
    assert_eq!(ballots.len(), 3);
    assert_eq!(ballots[0]["verdict"], "TRUE_POSITIVE");
    assert_eq!(ballots[0]["note"], "공식 채널로 확인: 사칭");
    assert_eq!(ballots[1]["verdict"], "FALSE_POSITIVE");
    assert_eq!(ballots[1]["signal_feedback"]["REQ_FILE_INSTALL"], "WRONG");
    // A closed case can be re-assessed again.
    let (code, b) = call(
        &app,
        Method::POST,
        &format!("/reports/{r1}/reassess"),
        &a2,
        None,
    )
    .await;
    assert_eq!(code, StatusCode::OK, "{b}");

    // ---- 2. Two agreeing votes are a majority of three: the case closes without the third
    let r2 = file_report(&app, risky_report("@quorum_2to0", "dddd111122223332")).await;
    queue::run_one(&st).await.unwrap();
    let c2 = case_of(&st.pool, r2).await;
    let (_, e1) = vote(&a1, c2, json!({ "verdict": "FALSE_POSITIVE" })).await;
    assert_eq!(e1["status"], "IN_REVIEW");
    let (code, e2) = vote(&a2, c2, json!({ "verdict": "FALSE_POSITIVE" })).await;
    assert_eq!(code, StatusCode::OK, "{e2}");
    assert_eq!(e2["status"], "CLOSED", "{e2}");
    assert_eq!(e2["verdict"], "FALSE_POSITIVE");
    assert_eq!(e2["verdict_basis"], "MAJORITY");
    assert_eq!(e2["votes"]["cast"], 2);
    let alerts2 = verdict_alerts(&st.pool).await;
    assert_eq!(alerts2.len(), 2);
    assert_eq!(alerts2[1]["votes"]["cast"], 2);
    // Closed case rejects further votes until an admin reopens it.
    let (code, _) = vote(&a3, c2, json!({ "verdict": "TRUE_POSITIVE" })).await;
    assert_eq!(code, StatusCode::CONFLICT);
    assert_eq!(verdict_alerts(&st.pool).await.len(), 2);

    // ---- 3. Three-way split: undecided until everyone has voted, then UNDETERMINED/NO_MAJORITY
    let r3 = file_report(&app, risky_report("@quorum_split", "dddd111122223333")).await;
    queue::run_one(&st).await.unwrap();
    let c3 = case_of(&st.pool, r3).await;

    let (_, s1) = vote(&a1, c3, json!({ "verdict": "TRUE_POSITIVE" })).await;
    assert_eq!(s1["status"], "IN_REVIEW");
    let (_, s2) = vote(&a2, c3, json!({ "verdict": "FALSE_POSITIVE" })).await;
    assert_eq!(s2["status"], "IN_REVIEW");
    assert_eq!(verdict_alerts(&st.pool).await.len(), 2);

    let (code, s3) = vote(&a3, c3, json!({ "verdict": "UNDETERMINED" })).await;
    assert_eq!(code, StatusCode::OK, "{s3}");
    assert_eq!(s3["status"], "CLOSED");
    assert_eq!(s3["verdict"], "UNDETERMINED");
    assert_eq!(s3["verdict_basis"], "NO_MAJORITY");
    assert_eq!(s3["alert_queued"], true);
    let alerts3 = verdict_alerts(&st.pool).await;
    assert_eq!(alerts3.len(), 3);
    assert_eq!(alerts3[2]["verdict_basis"], "NO_MAJORITY");
    assert!(
        alerts3[2]["text"].as_str().unwrap().contains("과반 없음"),
        "{}",
        alerts3[2]
    );

    // ---- 4. Reopening needs an analyst and a reason (admins do not review cases)
    for body in [
        json!({ "status": "IN_REVIEW" }),
        json!({ "status": "IN_REVIEW", "reason": "   " }),
        json!({ "status": "IN_REVIEW", "reason": "x" }),
    ] {
        let (code, b) = reopen(&a2, c3, body.clone()).await;
        assert_eq!(code, StatusCode::BAD_REQUEST, "{body} -> {b}");
    }
    let why = "신고자가 추가 대화 내역을 제출함";
    let (code, b) = reopen(&admin, c3, json!({ "status": "IN_REVIEW", "reason": why })).await;
    assert_eq!(
        code,
        StatusCode::FORBIDDEN,
        "an admin cannot reopen a case, even with a reason: {b}"
    );
    let (_, still) = call(&app, Method::GET, &format!("/cases/{c3}"), &a1, None).await;
    assert_eq!(still["status"], "CLOSED", "refused attempts change nothing");
    assert_eq!(still["votes"]["round"], 1);

    let (code, b) = reopen(&a2, c3, json!({ "status": "IN_REVIEW", "reason": why })).await;
    assert_eq!(code, StatusCode::OK, "{b}");
    let (_, detail) = call(&app, Method::GET, &format!("/cases/{c3}"), &a1, None).await;
    assert_eq!(detail["status"], "IN_REVIEW");
    assert!(detail["verdict"].is_null());
    assert!(detail["verdict_basis"].is_null());
    assert_eq!(detail["votes"]["round"], 2);
    assert_eq!(detail["votes"]["cast"], 0);
    assert_eq!(detail["votes"]["remaining"], 3);
    assert!(detail["votes"]["my_verdict"].is_null());
    assert_eq!(detail["votes"]["can_review"], true);
    // An admin reads the case but does not vote: the refused vote is not counted.
    let (_, as_admin) = call(&app, Method::GET, &format!("/cases/{c3}"), &admin, None).await;
    assert_eq!(as_admin["votes"]["can_review"], false);
    let (code, b) = vote(&admin, c3, json!({ "verdict": "TRUE_POSITIVE" })).await;
    assert_eq!(code, StatusCode::FORBIDDEN, "an admin cannot vote: {b}");
    let (_, after) = call(&app, Method::GET, &format!("/cases/{c3}"), &a1, None).await;
    assert_eq!(
        after["votes"]["cast"], 0,
        "the admin's attempt left no vote"
    );
    assert!(
        detail["events"]
            .as_array()
            .unwrap()
            .iter()
            .any(|e| e["type"] == "REOPEN" && e["body"] == why),
        "the reason is on the timeline: {detail}"
    );
    let (reason, by): (Option<String>, Option<Uuid>) = sqlx::query_as(
        "SELECT reopen_reason, reopened_by FROM case_rounds WHERE case_id = $1 AND round = 1",
    )
    .bind(c3)
    .fetch_one(&st.pool)
    .await
    .unwrap();
    assert_eq!(reason.as_deref(), Some(why));
    assert!(by.is_some());
    let round1_rows: i64 =
        sqlx::query_scalar("SELECT count(*) FROM case_votes WHERE case_id = $1 AND round = 1")
            .bind(c3)
            .fetch_one(&st.pool)
            .await
            .unwrap();
    assert_eq!(round1_rows, 3, "round 1 votes remain for the audit trail");

    // A vote sent from a screen that still shows round 1 is refused, not counted in round 2.
    let (code, stale) = vote(&a1, c3, json!({ "verdict": "TRUE_POSITIVE", "round": 1 })).await;
    assert_eq!(code, StatusCode::CONFLICT, "{stale}");

    // Round 2: everyone may vote again (once); two agreeing votes close it.
    let (_, t1) = vote(&a1, c3, json!({ "verdict": "TRUE_POSITIVE", "round": 2 })).await;
    assert_eq!(t1["status"], "IN_REVIEW");
    let (code, t2) = vote(&a3, c3, json!({ "verdict": "TRUE_POSITIVE" })).await;
    assert_eq!(code, StatusCode::OK, "{t2}");
    assert_eq!(t2["status"], "CLOSED");
    assert_eq!(t2["verdict"], "TRUE_POSITIVE");
    let alerts4 = verdict_alerts(&st.pool).await;
    assert_eq!(alerts4.len(), 4);
    // The re-review's alert is told apart from the round-1 alert it replaces.
    assert_eq!(alerts4[3]["round"], 2);
    assert_eq!(alerts4[3]["previous_verdict"], "UNDETERMINED");
    let text = alerts4[3]["text"].as_str().unwrap();
    assert!(
        text.contains("재검토(2차) 최종 판정")
            && text.contains("이전 판정 판단 불가 → 이번 판정 정탐 (변경)")
            && text.contains("분석가 투표 2명: 정탐 2 · 오탐 0 · 판단 불가 0"),
        "{text}"
    );

    // ---- 4b. Whoever filed a report does not vote on its case (shared-secret tokens vote here
    //          because no SSO is configured in this state)
    let reporter = bearer(Uuid::new_v4(), Role::Analyst);
    let (code, own) = call(
        &app,
        Method::POST,
        "/reports",
        &reporter,
        Some(risky_report("@quorum_own_report", "dddd111122223334")),
    )
    .await;
    assert_eq!(code, StatusCode::CREATED, "{own}");
    let c4 = case_of(
        &st.pool,
        own["report_id"].as_str().unwrap().parse().unwrap(),
    )
    .await;
    let (code, b) = vote(&reporter, c4, json!({ "verdict": "FALSE_POSITIVE" })).await;
    assert_eq!(code, StatusCode::FORBIDDEN, "{b}");
    let (_, open) = call(&app, Method::GET, &format!("/cases/{c4}"), &a1, None).await;
    assert_eq!(
        open["votes"]["cast"], 0,
        "the reporter's vote was not counted"
    );
    let (code, b) = vote(&a1, c4, json!({ "verdict": "FALSE_POSITIVE" })).await;
    assert_eq!(code, StatusCode::OK, "others vote on it as usual: {b}");

    // ---- 5. What the rounds above look like as measurements (GET /stats/labels)
    let (code, labels) = call(&app, Method::GET, "/stats/labels", &a1, None).await;
    assert_eq!(code, StatusCode::OK, "{labels}");
    let q = &labels["quorum"];
    assert_eq!(q["rounds_closed"], 4, "c1, c2, c3 round 1, c3 round 2: {q}");
    assert_eq!(q["cases"], 3);
    assert_eq!(q["reopen"]["reopened_cases"], 1);
    assert_eq!(q["reopen"]["reopen_rate"], 1.0 / 3.0);
    assert_eq!(q["reopen"]["re_reviews_closed"], 1);
    assert_eq!(q["reopen"]["verdict_changed"], 1);
    assert_eq!(q["reopen"]["verdict_change_rate"], 1.0);
    assert_eq!(q["no_majority"]["rounds"], 1);
    assert_eq!(q["no_majority"]["rate"], 0.25);
    assert_eq!(q["agreement"]["rounds_with_several_votes"], 4);
    assert_eq!(q["agreement"]["unanimous_rounds"], 2, "c2 and c3 round 2");
    assert_eq!(q["agreement"]["split_rounds"], 2);
    // pairwise agreement per round: c1 (2:1) 1/3, c2 1, c3 round 1 (1:1:1) 0, c3 round 2 1
    let pairwise = q["agreement"]["mean_pairwise_agreement"].as_f64().unwrap();
    assert!(
        (pairwise - (1.0 / 3.0 + 1.0 + 0.0 + 1.0) / 4.0).abs() < 1e-9,
        "{q}"
    );
    // Analysts disagreed about REQ_FILE_INSTALL in c1; only one judged REQ_CHANNEL_MOVE.
    let sa = labels["signal_agreement"].as_array().unwrap();
    assert_eq!(
        sa[0]["rule"], "REQ_FILE_INSTALL",
        "contested rules come first: {sa:?}"
    );
    assert_eq!(sa[0]["contested_rounds"], 1);
    assert_eq!(sa[0]["compared_rounds"], 1);
    assert_eq!(sa[0]["contested_rate"], 1.0);
    assert_eq!(
        (&sa[0]["correct_votes"], &sa[0]["wrong_votes"]),
        (&json!(2), &json!(1))
    );
    let cm = sa.iter().find(|r| r["rule"] == "REQ_CHANNEL_MOVE").unwrap();
    assert_eq!(cm["compared_rounds"], 0);
    assert!(
        cm["contested_rate"].is_null(),
        "nothing to compare is not 0 %"
    );

    // The export says how each label was reached.
    let (code, export) = call(&app, Method::GET, "/labels/export", &admin, None).await;
    assert_eq!(code, StatusCode::OK, "{export}");
    let row = |case: Uuid| {
        export["items"]
            .as_array()
            .unwrap()
            .iter()
            .find(|r| r["case_id"] == case.to_string())
            .unwrap()
            .clone()
    };
    assert_eq!(row(c1)["label_confidence"], "MAJORITY");
    assert_eq!(
        (&row(c1)["votes"], &row(c1)["votes_agreeing"]),
        (&json!(3), &json!(2))
    );
    assert_eq!(row(c2)["label_confidence"], "UNANIMOUS");
    assert_eq!(row(c2)["re_reviewed"], false);
    assert_eq!(row(c3)["label_confidence"], "UNANIMOUS");
    assert_eq!(row(c3)["re_reviewed"], true);
    assert_eq!(row(c3)["review_round"], 2);
}

/// Different votes on every run: a random quorum and random verdicts from distinct analysts, until
/// the API closes the case. What it must do is worked out here independently of `quorum::tally`.
/// `PG_TEST_SEED=<n>` replays a run; a failure prints its seed.
#[sqlx::test(migrations = "./migrations")]
async fn random_vote_sequences_close_exactly_when_the_rule_says(pool: PgPool) {
    use persona_guard::testseed::{seed, Rng};
    let seed = seed();
    let mut rng = Rng::new(seed);
    const VERDICTS: [&str; 3] = ["TRUE_POSITIVE", "FALSE_POSITIVE", "UNDETERMINED"];

    for round in 0..6 {
        let quorum = *rng.pick(&[3u32, 5, 7]);
        let (url, _sink) = spawn_sink(&[]).await;
        let (st, app) = setup_with(pool.clone(), Some(url), |s| s.verdict_quorum = quorum).await;
        let report = file_report(
            &app,
            risky_report(
                &format!("@random_{seed}_{round}"),
                &format!("{:016x}", rng.next_u64()),
            ),
        )
        .await;
        while queue::run_one(&st).await.unwrap() {}
        let case = case_of(&st.pool, report).await;
        let before = verdict_alerts_for(&st.pool, report).await;

        let need = quorum / 2 + 1;
        let mut counts = [0u32; 3];
        let mut sequence = Vec::new();
        loop {
            let pick = rng.below(3) as usize;
            counts[pick] += 1;
            sequence.push(VERDICTS[pick]);
            let cast = sequence.len() as u32;
            let ctx = format!("seed {seed} round {round} quorum {quorum} votes {sequence:?}");
            let (code, out) = call(
                &app,
                Method::POST,
                &format!("/cases/{case}/verdict"),
                &bearer(Uuid::new_v4(), Role::Analyst),
                Some(json!({ "verdict": VERDICTS[pick] })),
            )
            .await;
            assert_eq!(code, StatusCode::OK, "{ctx}: {out}");
            let winner = (0..3).find(|&i| counts[i] >= need);
            let expected = match (winner, cast >= quorum) {
                (Some(i), _) => Some((VERDICTS[i], "MAJORITY")),
                (None, true) => Some(("UNDETERMINED", "NO_MAJORITY")),
                (None, false) => None,
            };
            let alerts = verdict_alerts_for(&st.pool, report).await - before;
            match expected {
                None => {
                    assert_eq!(out["status"], "IN_REVIEW", "{ctx}: {out}");
                    assert_eq!(out["votes"]["cast"], cast, "{ctx}");
                    assert_eq!(out["votes"]["remaining"], quorum - cast, "{ctx}");
                    assert!(out["votes"]["tally"].is_null(), "{ctx}");
                    assert_eq!(alerts, 0, "{ctx}: no alert before the case is decided");
                }
                Some((verdict, basis)) => {
                    assert_eq!(out["status"], "CLOSED", "{ctx}: {out}");
                    assert_eq!(out["verdict"], verdict, "{ctx}");
                    assert_eq!(out["verdict_basis"], basis, "{ctx}");
                    assert_eq!(alerts, 1, "{ctx}: exactly one alert when it closes");
                    break;
                }
            }
        }
        // One more analyst after the decision is refused and announces nothing.
        let (code, _) = call(
            &app,
            Method::POST,
            &format!("/cases/{case}/verdict"),
            &bearer(Uuid::new_v4(), Role::Analyst),
            Some(json!({ "verdict": "TRUE_POSITIVE" })),
        )
        .await;
        assert_eq!(code, StatusCode::CONFLICT, "seed {seed} round {round}");
        assert_eq!(verdict_alerts_for(&st.pool, report).await - before, 1);
    }
}

#[sqlx::test(migrations = "./migrations")]
async fn alert_verdict_modes_decide_which_closed_cases_announce(pool: PgPool) {
    for (mode, low_alerts, risky_alerts) in [
        (VerdictAlerts::Alerted, 0, 1),
        (VerdictAlerts::All, 1, 1),
        (VerdictAlerts::Off, 0, 0),
    ] {
        sqlx::query("DELETE FROM reports")
            .execute(&pool)
            .await
            .unwrap();
        let (url, _sink) = spawn_sink(&[]).await;
        let (st, app) = setup_with(pool.clone(), Some(url), |s| s.alert_verdict = mode).await;
        let low = file_report(&app, calm_report(&format!("@low_{mode:?}"))).await;
        let risky = file_report(
            &app,
            risky_report(&format!("@hi_{mode:?}"), "dddd000011112222"),
        )
        .await;
        while queue::run_one(&st).await.unwrap() {}
        for report in [low, risky] {
            let case = case_of(&st.pool, report).await;
            let (code, r) = close_case(&app, case, json!({ "verdict": "FALSE_POSITIVE" })).await;
            assert_eq!(code, StatusCode::OK, "{r}");
        }
        let by_report = |id: Uuid| verdict_alerts_for(&st.pool, id);
        assert_eq!(by_report(low).await, low_alerts, "LOW case, mode {mode:?}");
        assert_eq!(
            by_report(risky).await,
            risky_alerts,
            "risky case, mode {mode:?}"
        );
    }
}

async fn verdict_alerts_for(pool: &PgPool, report_id: Uuid) -> i64 {
    count_for(
        pool,
        "SELECT count(*) FROM alert_deliveries WHERE report_id = $1 AND kind = 'VERDICT'",
        report_id,
    )
    .await
}

#[sqlx::test(migrations = "./migrations")]
async fn a_report_that_reached_the_level_only_on_re_evaluation_still_announces(pool: PgPool) {
    let (url, _sink) = spawn_sink(&[]).await;
    let (st, app) = setup(pool, Some(url)).await;
    let report = file_report(&app, calm_report("@escalates")).await;
    queue::run_one(&st).await.unwrap();
    assert!(alerts(&st.pool).await.is_empty());
    let (code, body) = call(
        &app,
        Method::POST,
        "/iocs",
        &bearer(Uuid::new_v4(), Role::Analyst),
        Some(
            json!({ "type": "HANDLE", "value": "@escalates", "source": "test", "confidence": 90 }),
        ),
    )
    .await;
    assert!(code.is_success(), "{code} {body}");
    queue::enqueue_if_idle(&st.pool, report).await.unwrap();
    queue::run_one(&st).await.unwrap();
    assert_eq!(alerts(&st.pool).await.len(), 1, "the escalation alerted");

    let case = case_of(&st.pool, report).await;
    close_case(&app, case, json!({ "verdict": "TRUE_POSITIVE" })).await;
    let all = verdict_alerts(&st.pool).await;
    assert_eq!(all.len(), 1);
    assert_eq!(
        all[0]["initial_level"], "LOW",
        "the initial assessment is reported as it was"
    );
}

#[sqlx::test(migrations = "./migrations")]
async fn a_failed_verdict_leaves_no_alert_and_no_webhook_means_no_row(pool: PgPool) {
    let (url, _sink) = spawn_sink(&[]).await;
    let (st, app) = setup(pool.clone(), Some(url)).await;
    let report = file_report(&app, risky_report("@rolled_back", "eeee000011112222")).await;
    queue::run_one(&st).await.unwrap();
    let case = case_of(&st.pool, report).await;
    // A rule that did not fire rejects the whole verdict, the alert with it.
    let (code, _) = close_case(
        &app,
        case,
        json!({ "verdict": "TRUE_POSITIVE", "signal_feedback": { "IOC_HANDLE_MATCH": "CORRECT" } }),
    )
    .await;
    assert_eq!(code, StatusCode::BAD_REQUEST);
    assert!(verdict_alerts(&st.pool).await.is_empty());
    let status: String = sqlx::query_scalar("SELECT status::text FROM cases WHERE id = $1")
        .bind(case)
        .fetch_one(&st.pool)
        .await
        .unwrap();
    assert_ne!(status, "CLOSED", "the verdict itself was rolled back");

    // No webhook configured: nothing is queued (as for assessment alerts).
    let (st2, app2) = setup(pool, None).await;
    let report2 = file_report(&app2, risky_report("@no_hook", "eeee000011112223")).await;
    queue::run_one(&st2).await.unwrap();
    let case2 = case_of(&st2.pool, report2).await;
    close_case(&app2, case2, json!({ "verdict": "TRUE_POSITIVE" })).await;
    assert!(verdict_alerts(&st2.pool).await.is_empty());
}

#[sqlx::test(migrations = "./migrations")]
async fn the_alert_list_can_be_filtered_by_kind(pool: PgPool) {
    let (url, _sink) = spawn_sink(&[]).await;
    let (st, app) = setup(pool, Some(url)).await;
    let report = file_report(&app, risky_report("@kinds", "ffff000011112222")).await;
    queue::run_one(&st).await.unwrap();
    close_case(
        &app,
        case_of(&st.pool, report).await,
        json!({ "verdict": "UNDETERMINED" }),
    )
    .await;
    let admin = bearer(Uuid::new_v4(), Role::Admin);
    let kinds = |path: String| {
        let app = app.clone();
        let admin = admin.clone();
        async move {
            let (code, body) = call(&app, Method::GET, &path, &admin, None).await;
            (
                code,
                body["items"].as_array().map(|a| {
                    a.iter()
                        .map(|i| i["kind"].as_str().unwrap().to_string())
                        .collect::<Vec<_>>()
                }),
            )
        }
    };
    assert_eq!(kinds("/alerts".into()).await.1.unwrap().len(), 2);
    assert_eq!(
        kinds("/alerts?kind=VERDICT".into()).await.1.unwrap(),
        ["VERDICT"]
    );
    assert_eq!(
        kinds("/alerts?kind=ASSESSMENT".into()).await.1.unwrap(),
        ["ASSESSMENT"]
    );
    assert_eq!(
        kinds("/alerts?kind=NOPE".into()).await.0,
        StatusCode::BAD_REQUEST
    );
}
