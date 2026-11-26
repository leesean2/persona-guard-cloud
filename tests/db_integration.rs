//! Integration tests against a real PostgreSQL. Each `#[sqlx::test]` gets its own fresh database
//! (migrations applied), so tests are isolated and can run in parallel.
//!
//! Run with: `DATABASE_URL=postgres://... cargo test --features db-tests`
#![cfg(feature = "db-tests")]

use std::time::Duration;

use axum::{
    body::Body,
    http::{header, Method, Request, StatusCode},
    Router,
};
use http_body_util::BodyExt;
use jsonwebtoken::{encode, EncodingKey, Header};
use persona_guard::{api, auth::Claims, db, domain::Role, queue, retention, AppState};
use serde_json::{json, Value};
use sqlx::PgPool;
use tower::ServiceExt;
use uuid::Uuid;

const SECRET: &str = "0123456789abcdef0123456789abcdef";

fn state(pool: PgPool) -> AppState {
    AppState {
        pool,
        jwt_secret: SECRET.into(),
        oidc: None,
        retention_days: 90,
        webhook_url: None,
        alert_min_level: persona_guard::notify::DEFAULT_ALERT_MIN_LEVEL,
        alert_detail: persona_guard::notify::AlertDetail::default(),
        alert_verdict: persona_guard::notify::VerdictAlerts::default(),
        // One vote closes a case here so the tests of other features stay short; `Config` refuses
        // a quorum below 3, and the quorum tests set 3 themselves.
        verdict_quorum: 1,
        reports_per_hour: 0,
        http: persona_guard::notify::http_client(),
        queue_wake: Default::default(),
        // Zero TTL: every request re-checks `users.is_active`.
        provisioning: persona_guard::provision::Provisioning::new(true, Duration::ZERO),
        // No network in tests; `registry_facts_*` installs a checker against a local fake registry.
        domain_checker: None,
    }
}

async fn setup(pool: PgPool) -> (AppState, Router) {
    db::seed_rules(&pool).await.expect("seed rules");
    let st = state(pool);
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
    let mut b = Request::builder()
        .method(method)
        .uri(format!("/api/v1{path}"))
        .header(header::AUTHORIZATION, auth);
    let req = match body {
        Some(v) => b
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(v.to_string()))
            .unwrap(),
        None => {
            b = b.header("x-empty", "1");
            b.body(Body::empty()).unwrap()
        }
    };
    let res = app.clone().oneshot(req).await.unwrap();
    let status = res.status();
    let bytes = res.into_body().collect().await.unwrap().to_bytes();
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

fn report_body(handle: &str, image_hash: &str) -> Value {
    let created = (chrono::Utc::now() - chrono::Duration::days(5)).to_rfc3339();
    json!({
        "platform": "LINKEDIN",
        "handle": handle,
        "channel": "TELEGRAM",
        "summary": "recruiter asked for an external coding test",
        "request_types": ["CODING_TEST", "CHANNEL_MOVE", "FILE_INSTALL"],
        "attachments_received": true,
        "snapshot": {
            "account_created_at": created,
            "followers_count": 12,
            "post_count": 1,
            "claimed_company": "BigCorp",
            "claimed_title": "Senior Director",
            "profile_image_hash": image_hash
        }
    })
}

/// Creates a report as `reporter` and returns (report_id, job_id).
async fn create_report(
    app: &Router,
    st: &AppState,
    reporter: Uuid,
    handle: &str,
    hash: &str,
) -> (Uuid, Uuid) {
    create_report_with(app, st, reporter, report_body(handle, hash)).await
}

async fn create_report_with(
    app: &Router,
    st: &AppState,
    reporter: Uuid,
    body: Value,
) -> (Uuid, Uuid) {
    let (code, r) = call(
        app,
        Method::POST,
        "/reports",
        &bearer(reporter, Role::Member),
        Some(body),
    )
    .await;
    assert_eq!(code, StatusCode::CREATED, "{r}");
    let report_id: Uuid = r["report_id"].as_str().unwrap().parse().unwrap();
    let job_id: Uuid = sqlx::query_scalar("SELECT id FROM evaluation_jobs WHERE report_id = $1")
        .bind(report_id)
        .fetch_one(&st.pool)
        .await
        .unwrap();
    (report_id, job_id)
}

async fn job_status(pool: &PgPool, job: Uuid) -> String {
    sqlx::query_scalar("SELECT status FROM evaluation_jobs WHERE id = $1")
        .bind(job)
        .fetch_one(pool)
        .await
        .unwrap()
}

#[sqlx::test(migrations = "./migrations")]
async fn readiness_is_ok_when_the_database_answers(pool: PgPool) {
    let (_st, app) = setup(pool).await;
    let res = app
        .oneshot(
            Request::builder()
                .uri("/ready")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
}

#[sqlx::test(migrations = "./migrations")]
async fn seeded_rules_match_the_engine(pool: PgPool) {
    db::seed_rules(&pool).await.unwrap();
    db::seed_rules(&pool).await.unwrap(); // idempotent
    let n: i64 = sqlx::query_scalar("SELECT count(*) FROM detection_rules")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(n as usize, persona_guard::detection::RULE_SPECS.len());
}

#[sqlx::test(migrations = "./migrations")]
async fn report_is_queued_then_assessed_with_audit_trail(pool: PgPool) {
    let (st, app) = setup(pool).await;
    let reporter = Uuid::new_v4();
    let (report_id, job) =
        create_report(&app, &st, reporter, "@fake_recruiter", "aaaa0000aaaa0000").await;

    // Created in the same transaction as the report, not yet processed.
    assert_eq!(job_status(&st.pool, job).await, "PENDING");
    assert_eq!(
        queue::latest_status(&st.pool, report_id).await.unwrap(),
        Some(queue::JobStatus::Pending)
    );

    assert!(
        queue::run_one(&st).await.unwrap(),
        "a job should have been claimed"
    );
    assert_eq!(job_status(&st.pool, job).await, "DONE");
    assert!(
        !queue::run_one(&st).await.unwrap(),
        "queue should now be empty"
    );

    let (code, r) = call(
        &app,
        Method::GET,
        &format!("/reports/{report_id}"),
        &bearer(reporter, Role::Member),
        None,
    )
    .await;
    assert_eq!(code, StatusCode::OK);
    assert_eq!(r["assessment_status"], "DONE");
    assert!(r["assessment"]["score"].as_f64().unwrap() > 0.0);

    let audited: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM audit_logs WHERE action = 'ASSESS_REPORT' AND target_id = $1",
    )
    .bind(report_id)
    .fetch_one(&st.pool)
    .await
    .unwrap();
    assert_eq!(audited, 1);
}

#[sqlx::test(migrations = "./migrations")]
async fn concurrent_workers_never_evaluate_a_report_twice(pool: PgPool) {
    let (st, app) = setup(pool).await;
    const N: usize = 24;
    for i in 0..N {
        create_report(
            &app,
            &st,
            Uuid::new_v4(),
            &format!("@acct_{i}"),
            &format!("{i:016x}"),
        )
        .await;
    }

    let mut workers = Vec::new();
    for _ in 0..6 {
        let st = st.clone();
        workers.push(tokio::spawn(async move {
            let mut handled = 0usize;
            while queue::run_one(&st).await.unwrap() {
                handled += 1;
            }
            handled
        }));
    }
    let mut total = 0;
    for w in workers {
        total += w.await.unwrap();
    }
    assert_eq!(total, N, "every job handled exactly once across workers");

    let assessed: i64 = sqlx::query_scalar("SELECT count(DISTINCT report_id) FROM assessments")
        .fetch_one(&st.pool)
        .await
        .unwrap();
    let rows: i64 = sqlx::query_scalar("SELECT count(*) FROM assessments")
        .fetch_one(&st.pool)
        .await
        .unwrap();
    assert_eq!(assessed as usize, N);
    assert_eq!(rows as usize, N, "no duplicate assessments");
    let done: i64 =
        sqlx::query_scalar("SELECT count(*) FROM evaluation_jobs WHERE status = 'DONE'")
            .fetch_one(&st.pool)
            .await
            .unwrap();
    assert_eq!(done as usize, N);
}

#[sqlx::test(migrations = "./migrations")]
async fn failures_back_off_then_fail_permanently_and_admin_can_retry(pool: PgPool) {
    let (st, app) = setup(pool).await;
    let (_, job) = create_report(&app, &st, Uuid::new_v4(), "@flaky", "bbbb1111bbbb1111").await;
    sqlx::query("UPDATE evaluation_jobs SET max_attempts = 2 WHERE id = $1")
        .bind(job)
        .execute(&st.pool)
        .await
        .unwrap();

    // Break evaluation: the rules table disappears.
    sqlx::query("ALTER TABLE detection_rules RENAME TO detection_rules_broken")
        .execute(&st.pool)
        .await
        .unwrap();

    assert!(queue::run_one(&st).await.unwrap());
    assert_eq!(
        job_status(&st.pool, job).await,
        "PENDING",
        "first failure is retried"
    );
    let (attempts, err, wait): (i32, Option<String>, f64) = sqlx::query_as(
        "SELECT attempts, last_error, extract(epoch FROM (run_after - now()))::float8 FROM evaluation_jobs WHERE id = $1",
    )
    .bind(job)
    .fetch_one(&st.pool)
    .await
    .unwrap();
    assert_eq!(attempts, 1);
    assert!(err.is_some(), "error message is recorded");
    assert!(wait > 0.0, "retry is delayed by backoff, got {wait}");
    assert!(!queue::run_one(&st).await.unwrap(), "job is not due yet");

    // Backoff elapsed -> second failure exhausts max_attempts.
    sqlx::query("UPDATE evaluation_jobs SET run_after = now() WHERE id = $1")
        .bind(job)
        .execute(&st.pool)
        .await
        .unwrap();
    assert!(queue::run_one(&st).await.unwrap());
    assert_eq!(job_status(&st.pool, job).await, "FAILED");
    let finished: bool =
        sqlx::query_scalar("SELECT finished_at IS NOT NULL FROM evaluation_jobs WHERE id = $1")
            .bind(job)
            .fetch_one(&st.pool)
            .await
            .unwrap();
    assert!(finished);

    // Repair the cause; only an admin may requeue.
    sqlx::query("ALTER TABLE detection_rules_broken RENAME TO detection_rules")
        .execute(&st.pool)
        .await
        .unwrap();
    let (code, _) = call(
        &app,
        Method::POST,
        &format!("/jobs/{job}/retry"),
        &bearer(Uuid::new_v4(), Role::Analyst),
        None,
    )
    .await;
    assert_eq!(code, StatusCode::FORBIDDEN);
    let (code, body) = call(
        &app,
        Method::POST,
        &format!("/jobs/{job}/retry"),
        &bearer(Uuid::new_v4(), Role::Admin),
        None,
    )
    .await;
    assert!(code.is_success(), "{code} {body}");
    assert_eq!(job_status(&st.pool, job).await, "PENDING");

    assert!(queue::run_one(&st).await.unwrap());
    assert_eq!(job_status(&st.pool, job).await, "DONE");
}

#[sqlx::test(migrations = "./migrations")]
async fn stale_running_jobs_are_reclaimed_but_fresh_ones_are_not(pool: PgPool) {
    let (st, app) = setup(pool).await;
    let (_, stale) = create_report(&app, &st, Uuid::new_v4(), "@stale", "cccc2222cccc2222").await;
    let (_, fresh) = create_report(&app, &st, Uuid::new_v4(), "@fresh", "dddd3333dddd3333").await;

    // `stale` belongs to a worker that died 10 minutes ago, `fresh` is being worked on right now.
    sqlx::query("UPDATE evaluation_jobs SET status='RUNNING', attempts=1, locked_at = now() - interval '10 minutes' WHERE id = $1")
        .bind(stale).execute(&st.pool).await.unwrap();
    sqlx::query("UPDATE evaluation_jobs SET status='RUNNING', attempts=1, locked_at = now() - interval '10 seconds' WHERE id = $1")
        .bind(fresh).execute(&st.pool).await.unwrap();

    assert!(queue::run_one(&st).await.unwrap());
    assert_eq!(
        job_status(&st.pool, stale).await,
        "DONE",
        "dead worker's job is taken over"
    );
    assert!(
        !queue::run_one(&st).await.unwrap(),
        "a live lease must not be stolen"
    );
    assert_eq!(job_status(&st.pool, fresh).await, "RUNNING");
}

#[sqlx::test(migrations = "./migrations")]
async fn retention_purges_raw_text_but_keeps_assessments(pool: PgPool) {
    let (st, app) = setup(pool).await;
    let reporter = Uuid::new_v4();
    let (report_id, _) = create_report(&app, &st, reporter, "@purge_me", "eeee4444eeee4444").await;
    queue::run_one(&st).await.unwrap();

    let text = "Hello there I really liked your recent open source work and would love to discuss a paid contract opportunity with you this week";
    let (code, r) = call(
        &app,
        Method::POST,
        &format!("/reports/{report_id}/messages"),
        &bearer(reporter, Role::Member),
        Some(json!({"direction": "INBOUND", "body": text})),
    )
    .await;
    assert!(code.is_success(), "{code} {r}");

    // Nothing is expired yet.
    assert_eq!(retention::purge_expired(&st.pool).await.unwrap(), (0, 0));

    sqlx::query("UPDATE report_messages SET retention_until = now() - interval '1 day'")
        .execute(&st.pool)
        .await
        .unwrap();
    sqlx::query("UPDATE account_snapshots SET retention_until = now() - interval '1 day'")
        .execute(&st.pool)
        .await
        .unwrap();
    let (messages, snapshots) = retention::purge_expired(&st.pool).await.unwrap();
    assert_eq!((messages, snapshots), (1, 1));

    let left: i64 = sqlx::query_scalar("SELECT count(*) FROM report_messages")
        .fetch_one(&st.pool)
        .await
        .unwrap();
    assert_eq!(left, 0);
    let kept: i64 = sqlx::query_scalar("SELECT count(*) FROM assessments WHERE report_id = $1")
        .bind(report_id)
        .fetch_one(&st.pool)
        .await
        .unwrap();
    assert_eq!(kept, 1, "assessment history survives the purge");
}

#[sqlx::test(migrations = "./migrations")]
async fn reports_sharing_a_profile_image_are_clustered(pool: PgPool) {
    let (st, app) = setup(pool).await;
    let hash = "ffff5555ffff5555";
    // The twins differ in company and creation date so only the shared image can link them.
    let mut twin_two = report_body("@twin_two", hash);
    twin_two["snapshot"]["claimed_company"] = json!("OtherCorp");
    twin_two["snapshot"]["account_created_at"] =
        json!((chrono::Utc::now() - chrono::Duration::days(200)).to_rfc3339());
    create_report(&app, &st, Uuid::new_v4(), "@twin_one", hash).await;
    create_report_with(&app, &st, Uuid::new_v4(), twin_two).await;
    // No shared image, company or creation window with either twin.
    let mut unrelated = report_body("@unrelated", "1234123412341234");
    unrelated["snapshot"]["claimed_company"] = json!("ThirdCorp");
    unrelated["snapshot"]["account_created_at"] =
        json!((chrono::Utc::now() - chrono::Duration::days(400)).to_rfc3339());
    create_report_with(&app, &st, Uuid::new_v4(), unrelated).await;
    while queue::run_one(&st).await.unwrap() {}

    let sizes: Vec<i64> = sqlx::query_scalar(
        "SELECT (SELECT count(*) FROM cluster_members m WHERE m.cluster_id = c.id) FROM clusters c",
    )
    .fetch_all(&st.pool)
    .await
    .unwrap();
    assert_eq!(
        sizes,
        vec![2],
        "exactly one cluster, containing the two accounts with the same image"
    );
}

#[sqlx::test(migrations = "./migrations")]
async fn queued_evaluation_measures_account_age_at_the_reported_first_contact(pool: PgPool) {
    let (st, app) = setup(pool).await;
    let now = chrono::Utc::now();
    let reporter = Uuid::new_v4();

    let signals_of = |report_id: Uuid| {
        let app = app.clone();
        async move {
            let (code, r) = call(
                &app,
                Method::GET,
                &format!("/reports/{report_id}"),
                &bearer(reporter, Role::Member),
                None,
            )
            .await;
            assert_eq!(code, StatusCode::OK, "{r}");
            r["assessment"]["signals"]
                .as_array()
                .expect("assessed")
                .iter()
                .map(|s| s["rule"].as_str().unwrap().to_string())
                .collect::<Vec<_>>()
        }
    };

    // Account created 130 days ago, first contact 5 days after that, reported "today".
    let mut with_contact = report_body("@made_for_the_job", "0a0a0a0a0a0a0a0a");
    with_contact["snapshot"]["account_created_at"] =
        json!((now - chrono::Duration::days(130)).to_rfc3339());
    with_contact["first_contact_at"] = json!((now - chrono::Duration::days(125)).to_rfc3339());
    let (with_id, _) = create_report_with(&app, &st, reporter, with_contact).await;

    // Same account data but no contact time: it can only be judged as of today (130 days old).
    let mut without_contact = report_body("@made_for_the_job_2", "0b0b0b0b0b0b0b0b");
    without_contact["snapshot"]["account_created_at"] =
        json!((now - chrono::Duration::days(130)).to_rfc3339());
    let (without_id, _) = create_report_with(&app, &st, reporter, without_contact).await;

    while queue::run_one(&st).await.unwrap() {}

    assert!(signals_of(with_id)
        .await
        .contains(&"META_NEW_ACCOUNT".to_string()));
    assert!(!signals_of(without_id)
        .await
        .contains(&"META_NEW_ACCOUNT".to_string()));
}

#[sqlx::test(migrations = "./migrations")]
async fn ioc_evasions_are_caught_end_to_end(pool: PgPool) {
    let (st, app) = setup(pool).await;
    let reporter = Uuid::new_v4();
    let analyst = Uuid::new_v4();
    let (code, b) = call(&app, Method::POST, "/iocs", &bearer(analyst, Role::Analyst),
        Some(json!({"type": "DOMAIN", "value": "verifyid.example", "source": "it", "confidence": 90}))).await;
    assert!(code.is_success(), "{code} {b}");

    // A report is a bare minimum one: no metadata signals, only the link varies.
    let report_with_url = |handle: &str, url: &str| {
        let mut b = report_body(handle, &format!("{:016x}", handle.len() as u64 * 7919));
        b["snapshot"] = json!({});
        b["request_types"] = json!(["COLLAB"]);
        b["attachments_received"] = json!(false);
        b["urls"] = json!([url]);
        b
    };
    let dotted = create_report_with(
        &app,
        &st,
        reporter,
        report_with_url("@dot", "https://verifyid.example./x"),
    )
    .await
    .0;
    let homograph = create_report_with(
        &app,
        &st,
        reporter,
        report_with_url("@idn", "https://v\u{0435}rifyid.example/x"),
    )
    .await
    .0;
    let combo = create_report_with(
        &app,
        &st,
        reporter,
        report_with_url("@combo", "https://verifyid-login.example/x"),
    )
    .await
    .0;
    let clean = create_report_with(
        &app,
        &st,
        reporter,
        report_with_url("@clean", "https://weather.example/x"),
    )
    .await
    .0;
    while queue::run_one(&st).await.unwrap() {}

    let assessment = |id: Uuid| {
        let app = app.clone();
        async move {
            let (code, r) = call(
                &app,
                Method::GET,
                &format!("/reports/{id}"),
                &bearer(reporter, Role::Member),
                None,
            )
            .await;
            assert_eq!(code, StatusCode::OK, "{r}");
            let rules: Vec<String> = r["assessment"]["signals"]
                .as_array()
                .unwrap()
                .iter()
                .map(|s| s["rule"].as_str().unwrap().to_string())
                .collect();
            (
                r["assessment"]["level"].as_str().unwrap().to_string(),
                rules,
            )
        }
    };

    let (level, rules) = assessment(dotted).await;
    assert_eq!(
        level, "CRITICAL",
        "a trailing dot must not dodge the exact IOC match: {rules:?}"
    );
    assert!(rules.contains(&"IOC_DOMAIN_MATCH".to_string()));

    let (level, rules) = assessment(homograph).await;
    assert_eq!(
        rules,
        vec!["IOC_DOMAIN_LOOKALIKE"],
        "IDN homograph is an imitation, not an exact match"
    );
    assert_eq!(level, "MEDIUM");

    let (level, rules) = assessment(combo).await;
    assert_eq!(rules, vec!["IOC_DOMAIN_LOOKALIKE"]);
    assert_eq!(level, "MEDIUM");

    let (level, rules) = assessment(clean).await;
    assert!(rules.is_empty(), "{rules:?}");
    assert_eq!(level, "LOW");
}

#[sqlx::test(migrations = "./migrations")]
async fn protected_brand_domains_are_validated_previewed_and_then_applied(pool: PgPool) {
    let (st, app) = setup(pool).await;
    let admin = bearer(Uuid::new_v4(), Role::Admin);
    let analyst = bearer(Uuid::new_v4(), Role::Analyst);

    // Two otherwise quiet reports: one links an imitation of the company domain, one the real site.
    let quiet_with_url = |handle: &str, url: &str| {
        json!({
            "platform": "LINKEDIN", "handle": handle, "channel": "LINKEDIN",
            "summary": "asked me to look at a page", "request_types": ["COLLAB"],
            "attachments_received": false, "snapshot": {}, "urls": [url],
        })
    };
    let reporter = Uuid::new_v4();
    let (fake, _) = create_report_with(
        &app,
        &st,
        reporter,
        quiet_with_url("@fake_hr", "https://acme-c0rp.com/login"),
    )
    .await;
    let (real, _) = create_report_with(
        &app,
        &st,
        reporter,
        quiet_with_url("@real_hr", "https://jobs.acme-corp.com/apply"),
    )
    .await;
    while queue::run_one(&st).await.unwrap() {}

    let reassess = |id: Uuid| {
        let (app, analyst) = (app.clone(), analyst.clone());
        async move {
            let (code, r) = call(
                &app,
                Method::POST,
                &format!("/reports/{id}/reassess"),
                &analyst,
                None,
            )
            .await;
            assert!(code.is_success(), "{code} {r}");
            let rules: Vec<String> = r["signals"]
                .as_array()
                .unwrap()
                .iter()
                .map(|s| s["rule"].as_str().unwrap().to_string())
                .collect();
            (r["level"].as_str().unwrap().to_string(), rules)
        }
    };
    let brand = "NET_BRAND_LOOKALIKE".to_string();

    // Out of the box the list is empty, so nothing is flagged.
    assert_eq!(reassess(fake).await, ("LOW".to_string(), vec![]));

    // A typo is rejected instead of silently protecting nothing, for both write paths.
    let typo = json!({ "params": { "protected_domains": ["acmecorp"] } });
    let (code, body) = call(
        &app,
        Method::PUT,
        "/rules/NET_BRAND_LOOKALIKE",
        &admin,
        Some(typo.clone()),
    )
    .await;
    assert_eq!(code, StatusCode::BAD_REQUEST, "{body}");
    let (code, _) = call(
        &app,
        Method::POST,
        "/rules/simulate",
        &analyst,
        Some(json!({ "overrides": { "NET_BRAND_LOOKALIKE": typo } })),
    )
    .await;
    assert_eq!(code, StatusCode::BAD_REQUEST);

    // Preview against past reports before applying.
    let proposal = json!({ "params": { "protected_domains": ["acme-corp.com"] } });
    let (code, sim) = call(
        &app,
        Method::POST,
        "/rules/simulate",
        &analyst,
        Some(json!({ "overrides": { "NET_BRAND_LOOKALIKE": proposal } })),
    )
    .await;
    assert_eq!(code, StatusCode::OK, "{sim}");
    assert_eq!(sim["level_changed"], 1, "{sim}");
    assert_eq!(sim["transitions"]["LOW->MEDIUM"], 1);
    assert_eq!(sim["changed_reports"][0]["report_id"], fake.to_string());
    assert_ne!(
        sim["engine_version"]["before"],
        sim["engine_version"]["after"]
    );
    assert_eq!(
        reassess(fake).await.1,
        Vec::<String>::new(),
        "a simulation applies nothing"
    );

    // Apply it. Admin only; the rule version moves and the change is audited.
    let (code, _) = call(
        &app,
        Method::PUT,
        "/rules/NET_BRAND_LOOKALIKE",
        &analyst,
        Some(proposal.clone()),
    )
    .await;
    assert_eq!(code, StatusCode::FORBIDDEN);
    let (code, put) = call(
        &app,
        Method::PUT,
        "/rules/NET_BRAND_LOOKALIKE",
        &admin,
        Some(proposal),
    )
    .await;
    assert_eq!(code, StatusCode::OK, "{put}");
    assert_eq!(put["version"], 2);

    assert_eq!(
        reassess(fake).await,
        ("MEDIUM".to_string(), vec![brand.clone()])
    );
    assert_eq!(
        reassess(real).await,
        ("LOW".to_string(), vec![]),
        "the real site is never an imitation"
    );
    let audited: i64 =
        sqlx::query_scalar("SELECT count(*) FROM audit_logs WHERE action = 'UPDATE_RULE'")
            .fetch_one(&st.pool)
            .await
            .unwrap();
    assert_eq!(audited, 1);
}

#[sqlx::test(migrations = "./migrations")]
async fn deactivated_users_are_blocked_and_role_follows_the_token(pool: PgPool) {
    let (_st, app) = setup(pool.clone()).await;
    let user = Uuid::new_v4();

    // First request provisions the user.
    let (code, _) = call(
        &app,
        Method::GET,
        "/reports",
        &bearer(user, Role::Member),
        None,
    )
    .await;
    assert_eq!(code, StatusCode::OK);
    let role: String = sqlx::query_scalar("SELECT role::text FROM users WHERE id = $1")
        .bind(user)
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(role, "MEMBER");

    // Promotion in the token is synced immediately.
    let (code, _) = call(
        &app,
        Method::GET,
        "/cases",
        &bearer(user, Role::Analyst),
        None,
    )
    .await;
    assert_eq!(code, StatusCode::OK);
    let role: String = sqlx::query_scalar("SELECT role::text FROM users WHERE id = $1")
        .bind(user)
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(role, "ANALYST");

    // Blocking the account wins over a still-valid token.
    sqlx::query("UPDATE users SET is_active = false WHERE id = $1")
        .bind(user)
        .execute(&pool)
        .await
        .unwrap();
    let (code, _) = call(
        &app,
        Method::GET,
        "/reports",
        &bearer(user, Role::Analyst),
        None,
    )
    .await;
    assert_eq!(code, StatusCode::FORBIDDEN);
}

/// Filing is limited per user and hour (`REPORTS_PER_HOUR`), also under a concurrent burst.
#[sqlx::test(migrations = "./migrations")]
async fn report_filing_is_rate_limited_per_user(pool: PgPool) {
    db::seed_rules(&pool).await.unwrap();
    let mut st = state(pool);
    st.reports_per_hour = 3;
    let app = api::router(st.clone());
    let file = |who: Uuid, n: usize| {
        let app = app.clone();
        async move {
            call(
                &app,
                Method::POST,
                "/reports",
                &bearer(who, Role::Member),
                Some(report_body(&format!("@flood_{n}"), "f1f1f1f1f1f1f1f1")),
            )
            .await
        }
    };

    // A burst of 8 at once: exactly 3 get through, the rest are told why.
    let flooder = Uuid::new_v4();
    let handles: Vec<_> = (0..8).map(|n| tokio::spawn(file(flooder, n))).collect();
    let mut results = Vec::new();
    for h in handles {
        results.push(h.await.unwrap());
    }
    let created = results
        .iter()
        .filter(|(c, _)| *c == StatusCode::CREATED)
        .count();
    assert_eq!(created, 3, "{results:?}");
    for (code, body) in results.iter().filter(|(c, _)| *c != StatusCode::CREATED) {
        assert_eq!(*code, StatusCode::TOO_MANY_REQUESTS, "{body}");
        assert_eq!(body["error"]["code"], "TOO_MANY_REQUESTS");
    }
    let stored: i64 = sqlx::query_scalar("SELECT count(*) FROM reports WHERE reporter_id = $1")
        .bind(flooder)
        .fetch_one(&st.pool)
        .await
        .unwrap();
    assert_eq!(stored, 3, "refused reports leave no rows");
    let logged: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM audit_logs WHERE actor_id = $1 AND action = 'REPORT_RATE_LIMITED'",
    )
    .bind(flooder)
    .fetch_one(&st.pool)
    .await
    .unwrap();
    assert_eq!(logged, 5, "every refusal is audited");

    // The limit is per user: someone else files as usual.
    assert_eq!(file(Uuid::new_v4(), 99).await.0, StatusCode::CREATED);

    // Reports older than an hour no longer count.
    sqlx::query(
        "UPDATE reports SET created_at = now() - interval '61 minutes' WHERE reporter_id = $1",
    )
    .bind(flooder)
    .execute(&st.pool)
    .await
    .unwrap();
    assert_eq!(file(flooder, 100).await.0, StatusCode::CREATED);

    // 0 switches the limit off.
    let mut off = st.clone();
    off.reports_per_hour = 0;
    let app_off = api::router(off);
    for n in 0..5 {
        let (code, b) = call(
            &app_off,
            Method::POST,
            "/reports",
            &bearer(flooder, Role::Member),
            Some(report_body(&format!("@unlimited_{n}"), "f2f2f2f2f2f2f2f2")),
        )
        .await;
        assert_eq!(code, StatusCode::CREATED, "{b}");
    }
}

/// A reporter learns how their report was rated and which rules fired, not the threat intel
/// behind them: a look-alike's evidence and explanation name the IOC domain it resembles, and a
/// member filing reports with varied domains could read the IOC list off them.
#[sqlx::test(migrations = "./migrations")]
async fn reporters_see_rule_labels_but_never_the_ioc_behind_a_signal(pool: PgPool) {
    let (st, app) = setup(pool).await;
    let analyst = bearer(Uuid::new_v4(), Role::Analyst);
    let (code, b) = call(
        &app,
        Method::POST,
        "/iocs",
        &analyst,
        Some(
            json!({ "type": "DOMAIN", "value": "secret-threat-intel.com", "source": "intel",
                     "confidence": 90 }),
        ),
    )
    .await;
    assert!(code.is_success(), "{code} {b}");

    let member = Uuid::new_v4();
    let mut body = report_body("@probe", "1e1e1e1e1e1e1e1e");
    body["urls"] = json!(["https://secret-threat-1ntel.com/x"]);
    let (report, _) = create_report_with(&app, &st, member, body).await;
    while queue::run_one(&st).await.unwrap() {}

    let (code, own) = call(
        &app,
        Method::GET,
        &format!("/reports/{report}"),
        &bearer(member, Role::Member),
        None,
    )
    .await;
    assert_eq!(code, StatusCode::OK, "{own}");
    let signals = own["assessment"]["signals"].as_array().unwrap();
    let ioc = signals
        .iter()
        .find(|s| s["rule"] == "IOC_DOMAIN_LOOKALIKE")
        .expect("the reporter is told which rules fired");
    assert!(
        ioc["label"].as_str().is_some_and(|l| !l.is_empty()),
        "{ioc}"
    );
    assert!(
        signals
            .iter()
            .all(|s| s.get("evidence").is_none() && s.get("explanation").is_none()),
        "{own}"
    );
    assert!(
        !own.to_string().contains("secret-threat-intel"),
        "the IOC value never reaches a member: {own}"
    );
    assert!(
        !own["assessment"]["level"].is_null()
            && own["assessment"]["recommended_actions"].is_array()
    );

    // Analysts see everything, the IOC included.
    let (_, full) = call(
        &app,
        Method::GET,
        &format!("/reports/{report}"),
        &analyst,
        None,
    )
    .await;
    assert!(
        full.to_string().contains("secret-threat-intel.com"),
        "{full}"
    );
}

#[sqlx::test(migrations = "./migrations")]
async fn other_members_cannot_see_a_report_and_ioc_forces_critical(pool: PgPool) {
    let (st, app) = setup(pool).await;
    let owner = Uuid::new_v4();
    let analyst = Uuid::new_v4();

    let mut body = report_body("@ioc_target", "9999888877776666");
    body["urls"] = json!(["https://evil-example.test/repo"]);
    let (code, r) = call(
        &app,
        Method::POST,
        "/reports",
        &bearer(owner, Role::Member),
        Some(body),
    )
    .await;
    assert_eq!(code, StatusCode::CREATED);
    let report_id = r["report_id"].as_str().unwrap().to_string();

    let (code, _) = call(
        &app,
        Method::GET,
        &format!("/reports/{report_id}"),
        &bearer(Uuid::new_v4(), Role::Member),
        None,
    )
    .await;
    assert_eq!(
        code,
        StatusCode::NOT_FOUND,
        "non-owner members get 404, not 403"
    );

    let (code, b) = call(&app, Method::POST, "/iocs", &bearer(analyst, Role::Analyst),
        Some(json!({"type": "DOMAIN", "value": "Evil-Example.TEST", "source": "it", "confidence": 90}))).await;
    assert!(code.is_success(), "{code} {b}");

    let (code, _) = call(
        &app,
        Method::POST,
        &format!("/reports/{report_id}/reassess"),
        &bearer(analyst, Role::Analyst),
        None,
    )
    .await;
    assert!(code.is_success());
    let level: String = sqlx::query_scalar(
        "SELECT level::text FROM assessments WHERE report_id = $1 ORDER BY created_at DESC LIMIT 1",
    )
    .bind(report_id.parse::<Uuid>().unwrap())
    .fetch_one(&st.pool)
    .await
    .unwrap();
    assert_eq!(level, "CRITICAL");
}

#[sqlx::test(migrations = "./migrations")]
async fn sender_identity_is_stored_as_a_domain_and_survives_reassessment(pool: PgPool) {
    let (st, app) = setup(pool).await;
    let reporter = Uuid::new_v4();
    let analyst = bearer(Uuid::new_v4(), Role::Analyst);

    // An e-mail contact: the sender domain comes from the handle, the claimed domain from the
    // signature. Neither the local part nor the full address may be stored.
    let mut body = report_body("Jane.Doe@acme-c0rp.com", "0c0c0c0c0c0c0c0c");
    body["platform"] = json!("EMAIL");
    body["snapshot"]["claimed_company_domain"] = json!("https://www.acme-corp.com/");
    body["snapshot"]["claimed_company_domain_source"] = json!("VERIFIED");
    let (report_id, _) = create_report_with(&app, &st, reporter, body).await;
    while queue::run_one(&st).await.unwrap() {}

    let (sender, company, source): (Option<String>, Option<String>, Option<String>) =
        sqlx::query_as(
            "SELECT s.sender_email_domain, s.claimed_company_domain, s.claimed_company_domain_source
             FROM reports r JOIN account_snapshots s ON s.id = r.snapshot_id WHERE r.id = $1",
        )
        .bind(report_id)
        .fetch_one(&st.pool)
        .await
        .unwrap();
    assert_eq!(sender.as_deref(), Some("acme-c0rp.com"));
    assert_eq!(company.as_deref(), Some("www.acme-corp.com"));
    assert_eq!(source.as_deref(), Some("VERIFIED"));

    // The queued evaluation and a later re-assessment (which reloads the snapshot) agree.
    let (code, r) = call(
        &app,
        Method::GET,
        &format!("/reports/{report_id}"),
        &bearer(reporter, Role::Member),
        None,
    )
    .await;
    assert_eq!(code, StatusCode::OK, "{r}");
    let rules = |signals: &Value| -> Vec<String> {
        signals
            .as_array()
            .unwrap()
            .iter()
            .map(|s| s["rule"].as_str().unwrap().to_string())
            .collect()
    };
    let lookalike = "META_SENDER_DOMAIN_LOOKALIKE".to_string();
    assert!(
        rules(&r["assessment"]["signals"]).contains(&lookalike),
        "{r}"
    );
    let (code, r) = call(
        &app,
        Method::POST,
        &format!("/reports/{report_id}/reassess"),
        &analyst,
        None,
    )
    .await;
    assert!(code.is_success(), "{code} {r}");
    assert!(rules(&r["signals"]).contains(&lookalike), "{r}");
    // the provenance survives the snapshot round trip and reaches the evidence
    let signal = r["signals"]
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s["rule"] == lookalike.as_str())
        .unwrap();
    assert_eq!(
        signal["evidence"]["claimed_company_domain_source"], "VERIFIED",
        "{signal}"
    );

    // Something that is not a domain is rejected up front.
    let mut bad = report_body("@someone", "0d0d0d0d0d0d0d0d");
    bad["snapshot"]["sender_email_domain"] = json!("not a domain");
    let (code, _) = call(
        &app,
        Method::POST,
        "/reports",
        &bearer(reporter, Role::Member),
        Some(bad),
    )
    .await;
    assert_eq!(code, StatusCode::BAD_REQUEST);
}

/// A local stand-in for IANA's bootstrap file and one registry's RDAP service. Returns the
/// bootstrap url and a counter of RDAP domain queries.
async fn fake_registry() -> (String, std::sync::Arc<std::sync::atomic::AtomicUsize>) {
    use axum::{extract::Path, response::IntoResponse, routing::get, Json};
    use std::sync::{atomic::AtomicUsize, atomic::Ordering, Arc};

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let hits = Arc::new(AtomicUsize::new(0));
    let rdap_base = format!("{base}/rdap/");
    let counter = hits.clone();
    let app = Router::new()
        .route(
            "/dns.json",
            get(move || {
                let rdap_base = rdap_base.clone();
                async move { Json(json!({ "services": [[["com"], [rdap_base]]] })) }
            }),
        )
        .route(
            "/rdap/domain/{domain}",
            get(move |Path(domain): Path<String>| {
                let counter = counter.clone();
                async move {
                    counter.fetch_add(1, Ordering::SeqCst);
                    let registered = |at: String| {
                        Json(json!({ "objectClassName": "domain", "ldhName": domain,
                            "events": [{ "eventAction": "registration", "eventDate": at }] }))
                        .into_response()
                    };
                    match domain.as_str() {
                        "acme-corp.com" => registered("2005-03-01T00:00:00Z".into()),
                        "acme-c0rp.com" => registered(
                            (chrono::Utc::now() - chrono::Duration::days(10)).to_rfc3339(),
                        ),
                        _ => StatusCode::NOT_FOUND.into_response(),
                    }
                }
            }),
        );
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    (format!("{base}/dns.json"), hits)
}

#[sqlx::test(migrations = "./migrations")]
async fn registry_facts_are_looked_up_once_cached_and_used_by_the_rules(pool: PgPool) {
    use persona_guard::domaincheck::Checker;
    use std::sync::{atomic::Ordering, Arc};

    let (bootstrap, hits) = fake_registry().await;
    db::seed_rules(&pool).await.unwrap();
    let mut st = state(pool);
    st.domain_checker = Some(Arc::new(Checker::insecure_for_tests(bootstrap)));
    let app = api::router(st.clone());
    let reporter = Uuid::new_v4();
    let analyst = bearer(Uuid::new_v4(), Role::Analyst);

    // Each contact names a company domain and writes from it: self-consistent identities.
    let report = |handle: &str, hash: &str, domain: &str| {
        let mut b = report_body(handle, hash);
        b["snapshot"] = json!({
            "claimed_company": "Acme",
            "sender_email_domain": format!("hr@{domain}"),
            "claimed_company_domain": domain,
        });
        b["request_types"] = json!(["COLLAB"]);
        b["attachments_received"] = json!(false);
        b
    };
    let (fake, _) = create_report_with(
        &app,
        &st,
        reporter,
        report("@fake", "1111111111111111", "acme-c0rp.com"),
    )
    .await;
    let (ghost, _) = create_report_with(
        &app,
        &st,
        reporter,
        report("@ghost", "2222222222222222", "ghost-corp.com"),
    )
    .await;
    let (real, _) = create_report_with(
        &app,
        &st,
        reporter,
        report("@real", "3333333333333333", "acme-corp.com"),
    )
    .await;
    while queue::run_one(&st).await.unwrap() {}
    assert_eq!(hits.load(Ordering::SeqCst), 3, "one lookup per domain");

    let signals = |id: Uuid| {
        let app = app.clone();
        async move {
            let (code, r) = call(
                &app,
                Method::GET,
                &format!("/reports/{id}"),
                &bearer(reporter, Role::Member),
                None,
            )
            .await;
            assert_eq!(code, StatusCode::OK, "{r}");
            r["assessment"]["signals"]
                .as_array()
                .expect("assessed")
                .iter()
                .map(|s| s["rule"].as_str().unwrap().to_string())
                .collect::<Vec<_>>()
        }
    };
    let net = |rules: Vec<String>| {
        rules
            .into_iter()
            .filter(|r| r.starts_with("NET_DOMAIN"))
            .collect::<Vec<_>>()
    };
    assert_eq!(net(signals(fake).await), vec!["NET_DOMAIN_NEW"]);
    assert_eq!(net(signals(ghost).await), vec!["NET_DOMAIN_UNREGISTERED"]);
    assert!(net(signals(real).await).is_empty());

    let status: String =
        sqlx::query_scalar("SELECT status FROM domain_checks WHERE domain = 'ghost-corp.com'")
            .fetch_one(&st.pool)
            .await
            .unwrap();
    assert_eq!(status, "NOT_FOUND");

    // Re-assessment reuses the stored answer; rule simulation never asks the registry.
    let reassess = |app: Router, id: Uuid| {
        let analyst = analyst.clone();
        async move {
            let (code, r) = call(
                &app,
                Method::POST,
                &format!("/reports/{id}/reassess"),
                &analyst,
                None,
            )
            .await;
            assert!(code.is_success(), "{code} {r}");
            r["signals"]
                .as_array()
                .unwrap()
                .iter()
                .map(|s| s["rule"].as_str().unwrap().to_string())
                .collect::<Vec<_>>()
        }
    };
    assert_eq!(
        net(reassess(app.clone(), fake).await),
        vec!["NET_DOMAIN_NEW"]
    );
    let (code, sim) = call(
        &app,
        Method::POST,
        "/rules/simulate",
        &analyst,
        Some(json!({ "overrides": { "NET_DOMAIN_NEW": { "params": { "max_age_days": 5 } } } })),
    )
    .await;
    assert_eq!(code, StatusCode::OK, "{sim}");
    assert_eq!(hits.load(Ordering::SeqCst), 3, "no new lookups");

    // When the stored answer is due for a refresh and the registry is unreachable, the known
    // answer stays: an outage must not make a fresh lure domain look harmless.
    sqlx::query("UPDATE domain_checks SET checked_at = now() - interval '40 days'")
        .execute(&st.pool)
        .await
        .unwrap();
    let mut down = st.clone();
    down.domain_checker = Some(Arc::new(Checker::insecure_for_tests(
        "http://127.0.0.1:1/dns.json",
    )));
    assert_eq!(
        net(reassess(api::router(down), fake).await),
        vec!["NET_DOMAIN_NEW"]
    );
    let status: String =
        sqlx::query_scalar("SELECT status FROM domain_checks WHERE domain = 'acme-c0rp.com'")
            .fetch_one(&st.pool)
            .await
            .unwrap();
    assert_eq!(status, "REGISTERED");
    // ... but the failed refresh is on record, so the outage shows up in /stats/queue.
    let failure: Option<String> =
        sqlx::query_scalar("SELECT last_failure FROM domain_checks WHERE domain = 'acme-c0rp.com' AND last_failure_at IS NOT NULL")
            .fetch_optional(&st.pool)
            .await
            .unwrap()
            .flatten();
    assert!(
        failure.is_some_and(|f| f.contains("bootstrap") || f.contains("connection")),
        "outage not recorded"
    );
}

#[sqlx::test(migrations = "./migrations")]
async fn link_domains_are_looked_up_and_re_evaluated_once_the_registry_answers(pool: PgPool) {
    use persona_guard::domaincheck::{recheck_undecided, Checker};
    use std::sync::{atomic::Ordering, Arc};

    let (bootstrap, up) = flaky_registry().await;
    db::seed_rules(&pool).await.unwrap();
    let mut st = state(pool);
    let checker = Arc::new(Checker::insecure_for_tests(bootstrap));
    st.domain_checker = Some(checker.clone());
    let app = api::router(st.clone());
    let reporter = Uuid::new_v4();

    // One report gives the link as an explicit url, the other only in its summary (subdomain).
    let mut a = report_body("@link-a", "5555555555555555");
    a["urls"] = json!(["https://payload-site.com/setup.sh"]);
    let mut b = report_body("@link-b", "6666666666666666");
    b["summary"] = json!("asked me to open https://portal.payload-site.com/start and log in");
    let (ra, _) = create_report_with(&app, &st, reporter, a).await;
    let (rb, _) = create_report_with(&app, &st, reporter, b).await;
    while queue::run_one(&st).await.unwrap() {}

    let rules_of = |id: Uuid| {
        let app = app.clone();
        async move {
            let (_, r) = call(
                &app,
                Method::GET,
                &format!("/reports/{id}"),
                &bearer(reporter, Role::Member),
                None,
            )
            .await;
            r["assessment"]["signals"]
                .as_array()
                .unwrap()
                .iter()
                .map(|s| s["rule"].as_str().unwrap().to_string())
                .collect::<Vec<_>>()
        }
    };

    // The link domain was asked about (once, shared by both reports), but the registry was down.
    let status: String =
        sqlx::query_scalar("SELECT status FROM domain_checks WHERE domain = 'payload-site.com'")
            .fetch_one(&st.pool)
            .await
            .unwrap();
    assert_eq!(status, "UNKNOWN");
    assert!(!rules_of(ra)
        .await
        .contains(&"NET_LINK_DOMAIN_NEW".to_string()));

    // The registry answers (5 days old): both reports that link to it are re-evaluated.
    up.store(true, Ordering::SeqCst);
    sqlx::query("UPDATE domain_checks SET checked_at = now() - interval '2 hours'")
        .execute(&st.pool)
        .await
        .unwrap();
    assert_eq!(recheck_undecided(&st.pool, &checker).await.unwrap(), 2);
    while queue::run_one(&st).await.unwrap() {}
    for id in [ra, rb] {
        let rules = rules_of(id).await;
        assert!(
            rules.contains(&"NET_LINK_DOMAIN_NEW".to_string()),
            "{rules:?}"
        );
    }
}

/// A fake registry that can be taken down: while down, domain queries answer 503.
async fn flaky_registry() -> (String, std::sync::Arc<std::sync::atomic::AtomicBool>) {
    use axum::{extract::Path, response::IntoResponse, routing::get, Json};
    use std::sync::{atomic::AtomicBool, atomic::Ordering, Arc};

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let up = Arc::new(AtomicBool::new(false));
    let rdap_base = format!("{base}/rdap/");
    let state = up.clone();
    let app = Router::new()
        .route(
            "/dns.json",
            get(move || {
                let rdap_base = rdap_base.clone();
                async move { Json(json!({ "services": [[["com"], [rdap_base]]] })) }
            }),
        )
        .route(
            "/rdap/domain/{domain}",
            get(move |Path(domain): Path<String>| {
                let up = state.load(Ordering::SeqCst);
                async move {
                    if !up {
                        return StatusCode::SERVICE_UNAVAILABLE.into_response();
                    }
                    let at = (chrono::Utc::now() - chrono::Duration::days(5)).to_rfc3339();
                    Json(json!({ "objectClassName": "domain", "ldhName": domain,
                        "events": [{ "eventAction": "registration", "eventDate": at }] }))
                    .into_response()
                }
            }),
        );
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    (format!("{base}/dns.json"), up)
}

#[sqlx::test(migrations = "./migrations")]
async fn reports_evaluated_during_a_registry_outage_are_re_evaluated_once_it_answers(pool: PgPool) {
    use persona_guard::domaincheck::{recheck_undecided, Checker};
    use std::sync::{atomic::Ordering, Arc};

    let (bootstrap, up) = flaky_registry().await;
    db::seed_rules(&pool).await.unwrap();
    let mut st = state(pool);
    let checker = Arc::new(Checker::insecure_for_tests(bootstrap));
    st.domain_checker = Some(checker.clone());
    let app = api::router(st.clone());
    let reporter = Uuid::new_v4();
    let analyst = bearer(Uuid::new_v4(), Role::Analyst);

    let mut body = report_body("@flaky", "4444444444444444");
    body["snapshot"] = json!({
        "claimed_company": "Flaky Corp",
        "sender_email_domain": "hr@careers.flaky-corp.com",
        "claimed_company_domain": "flaky-corp.com",
    });
    let (report_id, _) = create_report_with(&app, &st, reporter, body).await;
    while queue::run_one(&st).await.unwrap() {}

    let signals = |r: &Value| -> Vec<String> {
        r["assessment"]["signals"]
            .as_array()
            .unwrap()
            .iter()
            .map(|s| s["rule"].as_str().unwrap().to_string())
            .collect()
    };
    let report = || {
        let app = app.clone();
        async move {
            call(
                &app,
                Method::GET,
                &format!("/reports/{report_id}"),
                &bearer(reporter, Role::Member),
                None,
            )
            .await
            .1
        }
    };

    // Registry down: the evaluation went ahead without the registry facts.
    assert!(!signals(&report().await).contains(&"NET_DOMAIN_NEW".to_string()));
    let (code, stats) = call(&app, Method::GET, "/stats/queue", &analyst, None).await;
    assert_eq!(code, StatusCode::OK, "{stats}");
    let dc = &stats["domain_checks"];
    assert_eq!(dc["lookups_enabled"], true);
    assert_eq!(dc["by_status"]["UNKNOWN"], 1);
    assert_eq!(dc["failed_last_24h"], 1);
    assert_eq!(dc["top_failure_reasons_last_24h"][0]["reason"], "http 503");

    // Not yet due (undecided answers are retried after an hour), so nothing happens.
    up.store(true, Ordering::SeqCst);
    assert_eq!(recheck_undecided(&st.pool, &checker).await.unwrap(), 0);

    // Due: the registry answers, the report is queued once and re-evaluated with the facts.
    sqlx::query("UPDATE domain_checks SET checked_at = now() - interval '2 hours'")
        .execute(&st.pool)
        .await
        .unwrap();
    assert_eq!(recheck_undecided(&st.pool, &checker).await.unwrap(), 1);
    assert_eq!(
        recheck_undecided(&st.pool, &checker).await.unwrap(),
        0,
        "a decided domain is not asked about again"
    );
    while queue::run_one(&st).await.unwrap() {}
    assert!(signals(&report().await).contains(&"NET_DOMAIN_NEW".to_string()));
    let assessments: i64 =
        sqlx::query_scalar("SELECT count(*) FROM assessments WHERE report_id = $1")
            .bind(report_id)
            .fetch_one(&st.pool)
            .await
            .unwrap();
    assert_eq!(
        assessments, 2,
        "the earlier assessment is kept, a new one is added"
    );
}

#[sqlx::test(migrations = "./migrations")]
async fn labels_signal_feedback_review_sampling_stats_and_export(pool: PgPool) {
    let (st, app) = setup(pool).await;
    let reporter = Uuid::new_v4();
    let analyst = bearer(Uuid::new_v4(), Role::Analyst);
    let admin = bearer(Uuid::new_v4(), Role::Admin);

    // One risky report and three calm ones (LOW).
    let (risky, _) = create_report_with(
        &app,
        &st,
        reporter,
        report_body("@risky_label", "5555555555555555"),
    )
    .await;
    let old = (chrono::Utc::now() - chrono::Duration::days(3000)).to_rfc3339();
    let mut calm_reports = Vec::new();
    for (h, hash) in [
        ("@calm_a", "6666666666666661"),
        ("@calm_b", "6666666666666662"),
        ("@calm_c", "6666666666666663"),
    ] {
        let body = json!({
            "platform": "LINKEDIN", "handle": h, "channel": "LINKEDIN",
            "summary": "asked about a conference talk", "request_types": ["COLLAB"],
            "attachments_received": false,
            "snapshot": { "account_created_at": old, "followers_count": 5000, "post_count": 800,
                          "profile_image_hash": hash },
        });
        calm_reports.push(create_report_with(&app, &st, reporter, body).await.0);
    }
    while queue::run_one(&st).await.unwrap() {}

    let case_of = |report: Uuid| {
        let pool = st.pool.clone();
        async move {
            sqlx::query_scalar::<_, Uuid>("SELECT id FROM cases WHERE report_id = $1")
                .bind(report)
                .fetch_one(&pool)
                .await
                .unwrap()
        }
    };
    let risky_case = case_of(risky).await;
    let fired: Vec<String> = sqlx::query_scalar(
        "SELECT d.code FROM signals s JOIN detection_rules d ON d.id = s.rule_id
         WHERE s.assessment_id = (SELECT id FROM assessments WHERE report_id = $1
                                  ORDER BY created_at DESC LIMIT 1)
         ORDER BY d.code",
    )
    .bind(risky)
    .fetch_all(&st.pool)
    .await
    .unwrap();
    assert!(fired.len() >= 2, "{fired:?}");
    assert!(!fired.contains(&"IOC_HANDLE_MATCH".to_string()));

    // Feedback about a rule that did not fire is refused, and the verdict is rolled back too.
    let verdict_path = format!("/cases/{risky_case}/verdict");
    let (code, body) = call(&app, Method::POST, &verdict_path, &analyst,
        Some(json!({ "verdict": "FALSE_POSITIVE", "signal_feedback": { "IOC_HANDLE_MATCH": "WRONG" } }))).await;
    assert_eq!(code, StatusCode::BAD_REQUEST, "{body}");
    let status: String = sqlx::query_scalar("SELECT status::text FROM cases WHERE id = $1")
        .bind(risky_case)
        .fetch_one(&st.pool)
        .await
        .unwrap();
    assert_ne!(
        status, "CLOSED",
        "the verdict must not be stored without its feedback"
    );
    let feedback = |pairs: &[(&str, &str)]| -> Value {
        Value::Object(
            pairs
                .iter()
                .map(|(k, v)| (k.to_string(), json!(v)))
                .collect(),
        )
    };
    let (code, _) = call(&app, Method::POST, &verdict_path, &analyst,
        Some(json!({ "verdict": "FALSE_POSITIVE", "signal_feedback": feedback(&[(&fired[0], "MAYBE")]) }))).await;
    assert!(
        code.is_client_error(),
        "unknown judgement must be rejected, got {code}"
    );

    // A genuine company with a risky request: FALSE_POSITIVE as a verdict, but one signal was
    // right about the request and another was wrong.
    let (code, body) = call(&app, Method::POST, &verdict_path, &analyst,
        Some(json!({ "verdict": "FALSE_POSITIVE", "note": "real recruiter, verified by phone",
                     "signal_feedback": feedback(&[(&fired[0], "CORRECT"), (&fired[1], "WRONG")]) }))).await;
    assert_eq!(code, StatusCode::OK, "{body}");
    assert_eq!(body["signal_feedback"], 2);

    let (_, top) = call(
        &app,
        Method::GET,
        "/stats/top-signals?limit=50",
        &analyst,
        None,
    )
    .await;
    let row = |rule: &str| {
        top["items"]
            .as_array()
            .unwrap()
            .iter()
            .find(|i| i["rule"] == rule)
            .cloned()
            .unwrap()
    };
    assert_eq!(
        (
            row(&fired[0])["marked_correct"].as_i64(),
            row(&fired[0])["false_positive"].as_i64()
        ),
        (Some(1), Some(1))
    );
    assert_eq!(row(&fired[1])["marked_wrong"], 1);

    // Review sampling draws only open LOW cases, never the same one twice.
    let sample = |n: i64| {
        let (app, analyst) = (app.clone(), analyst.clone());
        async move {
            let (code, r) = call(
                &app,
                Method::POST,
                "/cases/review-sample",
                &analyst,
                Some(json!({ "level": "LOW", "n": n })),
            )
            .await;
            assert_eq!(code, StatusCode::OK, "{r}");
            r["items"]
                .as_array()
                .unwrap()
                .iter()
                .map(|i| i["id"].as_str().unwrap().parse::<Uuid>().unwrap())
                .collect::<Vec<_>>()
        }
    };
    let mut calm_cases = Vec::new();
    for r in &calm_reports {
        calm_cases.push(case_of(*r).await);
    }
    let first = sample(2).await;
    let second = sample(5).await;
    assert_eq!((first.len(), second.len()), (2, 1));
    assert!(sample(5).await.is_empty(), "every LOW case has been drawn");
    let mut drawn: Vec<Uuid> = first.iter().chain(&second).copied().collect();
    drawn.sort();
    let mut expected = calm_cases.clone();
    expected.sort();
    assert_eq!(drawn, expected, "only the calm (LOW) cases are drawn");
    let (_, listed) = call(&app, Method::GET, "/cases?sampled=true", &analyst, None).await;
    assert_eq!(listed["items"].as_array().unwrap().len(), 3);

    // Two sampled cases get labels: one turns out to be an attack the rules missed.
    for (case, verdict) in [
        (calm_cases[0], "TRUE_POSITIVE"),
        (calm_cases[1], "FALSE_POSITIVE"),
    ] {
        let (code, b) = call(
            &app,
            Method::POST,
            &format!("/cases/{case}/verdict"),
            &analyst,
            Some(json!({ "verdict": verdict })),
        )
        .await;
        assert_eq!(code, StatusCode::OK, "{b}");
    }
    let (code, labels) = call(&app, Method::GET, "/stats/labels", &analyst, None).await;
    assert_eq!(code, StatusCode::OK, "{labels}");
    assert_eq!(labels["by_verdict"]["TRUE_POSITIVE"], 1);
    assert_eq!(labels["by_verdict"]["FALSE_POSITIVE"], 2);
    let low = &labels["by_level"]["LOW"];
    assert_eq!(
        (
            low["cases"].as_i64(),
            low["review_sampled"].as_i64(),
            low["sampled_decided"].as_i64()
        ),
        (Some(3), Some(3), Some(2))
    );
    assert_eq!(low["sampled_attack_rate"], 0.5);
    assert_eq!(labels["signal_feedback"]["CORRECT"], 1);
    assert_eq!(labels["progress"]["decisive_labels"], 3);
    assert_eq!(labels["progress"]["ready_for_weight_tuning"], false);

    // The export pairs verdicts with rule codes and feedback, and nothing personal.
    let (code, page1) = call(&app, Method::GET, "/labels/export?limit=2", &admin, None).await;
    assert_eq!(code, StatusCode::OK, "{page1}");
    assert_eq!(page1["items"].as_array().unwrap().len(), 2);
    let after = page1["next_after"]
        .as_str()
        .expect("a second page")
        .to_string();
    let (_, page2) = call(
        &app,
        Method::GET,
        &format!("/labels/export?limit=2&after={after}"),
        &admin,
        None,
    )
    .await;
    assert_eq!(page2["items"].as_array().unwrap().len(), 1);
    assert!(page2["next_after"].is_null());
    let all: Vec<Value> = page1["items"]
        .as_array()
        .unwrap()
        .iter()
        .chain(page2["items"].as_array().unwrap())
        .cloned()
        .collect();
    let dump = serde_json::to_string(&all).unwrap();
    for personal in [
        "risky_label",
        "calm_a",
        "verified by phone",
        "conference talk",
        "BigCorp",
    ] {
        assert!(!dump.contains(personal), "export leaks {personal}: {dump}");
    }
    let risky_row = all
        .iter()
        .find(|r| r["case_id"] == risky_case.to_string())
        .unwrap();
    assert_eq!(risky_row["rules"], json!(fired));
    assert_eq!(risky_row["signal_feedback"][&fired[0]], "CORRECT");
    assert_eq!(risky_row["review_sampled"], false);
    let audited: i64 =
        sqlx::query_scalar("SELECT count(*) FROM audit_logs WHERE action = 'EXPORT_LABELS'")
            .fetch_one(&st.pool)
            .await
            .unwrap();
    assert_eq!(audited, 2);

    // Reopening a closed case is an analyst's call (admins do not review cases); it drops the
    // label and the feedback that came with it, and starts a new voting round.
    let (code, _) = call(
        &app,
        Method::PATCH,
        &format!("/cases/{risky_case}"),
        &admin,
        Some(json!({ "status": "IN_REVIEW", "reason": "라벨 재확인 요청" })),
    )
    .await;
    assert_eq!(
        code,
        StatusCode::FORBIDDEN,
        "an admin may not reopen a closed case"
    );
    let (code, b) = call(
        &app,
        Method::PATCH,
        &format!("/cases/{risky_case}"),
        &analyst,
        Some(json!({ "status": "IN_REVIEW", "reason": "라벨 재확인 요청" })),
    )
    .await;
    assert_eq!(code, StatusCode::OK, "{b}");
    let left: i64 = sqlx::query_scalar("SELECT count(*) FROM signal_feedback WHERE case_id = $1")
        .bind(risky_case)
        .fetch_one(&st.pool)
        .await
        .unwrap();
    assert_eq!(left, 0);
}

#[sqlx::test(migrations = "./migrations")]
async fn company_sso_tokens_authenticate_map_roles_and_keep_the_other_paths_closed(pool: PgPool) {
    use persona_guard::oidc::{
        subject_uuid,
        testkit::{jwks, EcKey},
        Oidc, OidcConfig,
    };
    use std::sync::Arc;

    const ISS: &str = "https://sso.corp.example";
    let key = EcKey::generate("sso-1");
    let oidc = Oidc::insecure_for_tests(OidcConfig {
        issuer: ISS.into(),
        audience: "persona-guard".into(),
        jwks_url: Some("http://127.0.0.1:9/jwks".into()),
        role_claim: "realm_access.roles".into(),
        admin_roles: vec!["pg-admins".into()],
        analyst_roles: vec!["pg-analysts".into()],
        leeway_secs: 5,
        ca_file: None,
    })
    .unwrap();
    oidc.seed(&jwks(&[key.jwk()])).await;

    db::seed_rules(&pool).await.unwrap();
    let mut st = state(pool);
    st.oidc = Some(Arc::new(oidc));
    let app = api::router(st.clone());

    let sso = |sub: &str, roles: Value| {
        let t = key.token(&json!({
            "iss": ISS, "aud": "persona-guard", "sub": sub,
            "exp": chrono::Utc::now().timestamp() + 3600,
            "email": format!("{sub}@corp.example"), "preferred_username": sub,
            "realm_access": { "roles": roles },
        }));
        format!("Bearer {t}")
    };
    let status_of = |auth: String, path: &'static str| {
        let app = app.clone();
        async move { call(&app, Method::GET, path, &auth, None).await.0 }
    };

    // An analyst by group: allowed on analyst endpoints, forbidden on admin ones.
    assert_eq!(
        status_of(sso("carol", json!(["pg-analysts"])), "/stats/queue").await,
        StatusCode::OK
    );
    assert_eq!(
        status_of(sso("carol", json!(["pg-analysts"])), "/audit-logs").await,
        StatusCode::FORBIDDEN
    );
    // The user row was created from the token, keyed by the hashed subject.
    let (role, email): (String, String) =
        sqlx::query_as("SELECT role::text, email FROM users WHERE id = $1")
            .bind(subject_uuid(ISS, "carol"))
            .fetch_one(&st.pool)
            .await
            .unwrap();
    assert_eq!(
        (role.as_str(), email.as_str()),
        ("ANALYST", "carol@corp.example")
    );

    // No matching group: a plain member. The role follows the token on the very next request.
    assert_eq!(
        status_of(sso("carol", json!(["staff"])), "/stats/queue").await,
        StatusCode::FORBIDDEN
    );
    let role: String = sqlx::query_scalar("SELECT role::text FROM users WHERE id = $1")
        .bind(subject_uuid(ISS, "carol"))
        .fetch_one(&st.pool)
        .await
        .unwrap();
    assert_eq!(role, "MEMBER");
    // An admin group wins.
    assert_eq!(
        status_of(
            sso("dave", json!(["pg-admins", "pg-analysts"])),
            "/audit-logs"
        )
        .await,
        StatusCode::OK
    );

    // One person, one vote: with SSO configured only SSO tokens may vote. A shared-secret token
    // is accepted elsewhere (see the next test) but can be minted for any user id, so it could
    // vote as several analysts.
    let (code, r) = call(
        &app,
        Method::POST,
        "/reports",
        &sso("mallory", json!(["pg-analysts"])),
        Some(report_body("@sso_votes", "abab000011112222")),
    )
    .await;
    assert_eq!(code, StatusCode::CREATED, "{r}");
    let case: Uuid = sqlx::query_scalar("SELECT id FROM cases WHERE report_id = $1::uuid")
        .bind(r["report_id"].as_str().unwrap())
        .fetch_one(&st.pool)
        .await
        .unwrap();
    let vote = |auth: String| {
        let app = app.clone();
        async move {
            call(
                &app,
                Method::POST,
                &format!("/cases/{case}/verdict"),
                &auth,
                Some(json!({ "verdict": "FALSE_POSITIVE" })),
            )
            .await
        }
    };
    let (code, b) = vote(bearer(Uuid::new_v4(), Role::Analyst)).await;
    assert_eq!(code, StatusCode::FORBIDDEN, "{b}");
    assert!(
        b["error"]["message"].as_str().unwrap().contains("SSO"),
        "the refusal says why: {b}"
    );
    let (code, b) = vote(bearer(Uuid::new_v4(), Role::Admin)).await;
    assert_eq!(
        code,
        StatusCode::FORBIDDEN,
        "an admin's shared-secret token neither: {b}"
    );
    // The analyst who filed the report is a party to the case, not a reviewer of it.
    let (code, b) = vote(sso("mallory", json!(["pg-analysts"]))).await;
    assert_eq!(code, StatusCode::FORBIDDEN, "{b}");
    assert!(
        b["error"]["message"].as_str().unwrap().contains("reporter"),
        "{b}"
    );
    let votes: i64 = sqlx::query_scalar("SELECT count(*) FROM case_votes WHERE case_id = $1")
        .bind(case)
        .fetch_one(&st.pool)
        .await
        .unwrap();
    assert_eq!(votes, 0, "refused votes are not recorded");
    // Another analyst signed in through SSO votes normally.
    let (code, b) = vote(sso("carol", json!(["pg-analysts"]))).await;
    assert_eq!(code, StatusCode::OK, "{b}");
    assert_eq!(b["status"], "CLOSED", "quorum is 1 in this test state: {b}");

    // Everything else is a 401: a stranger's key, a missing token, the shared-secret path (not
    // configured here: `jwt_secret` is empty), and a token of the wrong audience.
    let stranger = EcKey::generate("sso-1");
    let forged = format!(
        "Bearer {}",
        stranger.token(&json!({ "iss": ISS, "aud": "persona-guard", "sub": "eve",
                                "exp": chrono::Utc::now().timestamp() + 3600 }))
    );
    assert_eq!(
        status_of(forged, "/stats/queue").await,
        StatusCode::UNAUTHORIZED
    );
    let wrong_aud = format!(
        "Bearer {}",
        key.token(&json!({ "iss": ISS, "aud": "another-app", "sub": "eve",
                           "exp": chrono::Utc::now().timestamp() + 3600 }))
    );
    assert_eq!(
        status_of(wrong_aud, "/stats/queue").await,
        StatusCode::UNAUTHORIZED
    );
    let mut no_secret = st.clone();
    no_secret.jwt_secret = String::new();
    let app_no_secret = api::router(no_secret);
    let hs256 = bearer(Uuid::new_v4(), Role::Admin); // signed with the (unset) shared secret
    let (code, _) = call(&app_no_secret, Method::GET, "/stats/queue", &hs256, None).await;
    assert_eq!(
        code,
        StatusCode::UNAUTHORIZED,
        "HS256 is off when no secret is configured"
    );
    // The real danger of an unset secret: HMAC accepts an empty key, so a token signed with ""
    // would verify against "". It must be refused because HS256 is switched off, not merely
    // because the signature happens to differ.
    // jsonwebtoken 12 refuses to build an empty HMAC key, so sign the forgery by hand: the same
    // HS256 construction an attacker would use.
    let forged_with_empty_secret = format!(
        "Bearer {}",
        hs256_with_empty_key(&Claims {
            sub: Uuid::new_v4(),
            role: Role::Admin,
            exp: (chrono::Utc::now().timestamp() + 3600) as usize,
            email: None,
            name: None,
        })
    );
    let (code, _) = call(
        &app_no_secret,
        Method::GET,
        "/audit-logs",
        &forged_with_empty_secret,
        None,
    )
    .await;
    assert_eq!(
        code,
        StatusCode::UNAUTHORIZED,
        "a token signed with an empty secret must not work"
    );
}

#[sqlx::test(migrations = "./migrations")]
async fn shared_secret_tokens_still_work_next_to_company_sso_and_sso_tokens_need_sso(pool: PgPool) {
    use persona_guard::oidc::{testkit::EcKey, Oidc, OidcConfig};
    use std::sync::Arc;

    let (st, app) = setup(pool).await;
    // HS256 with SSO *not* configured: an ES256 token is refused, the shared secret works.
    let key = EcKey::generate("k");
    let es = format!(
        "Bearer {}",
        key.token(
            &json!({ "iss": "https://sso.corp.example", "aud": "a", "sub": "x",
                           "exp": chrono::Utc::now().timestamp() + 3600 })
        )
    );
    let (code, _) = call(&app, Method::GET, "/stats/queue", &es, None).await;
    assert_eq!(code, StatusCode::UNAUTHORIZED);
    let analyst = bearer(Uuid::new_v4(), Role::Analyst);
    assert_eq!(
        call(&app, Method::GET, "/stats/queue", &analyst, None)
            .await
            .0,
        StatusCode::OK
    );

    // With SSO configured as well, the shared-secret path is unchanged.
    let mut both = st.clone();
    both.oidc = Some(Arc::new(
        Oidc::insecure_for_tests(OidcConfig {
            issuer: "https://sso.corp.example".into(),
            audience: "a".into(),
            jwks_url: Some("http://127.0.0.1:9/jwks".into()),
            role_claim: "roles".into(),
            admin_roles: vec![],
            analyst_roles: vec![],
            leeway_secs: 0,
            ca_file: None,
        })
        .unwrap(),
    ));
    let app_both = api::router(both);
    assert_eq!(
        call(&app_both, Method::GET, "/stats/queue", &analyst, None)
            .await
            .0,
        StatusCode::OK
    );
}

#[sqlx::test(migrations = "./migrations")]
async fn call_request_types_are_stored_and_scored(pool: PgPool) {
    // The new request types must exist in the database enum, not only in Rust.
    let (st, app) = setup(pool).await;
    let reporter = Uuid::new_v4();
    let body = json!({
        "platform": "LINKEDIN", "handle": "@deepfake_interviewer", "channel": "LINKEDIN",
        "summary": "on the zoom interview they asked me to install a tool and give remote control",
        "request_types": ["JOB_OFFER", "DURING_CALL", "REMOTE_CONTROL", "SCREEN_SHARE",
                          "UNSCHEDULED_CALL"],
        "attachments_received": false, "snapshot": {},
    });
    let (report_id, _) = create_report_with(&app, &st, reporter, body).await;
    while queue::run_one(&st).await.unwrap() {}

    let (code, r) = call(
        &app,
        Method::GET,
        &format!("/reports/{report_id}"),
        &bearer(reporter, Role::Member),
        None,
    )
    .await;
    assert_eq!(code, StatusCode::OK, "{r}");
    let rules: Vec<&str> = r["assessment"]["signals"]
        .as_array()
        .expect("assessed")
        .iter()
        .map(|s| s["rule"].as_str().unwrap())
        .collect();
    for want in [
        "REQ_REMOTE_CONTROL",
        "REQ_ACTION_DURING_CALL",
        "REQ_UNSCHEDULED_CALL",
    ] {
        assert!(rules.contains(&want), "{want} missing: {rules:?}");
    }
    let stored: Vec<String> =
        sqlx::query_scalar("SELECT unnest(request_types)::text FROM reports WHERE id = $1")
            .bind(report_id)
            .fetch_all(&st.pool)
            .await
            .unwrap();
    assert!(stored.contains(&"SCREEN_SHARE".to_string()), "{stored:?}");
}

/// The report form files the conversation together with the report: the messages are stored
/// before the first evaluation, so that evaluation (by the queue worker) already sees them,
/// without the reassessment that only an analyst may ask for.
#[sqlx::test(migrations = "./migrations")]
async fn messages_filed_with_the_report_reach_the_first_assessment(pool: PgPool) {
    let (st, app) = setup(pool).await;
    let member = bearer(Uuid::new_v4(), Role::Member);
    let mut body = report_body("@form-recruiter", "cccc2222cccc2222");
    body["messages"] = json!([
        { "body": "I came across your profile, impressed" },
        { "body": "let's continue on telegram" },
        { "direction": "outbound", "body": "ok" },
        { "body": "please git clone https://bit.ly/3form and run it" }
    ]);
    let (status, created) = call(&app, Method::POST, "/reports", &member, Some(body)).await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    let id: Uuid = created["report_id"].as_str().unwrap().parse().unwrap();
    while queue::run_one(&st).await.unwrap() {}

    let stored: Vec<(String, String)> = sqlx::query_as(
        "SELECT direction, body FROM report_messages WHERE report_id = $1 ORDER BY seq",
    )
    .bind(id)
    .fetch_all(&st.pool)
    .await
    .unwrap();
    assert_eq!(stored.len(), 4);
    assert_eq!(stored[2], ("OUTBOUND".to_string(), "ok".to_string()));

    let analyst = bearer(Uuid::new_v4(), Role::Analyst);
    let (status, report) = call(&app, Method::GET, &format!("/reports/{id}"), &analyst, None).await;
    assert_eq!(status, StatusCode::OK);
    let rules: Vec<&str> = report["assessment"]["signals"]
        .as_array()
        .unwrap()
        .iter()
        .map(|s| s["rule"].as_str().unwrap())
        .collect();
    assert!(rules.contains(&"SEQ_GROOMING_TO_PAYLOAD"), "{rules:?}");

    // Analysts read the conversation in order (the analyst screen shows it next to the signals),
    // and so does the reporter; another member gets 404 as for any report not theirs.
    let convo = report["messages"].as_array().unwrap();
    assert_eq!(convo.len(), 4);
    assert_eq!(convo[0]["direction"], "INBOUND");
    assert_eq!(convo[2]["direction"], "OUTBOUND");
    assert_eq!(
        convo[3]["body"],
        "please git clone https://bit.ly/3form and run it"
    );
    let (status, own) = call(&app, Method::GET, &format!("/reports/{id}"), &member, None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(own["messages"].as_array().unwrap().len(), 4);
    let other = bearer(Uuid::new_v4(), Role::Member);
    let (status, _) = call(&app, Method::GET, &format!("/reports/{id}"), &other, None).await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    // Invalid messages reject the whole report; nothing is stored.
    for bad in [
        json!([{ "direction": "SIDEWAYS", "body": "x" }]),
        json!([{ "body": "   " }]),
        Value::Array(vec![json!({ "body": "x" }); 201]),
    ] {
        let mut body = report_body("@form-bad", "dddd3333dddd3333");
        body["messages"] = bad;
        let (status, _) = call(&app, Method::POST, "/reports", &member, Some(body)).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
    }
    let reports: i64 = sqlx::query_scalar("SELECT count(*) FROM reports")
        .fetch_one(&st.pool)
        .await
        .unwrap();
    assert_eq!(reports, 1);
}

/// A report with a long pasted conversation fits under the report-specific body limit (2 MiB),
/// while the rest of the API keeps the smaller default; past 2 MiB the answer is 413.
#[sqlx::test(migrations = "./migrations")]
async fn long_conversations_fit_the_report_body_limit(pool: PgPool) {
    let (_st, app) = setup(pool).await;
    let member = bearer(Uuid::new_v4(), Role::Member);
    let messages = |n: usize, chars: usize| {
        Value::Array(
            (0..n)
                .map(|i| json!({ "body": format!("{} {i}", "가".repeat(chars)) }))
                .collect(),
        )
    };

    // ~1 MiB of Korean text: over the 512 KiB default, under the report limit.
    let mut body = report_body("@long-chat", "eeee4444eeee4444");
    body["messages"] = messages(120, 3000);
    assert!(body.to_string().len() > 1024 * 1024);
    let (status, created) = call(&app, Method::POST, "/reports", &member, Some(body)).await;
    assert_eq!(status, StatusCode::CREATED, "{created}");

    // ~2.4 MiB: refused before it is read.
    let mut body = report_body("@too-long", "ffff5555ffff5555");
    body["messages"] = messages(200, 4000);
    assert!(body.to_string().len() > persona_guard::api::MAX_REPORT_BODY_BYTES);
    let (status, _) = call(&app, Method::POST, "/reports", &member, Some(body)).await;
    assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE);
}

/// `header.claims.signature` signed with HMAC-SHA256 under an empty key (base64url, no padding).
fn hs256_with_empty_key(claims: &Claims) -> String {
    use hmac::{Hmac, KeyInit, Mac};
    fn b64url(data: &[u8]) -> String {
        const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
        let mut out = String::new();
        for chunk in data.chunks(3) {
            let n = chunk.iter().fold(0u32, |acc, b| (acc << 8) | u32::from(*b))
                << (8 * (3 - chunk.len()));
            for i in 0..=chunk.len() {
                out.push(T[((n >> (18 - 6 * i)) & 63) as usize] as char);
            }
        }
        out
    }
    let signing_input = format!(
        "{}.{}",
        b64url(br#"{"typ":"JWT","alg":"HS256"}"#),
        b64url(&serde_json::to_vec(claims).unwrap())
    );
    let mut mac = Hmac::<sha2::Sha256>::new_from_slice(b"").unwrap();
    mac.update(signing_input.as_bytes());
    format!("{signing_input}.{}", b64url(&mac.finalize().into_bytes()))
}
