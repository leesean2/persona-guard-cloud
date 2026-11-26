//! HTTP-level checks that need no database: routing, authentication, authorisation and input
//! validation all run before the first query. The pool is lazy and never actually connects.

use axum::{
    body::Body,
    http::{header, Request, StatusCode},
    Router,
};
use http_body_util::BodyExt;
use jsonwebtoken::{encode, EncodingKey, Header};
use persona_guard::{api, auth::Claims, domain::Role, AppState};
use serde_json::Value;
use sqlx::postgres::PgPoolOptions;
use tower::ServiceExt;
use uuid::Uuid;

const SECRET: &str = "0123456789abcdef0123456789abcdef";

fn app() -> Router {
    let pool = PgPoolOptions::new()
        .connect_lazy("postgres://nobody:nobody@127.0.0.1:1/none")
        .expect("lazy pool");
    api::router(AppState {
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
        // These tests never reach a database; the provisioning path is covered by the E2E suite.
        provisioning: persona_guard::provision::Provisioning::disabled(),
        domain_checker: None,
    })
}

fn bearer(role: Role) -> String {
    let claims = Claims {
        sub: Uuid::new_v4(),
        role,
        exp: (chrono::Utc::now().timestamp() + 3600) as usize,
        email: None,
        name: None,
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

async fn call(req: Request<Body>) -> (StatusCode, Value) {
    let res = app().oneshot(req).await.unwrap();
    let status = res.status();
    let bytes = res.into_body().collect().await.unwrap().to_bytes();
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

fn get(path: &str, auth: Option<String>) -> Request<Body> {
    let mut b = Request::builder().uri(path);
    if let Some(a) = auth {
        b = b.header(header::AUTHORIZATION, a);
    }
    b.body(Body::empty()).unwrap()
}

fn post_json(path: &str, auth: Option<String>, body: &str) -> Request<Body> {
    let mut b = Request::builder()
        .method("POST")
        .uri(path)
        .header(header::CONTENT_TYPE, "application/json");
    if let Some(a) = auth {
        b = b.header(header::AUTHORIZATION, a);
    }
    b.body(Body::from(body.to_string())).unwrap()
}

#[tokio::test]
async fn health_is_public() {
    let res = app().oneshot(get("/health", None)).await.unwrap();
    assert_eq!(res.status(), StatusCode::OK);
}

#[tokio::test]
async fn api_requires_a_token() {
    let (status, body) = call(get("/api/v1/reports", None)).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(body["error"]["code"], "UNAUTHORIZED");

    let (status, _) = call(get("/api/v1/reports", Some("Bearer garbage".into()))).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn readiness_needs_the_database_but_liveness_does_not() {
    // The pool points at a closed port, so every query fails.
    let (status, _) = call(get("/ready", None)).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    let (status, _) = call(get("/health", None)).await;
    assert_eq!(
        status,
        StatusCode::OK,
        "a database outage must not make the process look dead"
    );

    // Unauthenticated, so the body must not explain what failed.
    let res = app().oneshot(get("/ready", None)).await.unwrap();
    let bytes = res.into_body().collect().await.unwrap().to_bytes();
    let text = String::from_utf8_lossy(&bytes).to_string();
    assert_eq!(text, "not ready");
}

#[tokio::test]
async fn members_cannot_use_analyst_or_admin_endpoints() {
    for path in ["/api/v1/cases", "/api/v1/rules", "/api/v1/stats/summary"] {
        let (status, body) = call(get(path, Some(bearer(Role::Member)))).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{path}");
        assert_eq!(body["error"]["code"], "FORBIDDEN");
    }

    let put = Request::builder()
        .method("PUT")
        .uri("/api/v1/rules/META_NEW_ACCOUNT")
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::AUTHORIZATION, bearer(Role::Analyst))
        .body(Body::from(r#"{"weight": 5}"#))
        .unwrap();
    let (status, _) = call(put).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "analysts may not edit rules");
}

fn json_req(method: &str, path: &str, auth: String, body: &str) -> Request<Body> {
    Request::builder()
        .method(method)
        .uri(path)
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::AUTHORIZATION, auth)
        .body(Body::from(body.to_string()))
        .unwrap()
}

#[tokio::test]
async fn new_endpoints_enforce_roles_before_touching_the_database() {
    let id = Uuid::new_v4();
    let cases: Vec<(&str, String, Role, &str)> = vec![
        ("GET", format!("/api/v1/cases/{id}"), Role::Member, "{}"),
        (
            "PATCH",
            format!("/api/v1/cases/{id}"),
            Role::Member,
            r#"{"status":"IN_REVIEW"}"#,
        ),
        (
            "POST",
            format!("/api/v1/cases/{id}/comments"),
            Role::Member,
            r#"{"body":"hi"}"#,
        ),
        (
            "POST",
            format!("/api/v1/reports/{id}/reassess"),
            Role::Member,
            "{}",
        ),
        ("GET", "/api/v1/iocs".into(), Role::Member, "{}"),
        (
            "POST",
            "/api/v1/iocs".into(),
            Role::Member,
            r#"{"type":"DOMAIN","value":"a.test","source":"s"}"#,
        ),
        (
            "POST",
            "/api/v1/iocs/import".into(),
            Role::Analyst,
            r#"{"items":[]}"#,
        ),
        (
            "GET",
            "/api/v1/stats/top-signals".into(),
            Role::Member,
            "{}",
        ),
        ("GET", "/api/v1/audit-logs".into(), Role::Analyst, "{}"),
        (
            "POST",
            "/api/v1/rules/simulate".into(),
            Role::Member,
            r#"{"overrides":{"REQ_CHANNEL_MOVE":{"weight":5}}}"#,
        ),
        ("GET", "/api/v1/stats/queue".into(), Role::Member, "{}"),
        ("GET", "/api/v1/jobs".into(), Role::Analyst, "{}"),
        (
            "POST",
            format!("/api/v1/jobs/{id}/retry"),
            Role::Analyst,
            "{}",
        ),
        ("GET", "/api/v1/clusters".into(), Role::Member, "{}"),
        ("GET", format!("/api/v1/clusters/{id}"), Role::Member, "{}"),
        (
            "POST",
            "/api/v1/cases/review-sample".into(),
            Role::Member,
            r#"{"level":"LOW"}"#,
        ),
        ("GET", "/api/v1/stats/labels".into(), Role::Member, "{}"),
        // the dataset export is for admins only, analysts included
        ("GET", "/api/v1/labels/export".into(), Role::Analyst, "{}"),
    ];
    for (method, path, role, body) in cases {
        let (status, _) = call(json_req(method, &path, bearer(role), body)).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{method} {path}");
    }
}

#[tokio::test]
async fn new_endpoints_validate_input_before_touching_the_database() {
    let id = Uuid::new_v4();
    let bad: Vec<(&str, String, Role, &str)> = vec![
        // HIGH/CRITICAL are reviewed anyway; sampling is for the levels nobody looks at
        (
            "POST",
            "/api/v1/cases/review-sample".into(),
            Role::Analyst,
            r#"{"level":"HIGH"}"#,
        ),
        (
            "POST",
            "/api/v1/cases/review-sample".into(),
            Role::Analyst,
            r#"{"level":"LOW","n":0}"#,
        ),
        (
            "GET",
            "/api/v1/labels/export?limit=0".into(),
            Role::Admin,
            "{}",
        ),
        // closing must go through the verdict endpoint
        (
            "PATCH",
            format!("/api/v1/cases/{id}"),
            Role::Analyst,
            r#"{"status":"CLOSED"}"#,
        ),
        ("PATCH", format!("/api/v1/cases/{id}"), Role::Analyst, "{}"),
        (
            "POST",
            format!("/api/v1/cases/{id}/comments"),
            Role::Analyst,
            r#"{"body":"  "}"#,
        ),
        (
            "POST",
            format!("/api/v1/reports/{id}/messages"),
            Role::Member,
            r#"{"direction":"SIDEWAYS","body":"x"}"#,
        ),
        (
            "POST",
            "/api/v1/iocs".into(),
            Role::Analyst,
            r#"{"type":"DOMAIN","value":"localhost","source":"s"}"#,
        ),
        (
            "POST",
            "/api/v1/iocs".into(),
            Role::Analyst,
            r#"{"type":"FILE_HASH","value":"zz","source":"s"}"#,
        ),
        (
            "POST",
            "/api/v1/iocs/import".into(),
            Role::Admin,
            r#"{"items":[]}"#,
        ),
        (
            "POST",
            "/api/v1/rules/simulate".into(),
            Role::Analyst,
            r#"{"overrides":{}}"#,
        ),
        (
            "POST",
            "/api/v1/rules/simulate".into(),
            Role::Analyst,
            r#"{"overrides":{"NOPE":{"weight":5}}}"#,
        ),
        (
            "POST",
            "/api/v1/rules/simulate".into(),
            Role::Analyst,
            r#"{"overrides":{"REQ_CHANNEL_MOVE":{"weight":500}}}"#,
        ),
        (
            "POST",
            "/api/v1/rules/simulate".into(),
            Role::Analyst,
            r#"{"overrides":{"REQ_CHANNEL_MOVE":{"params":[1]}}}"#,
        ),
    ];
    for (method, path, role, body) in bad {
        let (status, resp) = call(json_req(method, &path, bearer(role), body)).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{method} {path} {resp}");
    }
}

#[tokio::test]
async fn report_input_is_validated_before_touching_the_database() {
    let body = r#"{"platform":"LINKEDIN","handle":"  ","channel":"LINKEDIN","summary":"x"}"#;
    let (status, body) = call(post_json(
        "/api/v1/reports",
        Some(bearer(Role::Member)),
        body,
    ))
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body["error"]["code"], "BAD_REQUEST");

    let body = r#"{"platform":"LINKEDIN","handle":"h","channel":"LINKEDIN","summary":"x","urls":["a","b","c","d","e","f","g","h","i","j","k","l","m","n","o","p","q","r","s","t","u"]}"#;
    let (status, _) = call(post_json(
        "/api/v1/reports",
        Some(bearer(Role::Member)),
        body,
    ))
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn the_analyst_screen_is_static_locked_down_and_carries_no_data() {
    for (path, ct) in [
        ("/analyst", "text/html"),
        ("/analyst/app.js", "text/javascript"),
        ("/analyst/app.css", "text/css"),
        ("/report", "text/html"),
        ("/report/app.js", "text/javascript"),
        ("/report/app.css", "text/css"),
    ] {
        let res = app().oneshot(get(path, None)).await.unwrap();
        assert_eq!(res.status(), StatusCode::OK, "{path}");
        let h = res.headers();
        assert!(
            h[header::CONTENT_TYPE].to_str().unwrap().starts_with(ct),
            "{path}"
        );
        let csp = h[header::CONTENT_SECURITY_POLICY].to_str().unwrap();
        assert!(
            csp.contains("default-src 'none'") && csp.contains("script-src 'self'"),
            "{csp}"
        );
        assert!(!csp.contains("unsafe-inline"), "{csp}");
        assert_eq!(h[header::X_CONTENT_TYPE_OPTIONS], "nosniff");
        assert_eq!(h[header::CACHE_CONTROL], "no-store");
    }
    // The data stays behind the API's own token and role checks.
    let (code, _) = call(get("/api/v1/cases", None)).await;
    assert_eq!(code, StatusCode::UNAUTHORIZED);
    let (code, _) = call(get("/api/v1/cases", Some(bearer(Role::Member)))).await;
    assert_eq!(code, StatusCode::FORBIDDEN);
}

#[test]
fn the_screens_never_build_markup_from_report_text() {
    // Report fields (handles, summaries, URLs) are attacker-controlled; the page may only use
    // textContent. No inline script/handlers, no HTML sinks, no storage of the token.
    for (js, html) in [
        (
            include_str!("../static/analyst/app.js"),
            include_str!("../static/analyst/index.html"),
        ),
        (
            include_str!("../static/report/app.js"),
            include_str!("../static/report/index.html"),
        ),
    ] {
        for bad in [
            "innerHTML",
            "outerHTML",
            "insertAdjacentHTML",
            "document.write",
            "eval(",
            "localStorage",
            "sessionStorage",
            "document.cookie",
        ] {
            assert!(!js.contains(bad), "app.js uses {bad}");
        }
        assert!(
            !html.contains("<script>") && !html.contains(" onclick="),
            "no inline script"
        );
        assert!(
            !html.contains("style=") && !html.contains("<style"),
            "no inline style"
        );
    }
}

#[tokio::test]
async fn api_responses_carry_security_headers_and_enforce_body_limits() {
    let res = app().oneshot(get("/api/v1/reports", None)).await.unwrap();
    assert_eq!(res.status(), StatusCode::UNAUTHORIZED);
    let h = res.headers();
    assert_eq!(h[header::X_CONTENT_TYPE_OPTIONS], "nosniff");
    assert_eq!(h[header::X_FRAME_OPTIONS], "DENY");
    assert_eq!(h[header::REFERRER_POLICY], "no-referrer");
    assert_eq!(h[header::CACHE_CONTROL], "no-store");

    // The API default is 512 KiB; filing a report allows 2 MiB (it may carry the conversation).
    let body = |kib: usize| {
        format!(
            r#"{{"platform":"LINKEDIN","handle":"h","channel":"LINKEDIN","summary":"{}"}}"#,
            "x".repeat(kib * 1024)
        )
    };
    for (path, kib) in [
        ("/api/v1/assessments/preview", 600),
        ("/api/v1/reports", 2100),
    ] {
        let res = app()
            .oneshot(post_json(path, Some(bearer(Role::Member)), &body(kib)))
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::PAYLOAD_TOO_LARGE, "{path}");
    }
}
