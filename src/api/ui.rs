//! The analyst screen and the members' report form: static files served by the app itself (no external requests, nothing
//! to install). The pages carry no data; everything comes from the JSON API with the analyst's own
//! bearer token, so the API's role checks are the only gate and the screen adds no new access.
//!
//! The token is typed into the page and kept in memory only (never in a cookie, URL or storage).
//! The screen builds its DOM with `textContent` only, because report fields (handles, messages,
//! URLs) come from the attacker, and a strict CSP forbids inline script and any other origin.

use axum::{
    http::{header, HeaderValue},
    response::{IntoResponse, Response},
    routing::get,
    Router,
};

use crate::AppState;

const INDEX_HTML: &str = include_str!("../../static/analyst/index.html");
const APP_JS: &str = include_str!("../../static/analyst/app.js");
const APP_CSS: &str = include_str!("../../static/analyst/app.css");

// The report form (`/report`): files a report with the member's own token and lists their
// reports with the review status only (no score or signals; the analysts make the call).
const REPORT_HTML: &str = include_str!("../../static/report/index.html");
const REPORT_JS: &str = include_str!("../../static/report/app.js");
const REPORT_CSS: &str = include_str!("../../static/report/app.css");

/// Fingerprint of the three screen files built into this binary, sent on every response as
/// `X-UI-Version`. The screen keeps the token in memory only, so analysts tend to leave a tab
/// open across deployments; the page compares this header with the one it first saw and asks for
/// a reload when they differ, instead of running old screen code against a new API.
pub fn ui_version() -> &'static str {
    static V: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    V.get_or_init(|| {
        // FNV-1a: stable across builds and Rust versions (unlike `DefaultHasher`).
        let mut h: u64 = 0xcbf2_9ce4_8422_2325;
        for part in [INDEX_HTML, APP_JS, APP_CSS] {
            for b in part.bytes().chain(std::iter::once(0)) {
                h ^= u64::from(b);
                h = h.wrapping_mul(0x0100_0000_01b3);
            }
        }
        format!("{h:016x}")
    })
}

const CSP: &str = "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; \
                   base-uri 'none'; form-action 'none'; frame-ancestors 'none'";

fn asset(content_type: &'static str, body: &'static str) -> Response {
    let mut res = body.into_response();
    let h = res.headers_mut();
    h.insert(header::CONTENT_TYPE, HeaderValue::from_static(content_type));
    h.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(CSP),
    );
    h.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    h.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    h.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    res
}

pub fn routes() -> Router<AppState> {
    Router::new()
        .route(
            "/analyst",
            get(|| async { asset("text/html; charset=utf-8", INDEX_HTML) }),
        )
        .route(
            "/analyst/app.js",
            get(|| async { asset("text/javascript; charset=utf-8", APP_JS) }),
        )
        .route(
            "/analyst/app.css",
            get(|| async { asset("text/css; charset=utf-8", APP_CSS) }),
        )
        .route(
            "/report",
            get(|| async { asset("text/html; charset=utf-8", REPORT_HTML) }),
        )
        .route(
            "/report/app.js",
            get(|| async { asset("text/javascript; charset=utf-8", REPORT_JS) }),
        )
        .route(
            "/report/app.css",
            get(|| async { asset("text/css; charset=utf-8", REPORT_CSS) }),
        )
}

#[cfg(test)]
mod tests {
    #[test]
    fn ui_version_is_a_stable_hex_fingerprint() {
        let v = super::ui_version();
        assert_eq!(v.len(), 16);
        assert!(v.chars().all(|c| c.is_ascii_hexdigit()));
        assert_eq!(v, super::ui_version());
    }
}
