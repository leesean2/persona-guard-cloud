//! OIDC against a fake IdP over HTTP: discovery, JWKS fetch, key rotation, the refetch rate limit
//! and what happens during an IdP outage. No database needed.
//!
//! Run with: `cargo test --features db-tests` (the ES256 signing helper is compiled for tests only).
#![cfg(feature = "db-tests")]

use std::{
    sync::{
        atomic::{AtomicBool, AtomicUsize, Ordering},
        Arc, Mutex,
    },
    time::Duration,
};

use axum::{extract::State, http::StatusCode, response::IntoResponse, routing::get, Json, Router};
use persona_guard::oidc::{
    testkit::{jwks, EcKey},
    Oidc, OidcConfig,
};
use serde_json::{json, Value};

struct Idp {
    base: String,
    keys: Arc<Mutex<Value>>,
    down: Arc<AtomicBool>,
    jwks_hits: Arc<AtomicUsize>,
    discovery_issuer: Arc<Mutex<Option<String>>>,
}

#[derive(Clone)]
struct IdpState {
    base: String,
    keys: Arc<Mutex<Value>>,
    down: Arc<AtomicBool>,
    jwks_hits: Arc<AtomicUsize>,
    discovery_issuer: Arc<Mutex<Option<String>>>,
}

async fn fake_idp(initial: &[Value]) -> Idp {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let st = IdpState {
        base: base.clone(),
        keys: Arc::new(Mutex::new(jwks(initial))),
        down: Arc::default(),
        jwks_hits: Arc::default(),
        discovery_issuer: Arc::default(),
    };
    let idp = Idp {
        base,
        keys: st.keys.clone(),
        down: st.down.clone(),
        jwks_hits: st.jwks_hits.clone(),
        discovery_issuer: st.discovery_issuer.clone(),
    };
    let app = Router::new()
        .route(
            "/.well-known/openid-configuration",
            get(|State(s): State<IdpState>| async move {
                if s.down.load(Ordering::SeqCst) {
                    return StatusCode::SERVICE_UNAVAILABLE.into_response();
                }
                let issuer = s
                    .discovery_issuer
                    .lock()
                    .unwrap()
                    .clone()
                    .unwrap_or(s.base.clone());
                Json(json!({ "issuer": issuer, "jwks_uri": format!("{}/jwks", s.base) }))
                    .into_response()
            }),
        )
        .route(
            "/jwks",
            get(|State(s): State<IdpState>| async move {
                s.jwks_hits.fetch_add(1, Ordering::SeqCst);
                if s.down.load(Ordering::SeqCst) {
                    return StatusCode::SERVICE_UNAVAILABLE.into_response();
                }
                Json(s.keys.lock().unwrap().clone()).into_response()
            }),
        )
        .with_state(st);
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    idp
}

fn cfg(idp: &Idp) -> OidcConfig {
    OidcConfig {
        issuer: idp.base.clone(),
        audience: "persona-guard".into(),
        jwks_url: None, // discovery
        role_claim: "roles".into(),
        admin_roles: vec![],
        analyst_roles: vec![],
        leeway_secs: 5,
        ca_file: None,
    }
}

fn token(idp: &Idp, key: &EcKey) -> String {
    key.token(
        &json!({ "iss": idp.base, "aud": "persona-guard", "sub": "alice",
                       "exp": chrono::Utc::now().timestamp() + 3600 }),
    )
}

fn oidc(idp: &Idp, key_ttl_ms: u64, min_refresh_ms: u64, max_stale_ms: u64) -> Oidc {
    Oidc::insecure_for_tests(cfg(idp))
        .unwrap()
        .with_timing_for_tests(
            Duration::from_millis(key_ttl_ms),
            Duration::from_millis(min_refresh_ms),
            Duration::from_millis(max_stale_ms),
        )
}

const HOUR_MS: u64 = 3_600_000;

#[tokio::test]
async fn keys_are_found_by_discovery_and_fetched_once() {
    let k1 = EcKey::generate("k1");
    let idp = fake_idp(&[k1.jwk()]).await;
    let o = oidc(&idp, HOUR_MS, HOUR_MS, HOUR_MS);

    assert!(o.verify(&token(&idp, &k1)).await.is_ok());
    for _ in 0..5 {
        assert!(o.verify(&token(&idp, &k1)).await.is_ok());
    }
    assert_eq!(
        idp.jwks_hits.load(Ordering::SeqCst),
        1,
        "cached after the first fetch"
    );
}

#[tokio::test]
async fn warm_loads_keys_before_the_first_login() {
    let k1 = EcKey::generate("k1");
    let idp = fake_idp(&[k1.jwk()]).await;
    let o = oidc(&idp, HOUR_MS, HOUR_MS, HOUR_MS);
    o.warm().await;
    assert_eq!(idp.jwks_hits.load(Ordering::SeqCst), 1);
    assert!(o.verify(&token(&idp, &k1)).await.is_ok());
    assert_eq!(
        idp.jwks_hits.load(Ordering::SeqCst),
        1,
        "the login used the warmed keys"
    );
}

#[tokio::test]
async fn discovery_for_another_issuer_is_refused() {
    let k1 = EcKey::generate("k1");
    let idp = fake_idp(&[k1.jwk()]).await;
    *idp.discovery_issuer.lock().unwrap() = Some("https://another-tenant.example".into());
    let o = oidc(&idp, HOUR_MS, 0, HOUR_MS);
    assert!(o.verify(&token(&idp, &k1)).await.is_err());
    assert_eq!(
        idp.jwks_hits.load(Ordering::SeqCst),
        0,
        "keys of the wrong tenant are never fetched"
    );
}

#[tokio::test]
async fn a_rotated_key_is_picked_up_and_the_retired_one_stops_working() {
    let (k1, k2) = (EcKey::generate("k1"), EcKey::generate("k2"));
    let idp = fake_idp(&[k1.jwk()]).await;
    let o = oidc(&idp, HOUR_MS, 0, HOUR_MS);
    assert!(o.verify(&token(&idp, &k1)).await.is_ok());

    // the IdP rotates: k2 replaces k1
    *idp.keys.lock().unwrap() = jwks(&[k2.jwk()]);
    assert!(
        o.verify(&token(&idp, &k2)).await.is_ok(),
        "unknown kid triggers a refetch"
    );
    assert!(
        o.verify(&token(&idp, &k1)).await.is_err(),
        "a retired key no longer verifies once the IdP stopped publishing it"
    );
}

#[tokio::test]
async fn random_key_ids_cannot_hammer_the_idp() {
    let k1 = EcKey::generate("k1");
    let idp = fake_idp(&[k1.jwk()]).await;
    let o = oidc(&idp, HOUR_MS, HOUR_MS, HOUR_MS);
    assert!(o.verify(&token(&idp, &k1)).await.is_ok());
    let before = idp.jwks_hits.load(Ordering::SeqCst);

    for i in 0..30 {
        let stranger = EcKey::generate(&format!("random-{i}"));
        assert!(o.verify(&token(&idp, &stranger)).await.is_err());
    }
    let extra = idp.jwks_hits.load(Ordering::SeqCst) - before;
    assert!(extra <= 1, "30 unknown kids caused {extra} refetches");
}

#[tokio::test]
async fn known_keys_keep_working_while_the_idp_is_down_but_not_forever() {
    let k1 = EcKey::generate("k1");
    let idp = fake_idp(&[k1.jwk()]).await;
    // keys count as fresh for 50 ms, usable when stale for 600 ms
    let o = oidc(&idp, 50, 0, 600);
    assert!(o.verify(&token(&idp, &k1)).await.is_ok());

    idp.down.store(true, Ordering::SeqCst);
    tokio::time::sleep(Duration::from_millis(120)).await; // stale now
    assert!(
        o.verify(&token(&idp, &k1)).await.is_ok(),
        "an IdP outage must not lock everyone out"
    );
    // a token with an unknown kid is still refused during the outage (never fail open)
    assert!(o
        .verify(&token(&idp, &EcKey::generate("stranger")))
        .await
        .is_err());

    tokio::time::sleep(Duration::from_millis(700)).await; // past max_stale
    assert!(
        o.verify(&token(&idp, &k1)).await.is_err(),
        "stale keys expire eventually"
    );

    idp.down.store(false, Ordering::SeqCst);
    assert!(
        o.verify(&token(&idp, &k1)).await.is_ok(),
        "and logins resume when the IdP is back"
    );
}

#[tokio::test]
async fn an_unreachable_idp_means_401_not_an_open_door() {
    let k1 = EcKey::generate("k1");
    let idp = fake_idp(&[k1.jwk()]).await;
    idp.down.store(true, Ordering::SeqCst);
    let o = oidc(&idp, HOUR_MS, 0, HOUR_MS);
    assert!(o.verify(&token(&idp, &k1)).await.is_err());
    idp.down.store(false, Ordering::SeqCst);
    assert!(o.verify(&token(&idp, &k1)).await.is_ok());
}

#[tokio::test]
async fn production_oidc_requires_https_and_a_readable_ca_file() {
    let base = OidcConfig {
        issuer: "https://sso.corp.example".into(),
        audience: "a".into(),
        jwks_url: None,
        role_claim: "roles".into(),
        admin_roles: vec![],
        analyst_roles: vec![],
        leeway_secs: 0,
        ca_file: None,
    };
    assert!(Oidc::new(base.clone()).is_ok());
    assert!(Oidc::new(OidcConfig {
        issuer: "http://sso.corp.example".into(),
        ..base.clone()
    })
    .is_err());
    assert!(Oidc::new(OidcConfig {
        jwks_url: Some("http://x/jwks".into()),
        ..base.clone()
    })
    .is_err());
    let missing = OidcConfig {
        ca_file: Some("/nonexistent/ca.pem".into()),
        ..base.clone()
    };
    let Err(e) = Oidc::new(missing) else {
        panic!("a missing CA file must fail startup")
    };
    assert!(e.to_string().contains("OIDC_CA_FILE"), "{e}");
    let empty = std::env::temp_dir().join("persona-guard-empty-ca.pem");
    std::fs::write(&empty, "no certificate in here").unwrap();
    let Err(e) = Oidc::new(OidcConfig {
        ca_file: Some(empty.clone()),
        ..base
    }) else {
        panic!("a CA file without a certificate must fail startup")
    };
    assert!(e.to_string().contains("OIDC_CA_FILE"), "{e}");
    let _ = std::fs::remove_file(empty);
}
