//! Company SSO over OpenID Connect: RS256 / ES256 tokens verified against the IdP's JWKS.
//!
//! The SSO signs a token with its private key and publishes the public keys as a JWK Set. This
//! module fetches that set from a URL **the administrator configured**, picks the key by the
//! token's `kid`, and checks signature, issuer, audience, expiry and not-before. What it
//! deliberately does not do:
//!
//! * follow anything the token says about where keys live (`jku`, `jwk`, `x5u`, `x5c` in the
//!   header are ignored): an attacker controls the header;
//! * accept any algorithm but RS256 and ES256 (no `none`, no HS256 with a public key: the crypto
//!   provider also refuses to use a non-HMAC key for HMAC);
//! * accept weak keys: RSA moduli under 2048 bits, EC curves other than P-256, keys whose `use`
//!   is not `sig` or whose `alg` names another algorithm;
//! * fail open: an unknown `kid`, an unreachable IdP with no cached key, or any validation error
//!   is a 401.
//!
//! Keys are cached for 10 minutes. A token with an unknown `kid` triggers a refetch (key
//! rotation), at most once every 30 s so random `kid`s cannot hammer the IdP. If the IdP is down,
//! keys fetched within the last 24 h keep working.
//!
//! Token claims are mapped to [`Claims`]: `sub` becomes the user id (a UUID `sub` as is, anything
//! else hashed with the issuer into a stable UUID), roles come from a configurable claim and
//! group-name lists, and everyone else is a plain `MEMBER`.

use std::{path::PathBuf, time::Duration};

use jsonwebtoken::{
    decode, decode_header,
    jwk::{AlgorithmParameters, EllipticCurve, Jwk, KeyAlgorithm, PublicKeyUse},
    Algorithm, DecodingKey, DecodingKeyKind, Validation,
};
use serde_json::Value;
use sha2::{Digest, Sha256};
use tokio::{
    sync::{Mutex, RwLock},
    time::Instant,
};
use url::Url;
use uuid::Uuid;

use crate::{auth::Claims, domain::Role, error::AppError};

const MAX_BODY: usize = 1 << 20;
const MAX_JWKS_KEYS: usize = 256;

/// Validates an external OIDC endpoint URL: requires http(s) (https only when `strict`), a host,
/// and no embedded credentials.
fn validate_endpoint_url(raw: &str, strict: bool) -> Result<(), &'static str> {
    let Ok(u) = Url::parse(raw) else {
        return Err("invalid url");
    };
    let scheme_ok = if strict {
        u.scheme() == "https"
    } else {
        matches!(u.scheme(), "http" | "https")
    };
    if !scheme_ok || u.host_str().is_none() || !u.username().is_empty() || u.password().is_some() {
        return Err(if strict {
            "must be an https url without credentials"
        } else {
            "must be an http(s) url without credentials"
        });
    }
    Ok(())
}

#[derive(Debug, Clone)]
pub struct OidcConfig {
    /// The `iss` every token must carry, exactly (no trailing-slash guessing).
    pub issuer: String,
    /// The `aud` every token must carry: this application's client id in the IdP.
    pub audience: String,
    /// The JWKS URL. `None` = read `jwks_uri` from `<issuer>/.well-known/openid-configuration`.
    pub jwks_url: Option<String>,
    /// Which claim lists the user's groups/roles. A dotted path walks nested objects
    /// (`realm_access.roles`); an exact key (including URL-style keys) is tried first.
    pub role_claim: String,
    /// Role/group names that make a user ADMIN / ANALYST. Everyone else is MEMBER.
    pub admin_roles: Vec<String>,
    pub analyst_roles: Vec<String>,
    /// Clock skew tolerated for `exp` / `nbf`.
    pub leeway_secs: u64,
    /// PEM file with the CA that signed the IdP's TLS certificate (e.g. an internal private CA).
    pub ca_file: Option<PathBuf>,
}

/// How long keys are trusted. The defaults are for production; tests shorten them.
#[derive(Debug, Clone, Copy)]
struct Timing {
    /// Keys younger than this are used without asking the IdP.
    key_ttl: Duration,
    /// An unknown `kid` or a stale cache refetches at most this often.
    min_refresh: Duration,
    /// If the IdP cannot be reached, keys fetched within this long ago still verify.
    max_stale: Duration,
}

impl Default for Timing {
    fn default() -> Self {
        Self {
            key_ttl: Duration::from_secs(10 * 60),
            min_refresh: Duration::from_secs(30),
            max_stale: Duration::from_secs(24 * 3600),
        }
    }
}

#[derive(Clone)]
struct CachedKey {
    kid: Option<String>,
    alg: Algorithm,
    key: DecodingKey,
}

#[derive(Default)]
struct KeyCache {
    keys: Vec<CachedKey>,
    fetched_at: Option<Instant>,
    last_attempt: Option<Instant>,
    /// Resolved by discovery on first use when `OidcConfig::jwks_url` is `None`.
    discovered_url: Option<String>,
}

pub struct Oidc {
    cfg: OidcConfig,
    http: reqwest::Client,
    /// Production: https only. Tests talk to a local fake IdP.
    strict: bool,
    timing: Timing,
    cache: RwLock<KeyCache>,
    /// Only one refetch at a time; the others wait and then find the fresh keys.
    refresh: Mutex<()>,
}

impl Oidc {
    pub fn new(cfg: OidcConfig) -> anyhow::Result<Self> {
        Self::build(cfg, true)
    }

    /// Allows plain http, for tests against a local fake IdP.
    #[doc(hidden)]
    pub fn insecure_for_tests(cfg: OidcConfig) -> anyhow::Result<Self> {
        Self::build(cfg, false)
    }

    fn build(cfg: OidcConfig, strict: bool) -> anyhow::Result<Self> {
        if cfg.issuer.trim().is_empty() || cfg.audience.trim().is_empty() {
            anyhow::bail!("OIDC issuer and audience must not be empty");
        }
        if strict {
            for (name, url) in [
                ("OIDC_ISSUER", Some(&cfg.issuer)),
                ("OIDC_JWKS_URL", cfg.jwks_url.as_ref()),
            ] {
                if let Some(u) = url {
                    if let Err(why) = validate_endpoint_url(u, true) {
                        anyhow::bail!("{name} {why}");
                    }
                }
            }
        }
        let mut http = reqwest::Client::builder()
            .connect_timeout(Duration::from_secs(5))
            .timeout(Duration::from_secs(10))
            // The IdP address is configured, not input: a redirect is a misconfiguration.
            .redirect(reqwest::redirect::Policy::none())
            .https_only(strict)
            .user_agent("persona-guard (OIDC JWKS)");
        if let Some(path) = &cfg.ca_file {
            let pem = std::fs::read(path)
                .map_err(|e| anyhow::anyhow!("OIDC_CA_FILE {}: {e}", path.display()))?;
            let certs = reqwest::Certificate::from_pem_bundle(&pem)
                .map_err(|e| anyhow::anyhow!("OIDC_CA_FILE {}: {e}", path.display()))?;
            if certs.is_empty() {
                anyhow::bail!("OIDC_CA_FILE {} contains no certificate", path.display());
            }
            for cert in certs {
                http = http.add_root_certificate(cert);
            }
        }
        Ok(Self {
            cfg,
            http: http.build()?,
            strict,
            timing: Timing::default(),
            cache: RwLock::new(KeyCache::default()),
            refresh: Mutex::new(()),
        })
    }

    /// Shortens the cache timings so tests can see expiry, rotation and outages without waiting.
    #[doc(hidden)]
    pub fn with_timing_for_tests(
        mut self,
        key_ttl: Duration,
        min_refresh: Duration,
        max_stale: Duration,
    ) -> Self {
        self.timing = Timing {
            key_ttl,
            min_refresh,
            max_stale,
        };
        self
    }

    /// Fetches the keys once at startup so a wrong URL or CA shows up in the log immediately
    /// instead of as a 401 on the first login. A failure is not fatal: the IdP may simply start
    /// after us, and the keys are fetched again on first use.
    pub async fn warm(&self) {
        match self.refresh_keys().await {
            Ok(n) => {
                tracing::info!(keys = n, issuer = %self.cfg.issuer, "OIDC signing keys loaded")
            }
            Err(e) => {
                tracing::error!(error = %e, issuer = %self.cfg.issuer, "OIDC signing keys could not be loaded; will retry on the first login")
            }
        }
    }

    /// Replaces the cached keys with those of `jwks` (tests).
    #[doc(hidden)]
    pub async fn seed(&self, jwks: &Value) {
        let keys = parse_jwks(jwks);
        let mut c = self.cache.write().await;
        c.keys = keys;
        c.fetched_at = Some(Instant::now());
    }

    // ---- verification ----------------------------------------------------------------------

    pub async fn verify(&self, token: &str) -> Result<Claims, AppError> {
        crate::jwt_crypto::install();
        let header = decode_header(token).map_err(|_| AppError::Unauthorized)?;
        if !matches!(header.alg, Algorithm::RS256 | Algorithm::ES256) {
            return Err(AppError::Unauthorized);
        }
        let key = self
            .key_for(header.kid.as_deref(), header.alg)
            .await
            .ok_or(AppError::Unauthorized)?;

        let mut v = Validation::new(header.alg);
        v.algorithms = vec![header.alg];
        v.leeway = self.cfg.leeway_secs;
        v.validate_nbf = true;
        v.set_issuer(&[&self.cfg.issuer]);
        v.set_audience(&[&self.cfg.audience]);
        v.set_required_spec_claims(&["exp", "iss", "aud", "sub"]);
        let data = decode::<Value>(token, &key, &v).map_err(|e| {
            tracing::debug!(error = %e, "OIDC token rejected");
            AppError::Unauthorized
        })?;
        self.map_claims(&data.claims).ok_or(AppError::Unauthorized)
    }

    fn map_claims(&self, c: &Value) -> Option<Claims> {
        let sub = c
            .get("sub")?
            .as_str()
            .filter(|s| !s.is_empty() && s.len() <= 256)?;
        let exp = usize::try_from(c.get("exp")?.as_u64()?).ok()?;
        let groups = claim_strings(c, &self.cfg.role_claim);
        let has = |wanted: &[String]| groups.iter().any(|g| wanted.contains(g));
        let role = if has(&self.cfg.admin_roles) {
            Role::Admin
        } else if has(&self.cfg.analyst_roles) {
            Role::Analyst
        } else {
            Role::Member
        };
        let text = |k: &str| c.get(k).and_then(Value::as_str).map(str::to_owned);
        Some(Claims {
            sub: subject_uuid(&self.cfg.issuer, sub),
            role,
            exp,
            email: text("email"),
            name: text("name").or_else(|| text("preferred_username")),
        })
    }

    // ---- keys ------------------------------------------------------------------------------

    async fn lookup(
        &self,
        kid: Option<&str>,
        alg: Algorithm,
        max_age: Duration,
    ) -> Option<DecodingKey> {
        let c = self.cache.read().await;
        if c.fetched_at?.elapsed() > max_age {
            return None;
        }
        let mut candidates = c.keys.iter().filter(|k| k.alg == alg);
        let found = match kid {
            Some(kid) => candidates.find(|k| k.kid.as_deref() == Some(kid)),
            // No `kid`: only unambiguous when the IdP publishes a single usable key.
            None => {
                let first = candidates.next()?;
                candidates.next().is_none().then_some(first)
            }
        };
        found.map(|k| k.key.clone())
    }

    async fn key_for(&self, kid: Option<&str>, alg: Algorithm) -> Option<DecodingKey> {
        if let Some(k) = self.lookup(kid, alg, self.timing.key_ttl).await {
            return Some(k);
        }
        // Unknown kid (rotation) or stale cache: refetch, but not more often than every 30 s.
        let _single_flight = self.refresh.lock().await;
        // Another request may have refreshed while we waited for the lock.
        if let Some(k) = self.lookup(kid, alg, self.timing.key_ttl).await {
            return Some(k);
        }
        let recently = self
            .cache
            .read()
            .await
            .last_attempt
            .is_some_and(|t| t.elapsed() < self.timing.min_refresh);
        if !recently {
            self.cache.write().await.last_attempt = Some(Instant::now());
            if let Err(e) = self.refresh_keys().await {
                tracing::warn!(error = %e, "OIDC key refresh failed; using cached keys if any");
            }
        }
        // After a failed or skipped refresh, keys fetched within the last day still verify.
        self.lookup(kid, alg, self.timing.max_stale).await
    }

    /// Fetches the JWKS and replaces the cache. Returns the number of usable keys.
    async fn refresh_keys(&self) -> Result<usize, String> {
        let url = self.jwks_url().await?;
        let jwks = self.get_json(&url).await?;
        let keys = parse_jwks(&jwks);
        if keys.is_empty() {
            return Err(format!("{url} has no usable RS256/ES256 signing key"));
        }
        let n = keys.len();
        let mut c = self.cache.write().await;
        c.keys = keys;
        c.fetched_at = Some(Instant::now());
        Ok(n)
    }

    async fn jwks_url(&self) -> Result<String, String> {
        if let Some(u) = &self.cfg.jwks_url {
            return Ok(u.clone());
        }
        if let Some(u) = self.cache.read().await.discovered_url.clone() {
            return Ok(u);
        }
        let well_known = format!(
            "{}/.well-known/openid-configuration",
            self.cfg.issuer.trim_end_matches('/')
        );
        let doc = self.get_json(&well_known).await?;
        // The document must describe the issuer we were configured with, or a different tenant's
        // discovery document could point us at someone else's keys.
        if doc.get("issuer").and_then(Value::as_str) != Some(self.cfg.issuer.as_str()) {
            return Err(format!("{well_known}: issuer does not match OIDC_ISSUER"));
        }
        let url = doc
            .get("jwks_uri")
            .and_then(Value::as_str)
            .ok_or_else(|| format!("{well_known}: no jwks_uri"))?
            .to_owned();
        if validate_endpoint_url(&url, self.strict).is_err() {
            return Err(format!("{well_known}: jwks_uri is not acceptable"));
        }
        self.cache.write().await.discovered_url = Some(url.clone());
        Ok(url)
    }

    async fn get_json(&self, url: &str) -> Result<Value, String> {
        let resp = self
            .http
            .get(url)
            .header(reqwest::header::ACCEPT, "application/json")
            .send()
            .await
            .map_err(|e| {
                format!(
                    "{url}: {}",
                    if e.is_timeout() {
                        "timeout"
                    } else {
                        "request failed"
                    }
                )
            })?;
        if !resp.status().is_success() {
            return Err(format!("{url}: http {}", resp.status().as_u16()));
        }
        let body = crate::read_bounded_body(resp, MAX_BODY)
            .await
            .map_err(|why| format!("{url}: {why}"))?;
        serde_json::from_slice(&body).map_err(|_| format!("{url}: invalid json"))
    }
}

// ---- pure helpers (unit-tested) ------------------------------------------------------------------

/// Admits the usable signing keys of a JWK Set; everything else is skipped, not an error (a set
/// often carries encryption keys or algorithms we do not accept).
fn parse_jwks(jwks: &Value) -> Vec<CachedKey> {
    jwks.get("keys")
        .and_then(Value::as_array)
        .map(|keys| {
            keys.iter()
                .take(MAX_JWKS_KEYS)
                .filter_map(|k| serde_json::from_value::<Jwk>(k.clone()).ok())
                .filter_map(|jwk| admit(&jwk))
                .collect()
        })
        .unwrap_or_default()
}

fn admit(jwk: &Jwk) -> Option<CachedKey> {
    if jwk
        .common
        .public_key_use
        .as_ref()
        .is_some_and(|u| *u != PublicKeyUse::Signature)
    {
        return None;
    }
    let alg = match &jwk.algorithm {
        AlgorithmParameters::RSA(_) => Algorithm::RS256,
        AlgorithmParameters::EllipticCurve(p) if p.curve == EllipticCurve::P256 => Algorithm::ES256,
        _ => return None,
    };
    if let Some(declared) = &jwk.common.key_algorithm {
        let consistent = matches!(
            (alg, declared),
            (Algorithm::RS256, KeyAlgorithm::RS256) | (Algorithm::ES256, KeyAlgorithm::ES256)
        );
        if !consistent {
            return None;
        }
    }
    let key = DecodingKey::from_jwk(jwk).ok()?;
    let strong = match key.kind() {
        DecodingKeyKind::RsaModulusExponent { n, e } => {
            crate::jwt_crypto::valid_rsa_components(n, e)
        }
        DecodingKeyKind::SecretOrDer(point) => point.len() == 65 && point[0] == 0x04,
    };
    strong.then(|| CachedKey {
        kid: jwk.common.key_id.clone(),
        alg,
        key,
    })
}

/// The user id for a token's `sub`. A UUID `sub` is used as is (the in-house SSO may already
/// issue UUIDs); any other subject is hashed together with the issuer into a stable UUID, so the
/// same person always maps to the same `users` row and two issuers never collide.
pub fn subject_uuid(issuer: &str, sub: &str) -> Uuid {
    if let Ok(u) = Uuid::parse_str(sub) {
        return u;
    }
    let digest = Sha256::digest(format!("persona-guard/oidc-sub/v1\0{issuer}\0{sub}").as_bytes());
    let mut b = [0u8; 16];
    b.copy_from_slice(&digest[..16]);
    b[6] = (b[6] & 0x0f) | 0x80; // version 8: application-defined
    b[8] = (b[8] & 0x3f) | 0x80; // RFC 4122 variant
    Uuid::from_bytes(b)
}

/// The strings of a claim: an exact key first (URL-style claim names contain dots), then a dotted
/// path through nested objects. An array gives its string items, a plain string is split on
/// commas and whitespace; anything else gives nothing.
fn claim_strings(claims: &Value, path: &str) -> Vec<String> {
    let found = claims
        .get(path)
        .or_else(|| path.split('.').try_fold(claims, |v, seg| v.get(seg)));
    match found {
        Some(Value::Array(items)) => items
            .iter()
            .filter_map(Value::as_str)
            .map(str::to_owned)
            .collect(),
        Some(Value::String(s)) => s
            .split(|c: char| c == ',' || c.is_whitespace())
            .filter(|p| !p.is_empty())
            .map(str::to_owned)
            .collect(),
        _ => Vec::new(),
    }
}

// ---- test support -------------------------------------------------------------------------------

/// ES256 signing for tests (compiled for unit tests and for `--features db-tests` only; the
/// production binary has no signing code for these algorithms).
#[cfg(any(test, feature = "db-tests"))]
#[doc(hidden)]
pub mod testkit {
    use ring::{
        rand::SystemRandom,
        signature::{EcdsaKeyPair, KeyPair, ECDSA_P256_SHA256_FIXED_SIGNING},
    };
    use serde_json::{json, Value};

    pub struct EcKey {
        pair: EcdsaKeyPair,
        pub kid: String,
    }

    pub fn b64u(bytes: &[u8]) -> String {
        const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
        let mut out = String::new();
        for chunk in bytes.chunks(3) {
            let n = chunk
                .iter()
                .enumerate()
                .fold(0u32, |a, (i, b)| a | (*b as u32) << (16 - 8 * i));
            for i in 0..=chunk.len() {
                out.push(T[(n >> (18 - 6 * i) & 63) as usize] as char);
            }
        }
        out
    }

    impl EcKey {
        pub fn generate(kid: &str) -> Self {
            let rng = SystemRandom::new();
            let pkcs8 =
                EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng).unwrap();
            let pair =
                EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, pkcs8.as_ref(), &rng)
                    .unwrap();
            Self {
                pair,
                kid: kid.into(),
            }
        }

        /// The public key as a JWK.
        pub fn jwk(&self) -> Value {
            let point = self.pair.public_key().as_ref();
            json!({ "kty": "EC", "crv": "P-256", "use": "sig", "alg": "ES256", "kid": self.kid,
                    "x": b64u(&point[1..33]), "y": b64u(&point[33..65]) })
        }

        /// A signed ES256 token with the given claims; `kid` / `alg` can be overridden for
        /// negative tests.
        pub fn token_with_header(&self, header: Value, claims: &Value) -> String {
            let signing_input = format!(
                "{}.{}",
                b64u(header.to_string().as_bytes()),
                b64u(claims.to_string().as_bytes())
            );
            let sig = self
                .pair
                .sign(&SystemRandom::new(), signing_input.as_bytes())
                .unwrap();
            format!("{signing_input}.{}", b64u(sig.as_ref()))
        }

        pub fn token(&self, claims: &Value) -> String {
            self.token_with_header(
                json!({ "alg": "ES256", "typ": "JWT", "kid": self.kid }),
                claims,
            )
        }
    }

    pub fn jwks(keys: &[Value]) -> Value {
        json!({ "keys": keys })
    }
}

#[cfg(test)]
mod tests {
    use super::testkit::{jwks, EcKey};
    use super::*;
    use serde_json::json;

    const ISS: &str = "https://sso.example.test";
    const AUD: &str = "persona-guard";

    // Independent known answers, produced with `openssl` (not with this code or ring):
    // an RS256 token and an ES256 token over the same claims, and the matching public keys.
    const KAT_CLAIMS_SUB: &str = "kat-user-1";
    const RS_TOKEN: &str = "eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCIsImtpZCI6ImthdC1yc2EifQ.eyJpc3MiOiJodHRwczovL3Nzby5leGFtcGxlLnRlc3QiLCJhdWQiOiJwZXJzb25hLWd1YXJkIiwic3ViIjoia2F0LXVzZXItMSIsImV4cCI6NDEwMjQ0NDgwMCwiZW1haWwiOiJrYXRAZXhhbXBsZS50ZXN0In0.aPP1yJ-OhjaagDDbZObReumNGXLFumvVLQ3r5LV160v-LL4Oc5cFvm5ybXUMzdfDI1cgtbuX69d2Gb8VPv_tL-DRdFTT6LG752avW9ERjcyr8remC9ihJf9WsUbuGiTTrlFVIm6ku64xVIt_DkQy1UM3dYdrdSqzVW0HmZv4HcFxs0OsYBfksnpoQQmupdjzF1WTvhqhc_IdQ8uhqB6KmsFukQguoGhQNSbpqNGoKQRgHLmb6hdK0elvV05ueMZoA7K0AjkPj1wo2WuDr6T9RZOSti49i_q6WtM1DSpORSRPjse2UiCpCaWaYjQDM2xdgR2FRYboW6fmfBRhFS9SFQ";
    const RS_N: &str = "xnnbNnpWLGRRpaCXqZa9_nzFfjjPL8fM-3rcA4THYyHmOOqmOo5u1k1cT6fDQeW3lW7Rl3phqGnbhNsns9pBnJKKtjsI-h_RXrnidoHbdchpWFu2yHKRsCRtz9FD1pbOoHxwzGCx7JcGPLRWKj8t6wNQNCMt7rnMBJ-Zb8GDMB4ssjZysWZkIQByuENmnOPTlInr1xqEOe-FJ3civIPvWPgmODMXR2Fen3vcrhg4rEM7N8tfYp0k9Vh9AgLyX7BeCUfJLZ4mSMeqGVW01xuKz3KZ3Vm0eJipywukKrBIrQjITbWNNg-q-roJvYC77mFZv0Qr9_C7NtgqZWryW0o_sQ";
    const ES_TOKEN: &str = "eyJhbGciOiJFUzI1NiIsInR5cCI6IkpXVCIsImtpZCI6ImthdC1lYyJ9.eyJpc3MiOiJodHRwczovL3Nzby5leGFtcGxlLnRlc3QiLCJhdWQiOiJwZXJzb25hLWd1YXJkIiwic3ViIjoia2F0LXVzZXItMSIsImV4cCI6NDEwMjQ0NDgwMCwiZW1haWwiOiJrYXRAZXhhbXBsZS50ZXN0In0.W65ElIY3S95aixYD9LF1xZtwiP0Db_mTw-7BVTrd011j0N0-6yjRTWOgu4XOcmNOVAbmi-GDZegRL9UnKLPGcg";
    const ES_X: &str = "H3ixtRgUGkvAtctwNeJyCDHHQFFTJMfvPNz9QaKPy4c";
    const ES_Y: &str = "uQTyaxii20U37kfRNbyYOS-9F1J49_PANlRmGbcyW9s";

    fn cfg() -> OidcConfig {
        OidcConfig {
            issuer: ISS.into(),
            audience: AUD.into(),
            // nothing listens here: a refetch (unknown kid) fails at once instead of hitting DNS
            jwks_url: Some("http://127.0.0.1:9/jwks".into()),
            role_claim: "roles".into(),
            admin_roles: vec!["pg-admins".into()],
            analyst_roles: vec!["pg-analysts".into()],
            leeway_secs: 5,
            ca_file: None,
        }
    }

    fn future() -> u64 {
        (chrono::Utc::now().timestamp() + 3600) as u64
    }

    fn claims(extra: Value) -> Value {
        let mut c = json!({ "iss": ISS, "aud": AUD, "sub": "alice", "exp": future() });
        for (k, v) in extra.as_object().unwrap() {
            c[k] = v.clone();
        }
        c
    }

    async fn oidc_with(keys: &[Value]) -> Oidc {
        let o = Oidc::insecure_for_tests(cfg()).unwrap();
        o.seed(&jwks(keys)).await;
        o
    }

    fn kat_jwks() -> Value {
        jwks(&[
            json!({ "kty": "RSA", "kid": "kat-rsa", "use": "sig", "alg": "RS256", "n": RS_N, "e": "AQAB" }),
            json!({ "kty": "EC", "crv": "P-256", "kid": "kat-ec", "use": "sig", "alg": "ES256", "x": ES_X, "y": ES_Y }),
        ])
    }

    #[tokio::test]
    async fn openssl_signed_rs256_and_es256_tokens_verify() {
        let o = Oidc::insecure_for_tests(cfg()).unwrap();
        o.seed(&kat_jwks()).await;
        for token in [RS_TOKEN, ES_TOKEN] {
            let c = o
                .verify(token)
                .await
                .expect("independent token must verify");
            assert_eq!(c.role, Role::Member);
            assert_eq!(c.email.as_deref(), Some("kat@example.test"));
            assert_eq!(c.sub, subject_uuid(ISS, KAT_CLAIMS_SUB));
        }
    }

    #[tokio::test]
    async fn tampering_and_key_confusion_are_rejected() {
        let o = Oidc::insecure_for_tests(cfg()).unwrap();
        o.seed(&kat_jwks()).await;
        for token in [RS_TOKEN, ES_TOKEN] {
            // flip the first signature character
            let (head, sig) = token.rsplit_once('.').unwrap();
            let flipped = format!(
                "{head}.{}{}",
                if sig.starts_with('A') { 'B' } else { 'A' },
                &sig[1..]
            );
            assert!(o.verify(&flipped).await.is_err());
            // swap in another payload under the old signature
            let parts: Vec<&str> = token.split('.').collect();
            let other = EcKey::generate("x").token(&claims(json!({ "sub": "mallory" })));
            let forged = format!(
                "{}.{}.{}",
                parts[0],
                other.split('.').nth(1).unwrap(),
                parts[2]
            );
            assert!(o.verify(&forged).await.is_err());
        }
    }

    #[tokio::test]
    async fn claims_are_validated() {
        let key = EcKey::generate("k1");
        let o = oidc_with(&[key.jwk()]).await;
        assert!(o.verify(&key.token(&claims(json!({})))).await.is_ok());
        for (why, extra) in [
            ("wrong audience", json!({ "aud": "someone-else" })),
            ("wrong issuer", json!({ "iss": "https://evil.example" })),
            (
                "issuer with trailing slash",
                json!({ "iss": "https://sso.example.test/" }),
            ),
            ("expired", json!({ "exp": 1000u64 })),
            ("not yet valid", json!({ "nbf": future() })),
            ("no subject", json!({ "sub": "" })),
        ] {
            assert!(o.verify(&key.token(&claims(extra))).await.is_err(), "{why}");
        }
        // missing exp / aud / iss are refused even though the signature is valid
        for missing in ["exp", "aud", "iss", "sub"] {
            let mut c = claims(json!({}));
            c.as_object_mut().unwrap().remove(missing);
            assert!(o.verify(&key.token(&c)).await.is_err(), "missing {missing}");
        }
        // audience as an array containing ours is fine
        assert!(o
            .verify(&key.token(&claims(json!({ "aud": [AUD, "other"] }))))
            .await
            .is_ok());
    }

    #[tokio::test]
    async fn only_the_allowed_algorithms_and_known_keys_are_accepted() {
        let key = EcKey::generate("k1");
        let o = oidc_with(&[key.jwk()]).await;
        let c = claims(json!({}));
        // unknown kid, wrong declared algorithm, alg=none, HS256 with the public key as secret
        let unknown_kid = key.token_with_header(json!({ "alg": "ES256", "kid": "nope" }), &c);
        assert!(o.verify(&unknown_kid).await.is_err());
        let as_rs256 = key.token_with_header(json!({ "alg": "RS256", "kid": "k1" }), &c);
        assert!(o.verify(&as_rs256).await.is_err());
        let none = key.token_with_header(json!({ "alg": "none", "kid": "k1" }), &c);
        assert!(o.verify(&none).await.is_err());
        let hs = key.token_with_header(json!({ "alg": "HS256", "kid": "k1" }), &c);
        assert!(o.verify(&hs).await.is_err());
        // header-supplied key locations are never followed
        let evil = key.token_with_header(
            json!({ "alg": "ES256", "kid": "k1", "jku": "https://evil.example/jwks", "jwk": key.jwk() }),
            &c,
        );
        assert!(
            o.verify(&evil).await.is_ok(),
            "ignored, not rejected: the configured key signed it"
        );
        let other = EcKey::generate("k1");
        let signed_by_other = other.token_with_header(
            json!({ "alg": "ES256", "kid": "k1", "jwk": other.jwk() }),
            &c,
        );
        assert!(
            o.verify(&signed_by_other).await.is_err(),
            "a key embedded in the token header must not be trusted"
        );
    }

    #[test]
    fn weak_and_unsuitable_keys_are_not_admitted() {
        let k = EcKey::generate("e").jwk();
        assert_eq!(parse_jwks(&jwks(std::slice::from_ref(&k))).len(), 1);
        // a 2048-bit modulus is the smallest that is admitted
        let rsa2048 = json!({ "kty": "RSA", "kid": "ok", "use": "sig", "alg": "RS256",
                              "n": testkit::b64u(&vec![0xC1; 256]), "e": "AQAB" });
        assert_eq!(parse_jwks(&jwks(&[rsa2048])).len(), 1);
        let mut enc = k.clone();
        enc["use"] = json!("enc");
        let mut wrong_alg = k.clone();
        wrong_alg["alg"] = json!("ES384");
        let p384 = json!({ "kty": "EC", "crv": "P-384", "kid": "p", "x": "AA", "y": "AA" });
        let short_x = json!({ "kty": "EC", "crv": "P-256", "kid": "s", "x": "AA", "y": "AA" });
        // Well-formed base64url, so only the size check can reject these: 1024 and 2040 bits.
        let rsa_n = |bytes: usize| testkit::b64u(&vec![0xC1; bytes]);
        let rsa1024 = json!({ "kty": "RSA", "kid": "r", "use": "sig", "alg": "RS256",
                              "n": rsa_n(128), "e": "AQAB" });
        let rsa2040 = json!({ "kty": "RSA", "kid": "r", "use": "sig", "alg": "RS256",
                             "n": rsa_n(255), "e": "AQAB" });
        let rsa16384 = json!({ "kty": "RSA", "kid": "r", "use": "sig", "alg": "RS256",
                              "n": rsa_n(2048), "e": "AQAB" });
        let rsa_e1 = json!({ "kty": "RSA", "kid": "r", "use": "sig", "alg": "RS256",
                            "n": rsa_n(256), "e": "AQ" });
        let rsa_e2 = json!({ "kty": "RSA", "kid": "r", "use": "sig", "alg": "RS256",
                            "n": rsa_n(256), "e": "Ag" });
        let oct = json!({ "kty": "oct", "kid": "o", "k": "c2VjcmV0" });
        let garbage = json!("not a key");
        for bad in [
            enc, wrong_alg, p384, short_x, rsa1024, rsa2040, rsa16384, rsa_e1, rsa_e2, oct, garbage,
        ] {
            assert!(
                parse_jwks(&jwks(std::slice::from_ref(&bad))).is_empty(),
                "{bad}"
            );
        }
    }

    #[tokio::test]
    async fn roles_come_from_the_configured_claim() {
        let key = EcKey::generate("k1");
        let o = oidc_with(&[key.jwk()]).await;
        let role = |extra: Value| {
            let (o, key) = (&o, &key);
            async move { o.verify(&key.token(&claims(extra))).await.unwrap().role }
        };
        assert_eq!(role(json!({})).await, Role::Member);
        assert_eq!(role(json!({ "roles": ["staff"] })).await, Role::Member);
        assert_eq!(
            role(json!({ "roles": ["staff", "pg-analysts"] })).await,
            Role::Analyst
        );
        assert_eq!(
            role(json!({ "roles": ["pg-analysts", "pg-admins"] })).await,
            Role::Admin
        );
        // names are matched exactly
        assert_eq!(role(json!({ "roles": ["PG-ADMINS"] })).await, Role::Member);
        // a string claim, split on commas and spaces
        assert_eq!(
            role(json!({ "roles": "staff, pg-admins" })).await,
            Role::Admin
        );
        // another claim name is ignored unless configured
        assert_eq!(role(json!({ "groups": ["pg-admins"] })).await, Role::Member);
    }

    #[test]
    fn claim_paths_nested_and_url_style() {
        let c = json!({
            "realm_access": { "roles": ["a", "b"] },
            "resource_access": { "persona-guard": { "roles": ["c"] } },
            "https://example.test/roles": ["d"],
            "scalar": 5,
        });
        assert_eq!(claim_strings(&c, "realm_access.roles"), ["a", "b"]);
        assert_eq!(
            claim_strings(&c, "resource_access.persona-guard.roles"),
            ["c"]
        );
        assert_eq!(claim_strings(&c, "https://example.test/roles"), ["d"]);
        assert!(claim_strings(&c, "scalar").is_empty());
        assert!(claim_strings(&c, "missing.path").is_empty());
    }

    #[test]
    fn subjects_map_to_stable_distinct_uuids() {
        let a = subject_uuid(ISS, "alice");
        assert_eq!(a, subject_uuid(ISS, "alice"));
        assert_ne!(a, subject_uuid(ISS, "bob"));
        assert_ne!(a, subject_uuid("https://other.example", "alice"));
        // a UUID subject is used as is
        let u = Uuid::new_v4();
        assert_eq!(subject_uuid(ISS, &u.to_string()), u);
        assert_eq!(a.get_version_num(), 8);
    }

    #[tokio::test]
    async fn missing_kid_works_only_with_a_single_key() {
        let (k1, k2) = (EcKey::generate("k1"), EcKey::generate("k2"));
        let c = claims(json!({}));
        let no_kid = |k: &EcKey| k.token_with_header(json!({ "alg": "ES256" }), &c);
        let one = oidc_with(&[k1.jwk()]).await;
        assert!(one.verify(&no_kid(&k1)).await.is_ok());
        let two = oidc_with(&[k1.jwk(), k2.jwk()]).await;
        assert!(two.verify(&no_kid(&k1)).await.is_err());
    }
}
