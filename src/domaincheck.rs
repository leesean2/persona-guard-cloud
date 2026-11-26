//! Registry lookups (RDAP) for the identity domains of a report.
//!
//! A claimed company domain is only the contact's word. Whether it is registered, and since when,
//! is a fact the contact cannot choose, so it is asked of the authoritative registry:
//!
//! 1. IANA's RDAP bootstrap file maps each TLD to its registry's RDAP service (cached in memory
//!    for a day). TLDs without an RDAP service give `UNKNOWN`, never a guess.
//! 2. `GET <service>/domain/<registered domain>`: 200 means registered (with the registration date
//!    when the registry publishes one), 404 means the domain does not exist, anything else or a
//!    network failure is `UNKNOWN`.
//!
//! Answers are stored in `domain_checks` and reused (registered: 30 days, not found: 1 day,
//! unknown: 1 hour). Rules only read stored answers, so re-assessment and rule simulation are
//! reproducible and never touch the network. A failed lookup never replaces a known answer.
//!
//! Only registered domain names leave the process (to IANA's bootstrap host: nothing; to the
//! registry: the domain). Set `DOMAIN_CHECKS=false` to disable lookups entirely.
//!
//! **Relay mode** (`RDAP_RELAY_URL`), for a deployment whose network has no internet access: every
//! lookup is `GET <relay>/domain/<domain>` to that one configured host, which does the bootstrap,
//! the https-only and public-address checks, and the registry request (see
//! `deploy/rdap-relay.py`). It answers like a registry: 200 with the RDAP domain object,
//! 404 for a domain that does not exist, anything else is undecided. The relay host is trusted
//! because an administrator configured it, so http and an internal address are allowed for it,
//! and only for it: redirects are never followed and nothing from a report can change the host.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use chrono::{DateTime, Utc};
use serde_json::Value;
use sqlx::PgPool;
use tokio::sync::Mutex;
use url::Url;

use uuid::Uuid;

use crate::detection::{host_of, registrable_domain, DomainChecks, DomainStatus};
use crate::domain::extract_urls;
use crate::{db, queue, AppState};

pub const DEFAULT_BOOTSTRAP_URL: &str = "https://data.iana.org/rdap/dns.json";
const BOOTSTRAP_TTL: Duration = Duration::from_secs(24 * 3600);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
/// Whole request; registries usually answer within a second or two.
const TIMEOUT: Duration = Duration::from_secs(10);
/// The bootstrap file is ~70 KB and a domain object a few KB; anything far larger is not RDAP.
const MAX_BODY: usize = 1 << 20;

/// How long a stored answer is reused before the registry is asked again.
pub fn fresh_for(status: DomainStatus) -> chrono::Duration {
    match status {
        DomainStatus::Registered => chrono::Duration::days(30),
        DomainStatus::NotFound => chrono::Duration::days(1),
        DomainStatus::Unknown => chrono::Duration::hours(1),
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Lookup {
    Registered(Option<DateTime<Utc>>),
    NotFound,
    /// Why it could not be decided.
    Unknown(String),
}

impl Lookup {
    pub fn status(&self) -> DomainStatus {
        match self {
            Self::Registered(_) => DomainStatus::Registered,
            Self::NotFound => DomainStatus::NotFound,
            Self::Unknown(_) => DomainStatus::Unknown,
        }
    }
}

/// IANA's DNS bootstrap file: `{"services": [[["com","net"], ["https://rdap.example/"]], ...]}`.
#[derive(Debug, Clone, Default)]
pub struct Bootstrap {
    services: Vec<(Vec<String>, Vec<String>)>,
}

impl Bootstrap {
    pub fn parse(v: &Value) -> Option<Self> {
        let services = v
            .get("services")?
            .as_array()?
            .iter()
            .filter_map(|s| {
                let s = s.as_array()?;
                let tlds = s
                    .first()?
                    .as_array()?
                    .iter()
                    .filter_map(Value::as_str)
                    .map(str::to_ascii_lowercase)
                    .collect();
                let urls = s
                    .get(1)?
                    .as_array()?
                    .iter()
                    .filter_map(Value::as_str)
                    .map(String::from)
                    .collect();
                Some((tlds, urls))
            })
            .collect();
        Some(Self { services })
    }

    /// The RDAP service for `domain`'s TLD; https is preferred and, with `https_only`, required.
    pub fn base_for(&self, domain: &str, https_only: bool) -> Option<&str> {
        let tld = domain.rsplit('.').next()?;
        let (_, urls) = self
            .services
            .iter()
            .find(|(tlds, _)| tlds.iter().any(|t| t == tld))?;
        urls.iter()
            .find(|u| u.starts_with("https://"))
            .or_else(|| {
                urls.iter()
                    .find(|u| !https_only && u.starts_with("http://"))
            })
            .map(String::as_str)
    }
}

/// The registration date in an RDAP domain object (`events[eventAction=registration]`).
pub fn registration_date(v: &Value) -> Option<DateTime<Utc>> {
    v.get("events")?
        .as_array()?
        .iter()
        .find(|e| e.get("eventAction").and_then(Value::as_str) == Some("registration"))?
        .get("eventDate")?
        .as_str()
        .and_then(|s| DateTime::parse_from_rfc3339(s).ok())
        .map(|d| d.with_timezone(&Utc))
}

/// `<base>/domain/<domain>`. `domain` must already be a registered domain in ASCII; anything else
/// is refused so that report input can never shape the request beyond the domain name.
pub fn rdap_url(base: &str, domain: &str) -> Option<Url> {
    let ok = !domain.is_empty()
        && domain.contains('.')
        && domain
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '.' || c == '-');
    if !ok {
        return None;
    }
    let mut base = Url::parse(base).ok()?;
    if !base.path().ends_with('/') {
        let path = format!("{}/", base.path());
        base.set_path(&path);
    }
    base.join(&format!("domain/{domain}")).ok()
}

// ---- where requests may go --------------------------------------------------------------------
//
// RDAP service URLs come from IANA's bootstrap file, not from report input, but this process runs
// inside the organisation's network. A poisoned or spoofed bootstrap entry, a malicious redirect,
// or a registry host whose DNS points at an internal address (rebinding) must not turn a domain
// lookup into a request to an internal service (SSRF), e.g. a cloud metadata endpoint. Two layers,
// both only in the production checker:
//
// * [`url_allowed`] for every service URL and every redirect target: https, a domain name (never
//   an IP literal, never `localhost`), no credentials, default port. The real bootstrap file
//   passes this completely (590 https services; the two http-only ccTLDs stay `UNKNOWN`).
// * [`PublicOnlyResolver`]: names resolving to no public address are refused, so a well-formed
//   domain cannot reach a private, loopback, link-local or otherwise reserved address either.

/// Is `ip` a publicly routable address? Anything private, loopback, link-local (169.254.0.0/16,
/// the cloud metadata range), shared/CGNAT, documentation, benchmarking, multicast or reserved is
/// not. IPv4-mapped and NAT64 IPv6 addresses are judged by the IPv4 address they carry.
pub fn is_public(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_public_v4(v4),
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return is_public_v4(v4);
            }
            let s = v6.segments();
            if s[0] == 0x0064 && s[1] == 0xff9b && s[2..6] == [0; 4] {
                // 64:ff9b::/96 (NAT64) embeds an IPv4 address in the last 32 bits.
                let [a, b] = s[6].to_be_bytes();
                let [c, d] = s[7].to_be_bytes();
                return is_public_v4(Ipv4Addr::new(a, b, c, d));
            }
            // Global unicast (2000::/3) only, which drops ::/96, unique local, link-local,
            // multicast and local-use NAT64 (64:ff9b:1::/48) in one go; then the special-purpose
            // blocks inside it. 6to4 and Teredo carry an IPv4 address this check would not see.
            (s[0] & 0xe000) == 0x2000
                && !(s[0] == 0x2001 && s[1] < 0x0200) // 2001::/23 IETF protocol (Teredo, ORCHID)
                && !(s[0] == 0x2001 && s[1] == 0x0db8) // 2001:db8::/32 documentation
                && s[0] != 0x2002 // 2002::/16 6to4
                && (s[0] & 0xfff0) != 0x3ff0 // 3fff::/20 documentation
        }
    }
}

fn is_public_v4(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    !(ip.is_unspecified()
        || ip.is_loopback()
        || ip.is_private()
        || ip.is_link_local()
        || ip.is_broadcast()
        || ip.is_documentation()
        || ip.is_multicast()
        || o[0] == 0 // 0.0.0.0/8 "this network"
        || (o[0] == 100 && (o[1] & 0xc0) == 64) // 100.64.0.0/10 shared address space (CGNAT)
        || (o[0] == 192 && o[1] == 0 && o[2] == 0) // 192.0.0.0/24 IETF protocol assignments
        || (o[0] == 198 && (o[1] & 0xfe) == 18) // 198.18.0.0/15 benchmarking
        || o[0] >= 240) // 240.0.0.0/4 reserved
}

/// May an RDAP request (or a redirect) go to `url`? `strict` is the production rule; the test
/// checker only requires http(s) so it can talk to a local fake registry.
pub fn url_allowed(url: &Url, strict: bool) -> bool {
    if !strict {
        return matches!(url.scheme(), "http" | "https");
    }
    let host_ok = match url.host() {
        Some(url::Host::Domain(d)) => {
            let d = d.trim_end_matches('.');
            d.contains('.') && d != "localhost" && !d.ends_with(".localhost")
        }
        _ => false, // IP literals never go through the resolver check, so they are refused
    };
    url.scheme() == "https"
        && host_ok
        && url.username().is_empty()
        && url.password().is_none()
        && url.port().is_none() // `url` reports None for the scheme's default port
}

/// Marker the resolver puts in its error, so the stored reason says what happened.
const NON_PUBLIC: &str = "resolves to no public address";

/// System DNS resolution with every non-public address removed (see [`is_public`]).
struct PublicOnlyResolver;

/// The error type `reqwest::dns::Resolving` carries.
type ResolveError = Box<dyn std::error::Error + Send + Sync>;

async fn resolve_public(host: String) -> Result<reqwest::dns::Addrs, ResolveError> {
    let public: Vec<SocketAddr> = tokio::net::lookup_host((host.as_str(), 0))
        .await?
        .filter(|a| is_public(a.ip()))
        .collect();
    if public.is_empty() {
        return Err(format!("{host} {NON_PUBLIC}").into());
    }
    Ok(Box::new(public.into_iter()))
}

impl reqwest::dns::Resolve for PublicOnlyResolver {
    fn resolve(&self, name: reqwest::dns::Name) -> reqwest::dns::Resolving {
        Box::pin(resolve_public(name.as_str().to_owned()))
    }
}

/// A short, stable reason for a failed request (stored in `domain_checks.error`).
fn describe(e: &reqwest::Error) -> String {
    let mut source: Option<&(dyn std::error::Error + 'static)> = Some(e);
    while let Some(s) = source {
        if s.to_string().contains(NON_PUBLIC) {
            return format!("refused: registry host {NON_PUBLIC}");
        }
        source = s.source();
    }
    if e.is_redirect() {
        "refused redirect".to_string()
    } else if e.is_timeout() {
        "timeout".to_string()
    } else if e.is_connect() {
        "connection failed".to_string()
    } else {
        "request failed".to_string()
    }
}

/// Is `url` acceptable as `RDAP_RELAY_URL`? http(s), a host, no credentials, query or fragment.
pub fn relay_url_ok(url: &str) -> Option<()> {
    let u = Url::parse(url).ok()?;
    (matches!(u.scheme(), "http" | "https")
        && u.host().is_some()
        && u.username().is_empty()
        && u.password().is_none()
        && u.query().is_none()
        && u.fragment().is_none())
    .then_some(())
}

pub struct Checker {
    http: reqwest::Client,
    bootstrap_url: String,
    /// Production rules: https only, [`url_allowed`] and [`PublicOnlyResolver`].
    strict: bool,
    bootstrap: Mutex<Option<(Instant, Arc<Bootstrap>)>>,
    /// Relay mode: the configured relay base url, the only host ever contacted.
    relay: Option<String>,
}

impl Checker {
    /// Production checker: https only, public addresses only, short timeout, at most 3
    /// redirects, each one checked like the service URL.
    pub fn new(bootstrap_url: impl Into<String>) -> Self {
        Self::build(bootstrap_url.into(), true)
    }

    /// Allows plain http and local addresses, for tests against a local fake registry.
    pub fn insecure_for_tests(bootstrap_url: impl Into<String>) -> Self {
        Self::build(bootstrap_url.into(), false)
    }

    /// Relay mode (see the module docs): only `relay_url` is contacted, redirects are refused.
    pub fn via_relay(relay_url: impl Into<String>) -> Self {
        let http = reqwest::Client::builder()
            .connect_timeout(CONNECT_TIMEOUT)
            // the relay may retry a slow registry once, so allow it a little more than one try
            .timeout(TIMEOUT * 2 + Duration::from_secs(2))
            .pool_max_idle_per_host(0)
            .redirect(reqwest::redirect::Policy::none())
            .user_agent("persona-guard (RDAP domain check via relay)")
            .build()
            .expect("static reqwest configuration");
        Self {
            http,
            bootstrap_url: String::new(),
            strict: false,
            bootstrap: Mutex::new(None),
            relay: Some(relay_url.into()),
        }
    }

    fn build(bootstrap_url: String, strict: bool) -> Self {
        let redirects = reqwest::redirect::Policy::custom(move |attempt| {
            if attempt.previous().len() >= 3 {
                attempt.error("too many redirects")
            } else if !url_allowed(attempt.url(), strict) {
                attempt.error("redirect target refused")
            } else {
                attempt.follow()
            }
        });
        let mut builder = reqwest::Client::builder()
            .connect_timeout(CONNECT_TIMEOUT)
            .timeout(TIMEOUT)
            // Lookups are rare, and some registries (Verisign among them) drop idle connections
            // without a TLS close_notify, which makes a reused pooled connection fail at once.
            .pool_max_idle_per_host(0)
            .redirect(redirects)
            .https_only(strict)
            .user_agent("persona-guard (RDAP domain check)");
        if strict {
            builder = builder.dns_resolver(Arc::new(PublicOnlyResolver));
        }
        Self {
            http: builder.build().expect("static reqwest configuration"),
            bootstrap_url,
            strict,
            bootstrap: Mutex::new(None),
            relay: None,
        }
    }

    /// [`Self::get_json_once`], retried once after a network failure. A transient failure would
    /// otherwise leave the queued assessment without the registry facts until someone re-assesses.
    async fn get_json(&self, url: &str) -> Result<(u16, Option<Value>), String> {
        match self.get_json_once(url).await {
            Err(first) => {
                tracing::debug!(%url, error = %first, "RDAP request failed, retrying once");
                tokio::time::sleep(Duration::from_millis(300)).await;
                self.get_json_once(url).await
            }
            ok => ok,
        }
    }

    async fn get_json_once(&self, url: &str) -> Result<(u16, Option<Value>), String> {
        let resp = self
            .http
            .get(url)
            .header(
                reqwest::header::ACCEPT,
                "application/rdap+json, application/json",
            )
            .send()
            .await
            .map_err(|e| describe(&e))?;
        let status = resp.status().as_u16();
        if status != 200 {
            return Ok((status, None));
        }
        let body = crate::read_bounded_body(resp, MAX_BODY)
            .await
            .map_err(str::to_string)?;
        let v = serde_json::from_slice(&body).map_err(|_| "invalid json")?;
        Ok((200, Some(v)))
    }

    async fn bootstrap(&self) -> Result<Arc<Bootstrap>, String> {
        let mut cached = self.bootstrap.lock().await;
        if let Some((at, b)) = cached.as_ref() {
            if at.elapsed() < BOOTSTRAP_TTL {
                return Ok(b.clone());
            }
        }
        let b = match self.get_json(&self.bootstrap_url).await? {
            (200, Some(v)) => Bootstrap::parse(&v).ok_or("unexpected bootstrap format")?,
            (code, _) => return Err(format!("bootstrap http {code}")),
        };
        let b = Arc::new(b);
        *cached = Some((Instant::now(), b.clone()));
        Ok(b)
    }

    /// Asks the registry about one registered domain (ASCII, e.g. `acme.co.kr`).
    pub async fn lookup(&self, domain: &str) -> Lookup {
        if let Some(relay) = &self.relay {
            let Some(url) = rdap_url(relay, domain) else {
                return Lookup::Unknown("not a registered domain name".into());
            };
            // No retry here: the relay already retries the registry once.
            return match self.get_json_once(url.as_str()).await {
                Ok((200, Some(v))) => Lookup::Registered(registration_date(&v)),
                Ok((404, _)) => Lookup::NotFound,
                Ok((code, _)) => Lookup::Unknown(format!("relay http {code}")),
                Err(e) => Lookup::Unknown(format!("relay: {e}")),
            };
        }
        let bootstrap = match self.bootstrap().await {
            Ok(b) => b,
            Err(e) => return Lookup::Unknown(e),
        };
        let tld = domain.rsplit('.').next().unwrap_or("");
        let Some(base) = bootstrap.base_for(domain, self.strict) else {
            return Lookup::Unknown(format!("no RDAP service for .{tld}"));
        };
        let Some(url) = rdap_url(base, domain) else {
            return Lookup::Unknown("not a registered domain name".into());
        };
        if !url_allowed(&url, self.strict) {
            tracing::warn!(%url, "refusing RDAP service url from the bootstrap file");
            return Lookup::Unknown(format!("refused RDAP service url for .{tld}"));
        }
        match self.get_json(url.as_str()).await {
            Ok((200, Some(v))) => Lookup::Registered(registration_date(&v)),
            Ok((404, _)) => Lookup::NotFound,
            Ok((code, _)) => Lookup::Unknown(format!("http {code}")),
            Err(e) => Lookup::Unknown(e),
        }
    }
}

/// Stored answers for `domains` (registered domains, ASCII). With a checker, domains without a
/// fresh answer are looked up first; without one, only stored answers are returned.
pub async fn checks_for(
    pool: &PgPool,
    checker: Option<&Checker>,
    domains: &[String],
) -> Result<DomainChecks, sqlx::Error> {
    let stored = db::load_domain_checks(pool, domains).await?;
    let Some(checker) = checker else {
        return Ok(stored);
    };
    let now = Utc::now();
    let mut changed = false;
    for d in domains {
        let previous = stored.get(d);
        if previous.is_some_and(|c| now - c.checked_at < fresh_for(c.status)) {
            continue;
        }
        let kept_previous = previous.is_some_and(|c| c.status != DomainStatus::Unknown);
        store(pool, d, &checker.lookup(d).await, kept_previous).await?;
        changed = true;
    }
    if changed {
        db::load_domain_checks(pool, domains).await
    } else {
        Ok(stored)
    }
}

/// Writes one lookup result. A failed lookup never replaces a known answer
/// (`keep_known`); it is still recorded as the domain's last failure, so outages show up in
/// `/stats/queue` instead of only as answers quietly getting older.
async fn store(
    pool: &PgPool,
    domain: &str,
    result: &Lookup,
    keep_known: bool,
) -> Result<(), sqlx::Error> {
    match result {
        Lookup::Unknown(e) if keep_known => {
            tracing::warn!(%domain, error = %e, "domain lookup failed; keeping the previous answer");
            db::record_domain_check_failure(pool, domain, e).await
        }
        _ => {
            if let Lookup::Unknown(e) = result {
                tracing::info!(%domain, error = %e, "domain lookup undecided");
            }
            let (registered_at, error) = match result {
                Lookup::Registered(at) => (*at, None),
                Lookup::NotFound => (None, None),
                Lookup::Unknown(e) => (None, Some(e.as_str())),
            };
            db::upsert_domain_check(pool, domain, result.status(), registered_at, error).await
        }
    }
}

/// How many undecided domains one sweep asks about at most.
const RECHECK_BATCH: i64 = 50;

/// Asks again about domains whose last answer was `UNKNOWN` (registry down, timeout, ...) and,
/// for each one that is now decided, queues a re-evaluation of every report that names it.
///
/// Without this, a report evaluated during a registry outage would keep an assessment without
/// the registry facts until an analyst happened to re-assess it. Re-evaluations go through the
/// normal queue, so they are durable and alert only if the report newly reaches the alert level.
/// Returns the number of re-evaluations queued.
pub async fn recheck_undecided(pool: &PgPool, checker: &Checker) -> Result<usize, sqlx::Error> {
    let due = fresh_for(DomainStatus::Unknown).num_seconds();
    let domains = db::claim_undecided_domains(pool, due, RECHECK_BATCH).await?;
    let mut queued = 0;
    for d in domains {
        let result = checker.lookup(&d).await;
        store(pool, &d, &result, false).await?;
        if result.status() == DomainStatus::Unknown {
            continue;
        }
        let mut affected: Vec<Uuid> = Vec::new();
        for (report_id, sender, claimed) in db::reports_naming_domain(pool, &d).await? {
            let names_it = [sender, claimed]
                .iter()
                .flatten()
                .any(|x| registrable_domain(x).as_deref() == Some(d.as_str()));
            if names_it {
                affected.push(report_id);
            }
        }
        for (report_id, texts) in db::reports_linking_domain(pool, &d).await? {
            let links_it = texts
                .iter()
                .flat_map(|t| extract_urls(t).into_iter().chain([t.clone()]))
                .filter_map(|u| host_of(&u))
                .any(|h| registrable_domain(&h).as_deref() == Some(d.as_str()));
            if links_it && !affected.contains(&report_id) {
                affected.push(report_id);
            }
        }
        for report_id in affected {
            if queue::enqueue_if_idle(pool, report_id).await? {
                queued += 1;
            }
        }
        tracing::info!(domain = %d, status = result.status().as_str(), "undecided domain is now decided");
    }
    Ok(queued)
}

/// Runs [`recheck_undecided`] every 15 minutes and wakes the evaluation workers when it queued
/// something. Several instances may run it at once: claiming moves `checked_at`, so each domain
/// is asked about by one of them.
pub fn spawn_rechecks(st: AppState) {
    let Some(checker) = st.domain_checker.clone() else {
        return;
    };
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(Duration::from_secs(15 * 60));
        loop {
            tick.tick().await;
            match recheck_undecided(&st.pool, &checker).await {
                Ok(0) => {}
                Ok(n) => {
                    tracing::info!(reports = n, "queued re-evaluations after registry answers");
                    st.queue_wake.notify_one();
                }
                Err(e) => tracing::error!(error = ?e, "undecided domain recheck failed"),
            }
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn bootstrap() -> Bootstrap {
        Bootstrap::parse(&json!({
            "services": [
                [["com", "net"], ["http://rdap.example/com/", "https://rdap.example/com/v1/"]],
                [["kr"], ["https://rdap.kr.example/"]],
                [["onlyhttp"], ["http://plain.example/"]],
            ]
        }))
        .unwrap()
    }

    #[test]
    fn bootstrap_picks_the_tld_service_and_prefers_https() {
        let b = bootstrap();
        assert_eq!(
            b.base_for("acme.com", true),
            Some("https://rdap.example/com/v1/")
        );
        assert_eq!(
            b.base_for("acme.co.kr", true),
            Some("https://rdap.kr.example/")
        );
        assert_eq!(b.base_for("acme.onlyhttp", true), None);
        assert_eq!(
            b.base_for("acme.onlyhttp", false),
            Some("http://plain.example/")
        );
        assert_eq!(b.base_for("acme.xyz", false), None);
    }

    #[test]
    fn registration_date_is_read_from_events() {
        let v = json!({ "objectClassName": "domain", "events": [
            { "eventAction": "last changed", "eventDate": "2024-01-02T00:00:00Z" },
            { "eventAction": "registration", "eventDate": "1997-09-15T04:00:00Z" },
        ]});
        assert_eq!(
            registration_date(&v).map(|d| d.to_rfc3339()),
            Some("1997-09-15T04:00:00+00:00".to_string())
        );
        assert_eq!(registration_date(&json!({ "events": [] })), None);
        assert_eq!(registration_date(&json!({})), None);
    }

    /// Manual check against the real IANA bootstrap and registries:
    /// `cargo test real_registries -- --ignored --nocapture`
    #[tokio::test]
    #[ignore = "needs internet access"]
    async fn real_registries_answer() {
        use chrono::Datelike;
        let c = Checker::new(DEFAULT_BOOTSTRAP_URL);
        for d in ["google.com", "naver.com", "example.org"] {
            let r = c.lookup(d).await;
            println!("{d}: {r:?}");
            assert!(matches!(r, Lookup::Registered(_)), "{d}: {r:?}");
        }
        match c.lookup("google.com").await {
            Lookup::Registered(Some(at)) => assert!(at.year() < 2000, "{at}"),
            other => panic!("google.com: {other:?}"),
        }
        let missing = "persona-guard-unregistered-7f3a9c2e.com";
        let r = c.lookup(missing).await;
        println!("{missing}: {r:?}");
        assert_eq!(r, Lookup::NotFound);
        let kr = c.lookup("naver.co.kr").await;
        println!("naver.co.kr: {kr:?}");
    }

    #[test]
    fn only_publicly_routable_addresses_count_as_public() {
        let refused = [
            "0.0.0.0",
            "0.1.2.3",
            "10.0.0.1",
            "127.0.0.1",
            "100.64.0.1",
            "100.127.255.254",
            "169.254.169.254", // cloud metadata
            "172.16.0.1",
            "172.31.255.255",
            "192.0.0.8",
            "192.0.2.1",
            "192.168.1.1",
            "198.18.0.1",
            "198.19.255.255",
            "198.51.100.7",
            "203.0.113.9",
            "224.0.0.1",
            "240.0.0.1",
            "255.255.255.255",
            "::",
            "::1",
            "fe80::1",
            "fc00::1",
            "fd12:3456::1",
            "ff02::1",
            "2001:db8::1",
            "::ffff:10.0.0.1",
            "::ffff:169.254.169.254",
            "::127.0.0.1",
            "64:ff9b::a00:1",      // NAT64 wrapping 10.0.0.1
            "64:ff9b:1::a00:1",    // local-use NAT64
            "2002:a9fe:a9fe::1",   // 6to4 wrapping 169.254.169.254
            "2001:0:a9fe:a9fe::1", // Teredo
            "fec0::1",
            "100::1",
        ];
        for ip in refused {
            assert!(!is_public(ip.parse().unwrap()), "{ip} must be refused");
        }
        let allowed = [
            "8.8.8.8",
            "1.1.1.1",
            "172.32.0.1",
            "100.128.0.1",
            "192.0.1.1",
            "198.20.0.1",
            "104.18.24.232",
            "2001:4860:4860::8888",
            "2606:4700::6810:18e8",
            "::ffff:8.8.8.8",
            "64:ff9b::808:808", // NAT64 wrapping 8.8.8.8
        ];
        for ip in allowed {
            assert!(is_public(ip.parse().unwrap()), "{ip} must be allowed");
        }
    }

    #[test]
    fn service_and_redirect_urls_must_be_plain_https_domains() {
        let ok = |u: &str| url_allowed(&Url::parse(u).unwrap(), true);
        assert!(ok("https://rdap.verisign.com/com/v1/"));
        assert!(ok("https://rdap.example:443/")); // default port is fine
        for bad in [
            "http://rdap.example/",
            "https://10.0.0.1/",
            "https://169.254.169.254/latest/meta-data/",
            "https://[::1]/",
            "https://localhost/",
            "https://rdap.localhost/",
            "https://intranet/",
            "https://user:pw@rdap.example/",
            "https://rdap.example:8443/",
            "ftp://rdap.example/",
        ] {
            assert!(!ok(bad), "{bad} must be refused");
        }
        // the test checker is lenient on purpose (local fake registry over http)
        assert!(url_allowed(
            &Url::parse("http://127.0.0.1:9/x").unwrap(),
            false
        ));
    }

    #[tokio::test]
    async fn the_production_checker_never_connects_to_a_local_address() {
        // `localhost` resolves locally, so this needs no network: the resolver must refuse it,
        // whatever port or path, before any connection is attempted.
        assert!(resolve_public("localhost".into())
            .await
            .err()
            .is_some_and(|e| e.to_string().contains(NON_PUBLIC)));

        let checker = Checker::new("https://localhost/rdap/dns.json");
        match checker.lookup("acme.com").await {
            Lookup::Unknown(reason) => {
                assert!(reason.contains("refused"), "unexpected reason: {reason}")
            }
            other => panic!("must not decide anything from a local address: {other:?}"),
        }
    }

    #[tokio::test]
    async fn relay_mode_asks_only_the_relay_and_maps_its_answers() {
        use axum::{extract::Path, http::StatusCode, response::IntoResponse, routing::get, Json};

        let app = axum::Router::new().route(
            "/rdap/domain/{domain}",
            get(|Path(d): Path<String>| async move {
                match d.as_str() {
                    "old.com" => Json(json!({ "objectClassName": "domain",
                        "events": [{ "eventAction": "registration",
                                     "eventDate": "2000-01-02T00:00:00Z" }] }))
                    .into_response(),
                    "gone.com" => StatusCode::NOT_FOUND.into_response(),
                    // a relay must never be able to send the app elsewhere
                    "moved.com" => {
                        (StatusCode::FOUND, [("location", "/rdap/domain/old.com")]).into_response()
                    }
                    _ => StatusCode::BAD_GATEWAY.into_response(),
                }
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}/rdap", listener.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });

        let c = Checker::via_relay(base);
        let at = DateTime::parse_from_rfc3339("2000-01-02T00:00:00Z").unwrap();
        assert_eq!(
            c.lookup("old.com").await,
            Lookup::Registered(Some(at.with_timezone(&Utc)))
        );
        assert_eq!(c.lookup("gone.com").await, Lookup::NotFound);
        assert_eq!(
            c.lookup("down.com").await,
            Lookup::Unknown("relay http 502".into())
        );
        assert_eq!(
            c.lookup("moved.com").await,
            Lookup::Unknown("relay http 302".into())
        );
        // report input never shapes the request beyond a domain name
        assert!(matches!(c.lookup("../admin").await, Lookup::Unknown(_)));
    }

    #[test]
    fn relay_url_must_be_a_plain_http_url() {
        for ok in ["http://rdap-relay:8080", "https://relay.internal/rdap/"] {
            assert!(relay_url_ok(ok).is_some(), "{ok}");
        }
        for bad in [
            "rdap-relay:8080",
            "ftp://relay/",
            "http://user:pw@relay/",
            "http://relay/?x=1",
            "http://relay/#f",
        ] {
            assert!(relay_url_ok(bad).is_none(), "{bad}");
        }
    }

    #[test]
    fn request_url_contains_nothing_but_the_domain() {
        let u = rdap_url("https://rdap.example/com/v1", "acme.com").unwrap();
        assert_eq!(u.as_str(), "https://rdap.example/com/v1/domain/acme.com");
        let u = rdap_url("https://rdap.example/com/v1/", "xn--cme-8cd.com").unwrap();
        assert_eq!(
            u.as_str(),
            "https://rdap.example/com/v1/domain/xn--cme-8cd.com"
        );
        for bad in [
            "",
            "acme",
            "../admin.com",
            "acme.com/x",
            "acme.com?q=1",
            "a b.com",
            "ACME.com",
        ] {
            assert!(rdap_url("https://rdap.example/", bad).is_none(), "{bad}");
        }
    }

    #[tokio::test]
    async fn oversized_registry_response_is_rejected_without_buffering_all_of_it() {
        use axum::{body::Body, routing::get};

        let big = "x".repeat(MAX_BODY + 4096);
        let app = axum::Router::new().route(
            "/dns.json",
            get(move || {
                let big = big.clone();
                async move { Body::from(big) }
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/dns.json", listener.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });

        let c = Checker::insecure_for_tests(url);
        assert_eq!(
            c.lookup("example.com").await,
            Lookup::Unknown("response too large".into())
        );
    }
}
