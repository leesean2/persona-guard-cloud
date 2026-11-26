use anyhow::{Context, Result};
use url::Url;

use crate::oidc::OidcConfig;

fn https_url_ok(raw: &str) -> bool {
    Url::parse(raw).is_ok_and(|u| {
        u.scheme() == "https"
            && u.host_str().is_some()
            && u.username().is_empty()
            && u.password().is_none()
    })
}

fn validate_webhook_url(raw: &str) -> Result<String> {
    let trimmed = raw.trim();
    anyhow::ensure!(
        !trimmed.chars().any(char::is_control),
        "ALERT_WEBHOOK_URL contains invalid control characters"
    );
    let u = Url::parse(trimmed).context("ALERT_WEBHOOK_URL must be an http(s) url")?;
    anyhow::ensure!(
        matches!(u.scheme(), "http" | "https") && u.host_str().is_some(),
        "ALERT_WEBHOOK_URL must be an http(s) url"
    );
    Ok(trimmed.to_string())
}

fn parse_retention_days(raw: &str) -> Result<i64> {
    raw.trim()
        .parse::<i64>()
        .ok()
        .filter(|d| (1..=3650).contains(d))
        .context("RETENTION_DAYS must be between 1 and 3650")
}

/// `REPORTS_PER_HOUR` when unset: far above what one person reports, far below a flood.
pub const DEFAULT_REPORTS_PER_HOUR: u32 = 30;

#[derive(Debug, Clone)]
pub struct Config {
    pub database_url: String,
    /// HS256 shared secret; empty = HS256 tokens are not accepted (OIDC only).
    pub jwt_secret: String,
    /// Company SSO over OpenID Connect (RS256/ES256 verified against the IdP's JWKS).
    pub oidc: Option<OidcConfig>,
    pub bind_addr: String,
    pub retention_days: i64,
    pub webhook_url: Option<String>,
    /// Lowest risk level that triggers a webhook alert (`ALERT_MIN_LEVEL`, default HIGH).
    pub alert_min_level: crate::domain::RiskLevel,
    /// How much an alert explains (`ALERT_DETAIL`: minimal | reasons | full, default reasons).
    pub alert_detail: crate::notify::AlertDetail,
    /// Which closed cases announce their verdict (`ALERT_VERDICT`: all | alerted | off, default alerted).
    pub alert_verdict: crate::notify::VerdictAlerts,
    /// Analysts whose votes decide a case (`VERDICT_QUORUM`: odd, 3..=9, default 3).
    pub verdict_quorum: u32,
    /// Reports one user may file per hour (`REPORTS_PER_HOUR`, 0..=10000, default 30; 0 = off).
    pub reports_per_hour: u32,
    /// Evaluation workers started in this process. 0 = only enqueue (workers run elsewhere).
    pub eval_workers: usize,
    /// Create `users` rows from SSO tokens on first request (default on).
    pub auto_provision: bool,
    /// How long a synced user is trusted before the database is consulted again.
    pub user_sync_ttl_secs: u64,
    /// Look up identity domains at their registry over RDAP (default on).
    pub domain_checks: bool,
    /// IANA RDAP bootstrap file (https only).
    pub rdap_bootstrap_url: String,
    /// An internal RDAP relay (`RDAP_RELAY_URL`) for networks without internet access: lookups
    /// go only to this one configured host, which asks the registries (see `domaincheck`).
    pub rdap_relay_url: Option<String>,
}

impl Config {
    pub fn from_env() -> Result<Self> {
        let oidc = oidc_from(|k| std::env::var(k).ok())?;
        // HS256 shared secret: required unless company SSO is configured. When both are set,
        // both kinds of token are accepted (a migration aid; unset JWT_SECRET once SSO works).
        let jwt_secret = match std::env::var("JWT_SECRET") {
            Ok(s) if !s.is_empty() => {
                if s.trim().len() < 32 || s.chars().any(char::is_control) {
                    anyhow::bail!(
                        "JWT_SECRET must be at least 32 non-whitespace characters with no control characters"
                    );
                }
                s
            }
            _ if oidc.is_some() => String::new(),
            _ => anyhow::bail!("JWT_SECRET is required (or configure OIDC_ISSUER)"),
        };
        let webhook_url = match std::env::var("ALERT_WEBHOOK_URL") {
            Ok(u) if !u.trim().is_empty() => Some(validate_webhook_url(&u)?),
            _ => None,
        };
        let alert_min_level = match std::env::var("ALERT_MIN_LEVEL") {
            Ok(v) if !v.trim().is_empty() => {
                crate::domain::RiskLevel::parse(&v.trim().to_ascii_uppercase())
                    .context("ALERT_MIN_LEVEL must be one of LOW, MEDIUM, HIGH, CRITICAL")?
            }
            _ => crate::notify::DEFAULT_ALERT_MIN_LEVEL,
        };
        let alert_detail = match std::env::var("ALERT_DETAIL") {
            Ok(v) if !v.trim().is_empty() => crate::notify::AlertDetail::parse(&v)
                .context("ALERT_DETAIL must be one of minimal, reasons, full")?,
            _ => crate::notify::AlertDetail::default(),
        };
        let alert_verdict = match std::env::var("ALERT_VERDICT") {
            Ok(v) if !v.trim().is_empty() => crate::notify::VerdictAlerts::parse(&v)
                .context("ALERT_VERDICT must be one of all, alerted, off")?,
            _ => crate::notify::VerdictAlerts::default(),
        };
        let verdict_quorum = match std::env::var("VERDICT_QUORUM") {
            Ok(v) if !v.trim().is_empty() => v
                .trim()
                .parse::<u32>()
                .map_err(|_| crate::quorum::validate(0).unwrap_err())
                .and_then(crate::quorum::validate)
                .map_err(anyhow::Error::msg)?,
            _ => crate::quorum::DEFAULT_QUORUM,
        };
        let eval_workers = match std::env::var("EVAL_WORKERS") {
            Ok(v) => v
                .trim()
                .parse::<usize>()
                .ok()
                .filter(|n| *n <= 64)
                .context("EVAL_WORKERS must be an integer between 0 and 64")?,
            Err(_) => 2,
        };
        let auto_provision = match std::env::var("AUTO_PROVISION_USERS") {
            Ok(v) => match v.trim().to_ascii_lowercase().as_str() {
                "true" | "1" | "yes" => true,
                "false" | "0" | "no" => false,
                _ => anyhow::bail!("AUTO_PROVISION_USERS must be true or false"),
            },
            Err(_) => true,
        };
        let user_sync_ttl_secs = match std::env::var("USER_SYNC_TTL_SECS") {
            Ok(v) => v
                .trim()
                .parse::<u64>()
                .ok()
                .filter(|n| (1..=86_400).contains(n))
                .context("USER_SYNC_TTL_SECS must be between 1 and 86400")?,
            Err(_) => 60,
        };
        let domain_checks = match std::env::var("DOMAIN_CHECKS") {
            Ok(v) => match v.trim().to_ascii_lowercase().as_str() {
                "true" | "1" | "yes" => true,
                "false" | "0" | "no" => false,
                _ => anyhow::bail!("DOMAIN_CHECKS must be true or false"),
            },
            Err(_) => true,
        };
        let rdap_bootstrap_url = std::env::var("RDAP_BOOTSTRAP_URL")
            .ok()
            .map(|u| u.trim().to_string())
            .filter(|u| !u.is_empty())
            .unwrap_or_else(|| crate::domaincheck::DEFAULT_BOOTSTRAP_URL.to_string());
        if !https_url_ok(&rdap_bootstrap_url) {
            anyhow::bail!("RDAP_BOOTSTRAP_URL must be an https url without credentials");
        }
        let rdap_relay_url = match std::env::var("RDAP_RELAY_URL") {
            Ok(v) if !v.trim().is_empty() => {
                let v = v.trim().to_string();
                crate::domaincheck::relay_url_ok(&v).context(
                    "RDAP_RELAY_URL must be an http(s) url with a host and no credentials, query or fragment",
                )?;
                Some(v)
            }
            _ => None,
        };
        // Filing is open to every signed-in employee and each report costs an evaluation, registry
        // lookups and rows that live for the retention period, so one account (or a stolen token)
        // must not be able to flood the queue the analysts work from.
        let reports_per_hour = match std::env::var("REPORTS_PER_HOUR") {
            Ok(v) if !v.trim().is_empty() => v
                .trim()
                .parse::<u32>()
                .ok()
                .filter(|n| *n <= 10_000)
                .context("REPORTS_PER_HOUR must be a number between 0 (no limit) and 10000")?,
            _ => DEFAULT_REPORTS_PER_HOUR,
        };
        let retention_days = match std::env::var("RETENTION_DAYS") {
            Ok(v) if !v.trim().is_empty() => parse_retention_days(&v)?,
            _ => 90,
        };
        Ok(Self {
            domain_checks,
            rdap_bootstrap_url,
            rdap_relay_url,
            auto_provision,
            user_sync_ttl_secs,
            eval_workers,
            webhook_url,
            alert_min_level,
            alert_detail,
            alert_verdict,
            verdict_quorum,
            reports_per_hour,
            database_url: std::env::var("DATABASE_URL").context("DATABASE_URL is required")?,
            jwt_secret,
            oidc,
            bind_addr: std::env::var("BIND_ADDR").unwrap_or_else(|_| "0.0.0.0:8080".into()),
            retention_days,
        })
    }
}

/// `OIDC_*` settings. `None` when `OIDC_ISSUER` is not set; any other `OIDC_*` setting without it
/// is an error, so a typo cannot silently leave SSO off.
fn oidc_from(get: impl Fn(&str) -> Option<String>) -> Result<Option<OidcConfig>> {
    let get = |k: &str| {
        get(k)
            .map(|v| v.trim().to_owned())
            .filter(|v| !v.is_empty())
    };
    let list = |k: &str| -> Vec<String> {
        get(k)
            .map(|v| {
                v.split(',')
                    .map(|p| p.trim().to_owned())
                    .filter(|p| !p.is_empty())
                    .collect()
            })
            .unwrap_or_default()
    };
    let Some(issuer) = get("OIDC_ISSUER") else {
        for k in [
            "OIDC_AUDIENCE",
            "OIDC_JWKS_URL",
            "OIDC_ROLE_CLAIM",
            "OIDC_ADMIN_ROLES",
            "OIDC_ANALYST_ROLES",
            "OIDC_LEEWAY_SECS",
            "OIDC_CA_FILE",
        ] {
            if get(k).is_some() {
                anyhow::bail!("{k} is set but OIDC_ISSUER is not");
            }
        }
        return Ok(None);
    };
    if !https_url_ok(&issuer) {
        anyhow::bail!("OIDC_ISSUER must be an https url without credentials");
    }
    let audience = get("OIDC_AUDIENCE").context("OIDC_AUDIENCE is required with OIDC_ISSUER")?;
    let jwks_url = get("OIDC_JWKS_URL");
    if jwks_url.as_deref().is_some_and(|u| !https_url_ok(u)) {
        anyhow::bail!("OIDC_JWKS_URL must be an https url without credentials");
    }
    let leeway_secs = match get("OIDC_LEEWAY_SECS") {
        Some(v) => v
            .parse::<u64>()
            .ok()
            .filter(|n| *n <= 300)
            .context("OIDC_LEEWAY_SECS must be between 0 and 300")?,
        None => 60,
    };
    Ok(Some(OidcConfig {
        issuer,
        audience,
        jwks_url,
        role_claim: get("OIDC_ROLE_CLAIM").unwrap_or_else(|| "roles".into()),
        admin_roles: list("OIDC_ADMIN_ROLES"),
        analyst_roles: list("OIDC_ANALYST_ROLES"),
        leeway_secs,
        ca_file: get("OIDC_CA_FILE").map(Into::into),
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    fn parse(pairs: &[(&str, &str)]) -> Result<Option<OidcConfig>> {
        let m: HashMap<String, String> = pairs
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect();
        oidc_from(|k| m.get(k).cloned())
    }

    #[test]
    fn oidc_is_off_without_an_issuer_and_a_stray_setting_is_an_error() {
        assert!(parse(&[]).unwrap().is_none());
        let err = parse(&[("OIDC_AUDIENCE", "x")]).unwrap_err().to_string();
        assert!(err.contains("OIDC_AUDIENCE"), "{err}");
        assert!(parse(&[("OIDC_ADMIN_ROLES", "a")]).is_err());
    }

    #[test]
    fn oidc_settings_are_parsed_and_validated() {
        let c = parse(&[
            ("OIDC_ISSUER", " https://sso.corp.example/realms/main "),
            ("OIDC_AUDIENCE", "persona-guard"),
            ("OIDC_ROLE_CLAIM", "realm_access.roles"),
            ("OIDC_ADMIN_ROLES", "pg-admins, security-leads ,"),
            ("OIDC_ANALYST_ROLES", "pg-analysts"),
        ])
        .unwrap()
        .unwrap();
        assert_eq!(c.issuer, "https://sso.corp.example/realms/main");
        assert_eq!(c.jwks_url, None);
        assert_eq!(c.role_claim, "realm_access.roles");
        assert_eq!(c.admin_roles, ["pg-admins", "security-leads"]);
        assert_eq!((c.leeway_secs, c.ca_file), (60, None));

        let base = [
            ("OIDC_ISSUER", "https://sso.corp.example"),
            ("OIDC_AUDIENCE", "a"),
        ];
        let with = |extra: (&'static str, &'static str)| {
            let mut v = base.to_vec();
            v.push(extra);
            parse(&v)
        };
        assert!(with(("OIDC_JWKS_URL", "http://sso.corp.example/jwks")).is_err());
        assert!(with(("OIDC_LEEWAY_SECS", "301")).is_err());
        assert!(with(("OIDC_LEEWAY_SECS", "x")).is_err());
        assert!(parse(&[
            ("OIDC_ISSUER", "http://sso.corp.example"),
            ("OIDC_AUDIENCE", "a")
        ])
        .is_err());
        assert!(parse(&[
            ("OIDC_ISSUER", "https://user:pw@sso.corp.example"),
            ("OIDC_AUDIENCE", "a")
        ])
        .is_err());
        assert!(parse(&[("OIDC_ISSUER", "https://"), ("OIDC_AUDIENCE", "a")]).is_err());
        assert!(with(("OIDC_JWKS_URL", "https://user:pw@sso.corp.example/jwks")).is_err());
        assert!(
            parse(&[("OIDC_ISSUER", "https://sso.corp.example")]).is_err(),
            "audience is required"
        );
    }

    #[test]
    fn webhook_and_retention_are_validated() {
        assert_eq!(
            validate_webhook_url(" https://hooks.slack.com/services/a/b ").unwrap(),
            "https://hooks.slack.com/services/a/b"
        );
        assert!(validate_webhook_url("ftp://hooks.slack.com/a").is_err());
        assert!(validate_webhook_url("https://hooks.slack.com/a\nb").is_err());
        assert!(validate_webhook_url("https://").is_err());

        assert_eq!(parse_retention_days(" 90 ").unwrap(), 90);
        for bad in ["0", "-5", "abc", "99999"] {
            assert!(parse_retention_days(bad).is_err(), "{bad}");
        }
    }
}
