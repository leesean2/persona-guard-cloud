//! Registry facts about the identity domains (sender e-mail domain, claimed company domain).
//!
//! The claimed company domain comes from the contact, so on its own it proves nothing: an attacker
//! can say "our domain is acme-c0rp.com" and write from it, and the sender-domain rules then see a
//! consistent identity. What the attacker cannot choose is what the registry says about that
//! domain. Two rules:
//!
//! * `NET_DOMAIN_UNREGISTERED`: the authoritative registry says the domain does not exist. A
//!   claimed company with no registered domain is invented (or the reporter mistyped it, which is
//!   why an analyst confirms).
//! * `NET_DOMAIN_NEW`: the domain was registered shortly before the first contact. Lures use
//!   freshly registered domains; an established employer's domain is years old. Measured at the
//!   first contact like account age, so a late report or a re-assessment gives the same answer.
//!
//! * `NET_LINK_DOMAIN_NEW`: a link in the report (a meeting page, a repository, an "assessment
//!   portal") points to a domain registered shortly before the first contact. A lure's payload
//!   site is usually days old. On its own it stays below MEDIUM, since honest new sites exist; it
//!   adds to what the link is for (a meeting imitation, an install request, a channel move).
//!   Domains whose age says nothing are never asked about (see [`super::link_domains`]).
//!
//! The lookups happen before evaluation (`domaincheck`), so these rules stay pure. An unknown
//! answer (lookup failed, no RDAP service for the TLD, no registration date published) is never a
//! signal.

use chrono::{DateTime, Utc};
use serde_json::json;

use super::sender::{source_json, source_note};
use super::{
    host_of, identity_domains, link_domains, registrable_domain, DomainStatus, Hit, IdentityRole,
    Rule, RuleConfig, RuleContext,
};

/// Shared hosting: anyone can get `<name>.<platform>`, so the registered domain is the platform's
/// own and years old whoever built the page. Age cannot speak for these links (an attacker's
/// `*.vercel.app` page is caught by the content rules, not by age), so they are not looked up.
pub(super) const SHARED_HOSTING: &[&str] = &[
    "github.io",
    "gitlab.io",
    "vercel.app",
    "netlify.app",
    "pages.dev",
    "workers.dev",
    "web.app",
    "firebaseapp.com",
    "herokuapp.com",
    "onrender.com",
    "fly.dev",
    "replit.app",
    "glitch.me",
    "notion.site",
    "blogspot.com",
    "wordpress.com",
    "wixsite.com",
    "webflow.io",
    "framer.website",
    "amazonaws.com",
    "cloudfront.net",
    "azurewebsites.net",
    "blob.core.windows.net",
    "ngrok.io",
    "ngrok-free.app",
    "trycloudflare.com",
];

pub(super) fn is_shared_hosting(host: &str) -> bool {
    SHARED_HOSTING
        .iter()
        .any(|d| host == *d || host.ends_with(&format!(".{d}")))
}

/// The provenance note, only when the flagged domain is (also) the claimed company domain.
fn company_note(ctx: &RuleContext<'_>, roles: &[IdentityRole]) -> &'static str {
    if roles.contains(&IdentityRole::ClaimedCompany) {
        source_note(ctx)
    } else {
        ""
    }
}

fn roles_json(roles: &[IdentityRole]) -> Vec<&'static str> {
    roles.iter().map(|r| r.as_str()).collect()
}

/// Which clock the age used, as in the account-age rules.
fn age_basis(ctx: &RuleContext<'_>) -> &'static str {
    if ctx.reference_time() == ctx.now {
        "evaluation"
    } else {
        "first_contact"
    }
}

pub struct DomainUnregistered;

impl Rule for DomainUnregistered {
    fn code(&self) -> &'static str {
        "NET_DOMAIN_UNREGISTERED"
    }

    fn evaluate(&self, ctx: &RuleContext<'_>, _cfg: &RuleConfig) -> Option<Hit> {
        let found: Vec<(String, Vec<IdentityRole>)> = identity_domains(ctx.snapshot)
            .into_iter()
            .filter(|(d, _)| {
                ctx.domain_checks
                    .get(d)
                    .is_some_and(|c| c.status == DomainStatus::NotFound)
            })
            .collect();
        let (domain, roles) = found.first()?;
        Some(Hit {
            explanation: format!(
                "{} {domain}은(는) 등록 기관에 존재하지 않는 도메인{}",
                IdentityRole::label(roles),
                company_note(ctx, roles)
            ),
            evidence: json!({
                "domains": found
                    .iter()
                    .map(|(d, r)| json!({ "domain": d, "roles": roles_json(r) }))
                    .collect::<Vec<_>>(),
                "claimed_company_domain_source": source_json(ctx),
            }),
        })
    }
}

pub struct DomainNew;

impl Rule for DomainNew {
    fn code(&self) -> &'static str {
        "NET_DOMAIN_NEW"
    }

    fn evaluate(&self, ctx: &RuleContext<'_>, cfg: &RuleConfig) -> Option<Hit> {
        let limit = cfg.param_i64("max_age_days", 180);
        let reference = ctx.reference_time();
        let found: Vec<(String, Vec<IdentityRole>, DateTime<Utc>, i64)> =
            identity_domains(ctx.snapshot)
                .into_iter()
                .filter_map(|(d, roles)| {
                    let c = ctx.domain_checks.get(&d)?;
                    let registered = c
                        .registered_at
                        .filter(|_| c.status == DomainStatus::Registered)?;
                    // Negative when registered after the first contact: it did not even exist yet.
                    let days = (reference - registered).num_days();
                    (days < limit).then_some((d, roles, registered, days))
                })
                .collect();
        let (domain, roles, _, days) = found.first()?;
        let when = if *days < 0 {
            "최초 접촉 이후에 등록된".to_string()
        } else {
            format!("등록 {days}일 된")
        };
        Some(Hit {
            explanation: format!(
                "{} {domain}은(는) {when} 신규 도메인 (기준 {limit}일 미만){}",
                IdentityRole::label(roles),
                company_note(ctx, roles)
            ),
            evidence: json!({
                "domains": found
                    .iter()
                    .map(|(d, r, at, age)| json!({
                        "domain": d, "roles": roles_json(r),
                        "registered_at": at, "domain_age_days": age,
                    }))
                    .collect::<Vec<_>>(),
                "limit_days": limit,
                "age_basis": age_basis(ctx),
                "claimed_company_domain_source": source_json(ctx),
            }),
        })
    }
}

pub struct LinkDomainNew;

impl Rule for LinkDomainNew {
    fn code(&self) -> &'static str {
        "NET_LINK_DOMAIN_NEW"
    }

    fn evaluate(&self, ctx: &RuleContext<'_>, cfg: &RuleConfig) -> Option<Hit> {
        let limit = cfg.param_i64("max_age_days", 30);
        let reference = ctx.reference_time();
        let found: Vec<(String, DateTime<Utc>, i64)> = link_domains(ctx.urls, ctx.snapshot)
            .into_iter()
            .filter_map(|d| {
                let c = ctx.domain_checks.get(&d)?;
                let registered = c
                    .registered_at
                    .filter(|_| c.status == DomainStatus::Registered)?;
                // Negative when registered after the first contact.
                let days = (reference - registered).num_days();
                (days < limit).then_some((d, registered, days))
            })
            .collect();
        let (domain, _, days) = found.first()?;
        let when = if *days < 0 {
            "최초 접촉 이후에 등록된".to_string()
        } else {
            format!("등록 {days}일 된")
        };
        let more = match found.len() {
            1 => String::new(),
            n => format!(" 외 {}개", n - 1),
        };
        // The hosts as they appeared in the links, so the analyst sees which link it was.
        let hosts_of = |d: &str| -> Vec<String> {
            let mut hosts: Vec<String> = ctx
                .urls
                .iter()
                .filter_map(|u| host_of(u))
                .filter(|h| registrable_domain(h).as_deref() == Some(d))
                .collect();
            hosts.sort();
            hosts.dedup();
            hosts
        };
        Some(Hit {
            explanation: format!(
                "링크 도메인 {domain}{more}은(는) {when} 신규 도메인 (기준 {limit}일 미만)"
            ),
            evidence: json!({
                "domains": found
                    .iter()
                    .map(|(d, at, age)| json!({
                        "domain": d, "hosts": hosts_of(d),
                        "registered_at": at, "domain_age_days": age,
                    }))
                    .collect::<Vec<_>>(),
                "limit_days": limit,
                "age_basis": age_basis(ctx),
            }),
        })
    }
}
