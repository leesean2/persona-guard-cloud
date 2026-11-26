//! Sender identity: does the address the contact wrote from belong to the company they claim?
//!
//! Text cannot tell a genuine recruiter from a fake one; the sender's domain often can. Two rules
//! with different strength, so the score reflects how telling each case is:
//!
//! * `META_SENDER_DOMAIN_LOOKALIKE` (strong): the sender domain *imitates* the claimed company's
//!   domain (`acme-c0rp.com`, `acme-corp-careers.net`, `acme-corp.com.evil.example`). An honest
//!   employee has no reason to write from a look-alike.
//! * `META_SENDER_DOMAIN_MISMATCH` (weak): a company is claimed, but the mail comes from a free
//!   mailbox, an unrelated domain, or the same name under another top-level domain. Honest
//!   agency recruiters and companies with several country domains do this too, so it only adds a
//!   little weight.
//!
//! Both need `snapshot.sender_email_domain`. The same registrable domain (`careers.acme-corp.com`
//! vs `acme-corp.com`) is consistent and never reported. Evidence holds domains and the kind of
//! mismatch only, never the address.

use serde_json::json;

use super::ioc::lookalike_params;
use super::lookalike::{classify, display_host, split_registrable, Kind};
use super::{Hit, Rule, RuleConfig, RuleContext};
use crate::domain::DomainSource;

/// Free mailbox providers. Admins can add more with the `free_mail_domains` parameter.
const FREE_MAIL: &[&str] = &[
    "gmail.com",
    "googlemail.com",
    "outlook.com",
    "hotmail.com",
    "live.com",
    "msn.com",
    "yahoo.com",
    "icloud.com",
    "me.com",
    "aol.com",
    "proton.me",
    "protonmail.com",
    "gmx.com",
    "mail.com",
    "yandex.com",
    "yandex.ru",
    "zoho.com",
    "naver.com",
    "daum.net",
    "hanmail.net",
    "kakao.com",
    "nate.com",
    "qq.com",
    "163.com",
    "126.com",
];

/// Hiring platforms that send mail on a recruiter's behalf; never a mismatch. More (an agency's
/// own domain, a regional ATS) go in the rules' `allow_domains`.
const SENDING_PLATFORMS: &[&str] = &[
    "linkedin.com",
    "greenhouse.io",
    "lever.co",
    "workable.com",
    "ashbyhq.com",
];

/// Free mailboxes and hiring platforms: shared by millions of senders, so registry facts about
/// them (age, existence) say nothing about the contact.
pub(super) fn is_shared_mail_domain(domain: &str) -> bool {
    FREE_MAIL
        .iter()
        .chain(SENDING_PLATFORMS.iter())
        .any(|d| under(domain, d))
}

fn under(host: &str, domain: &str) -> bool {
    host == domain || host.ends_with(&format!(".{domain}"))
}

fn same_organisation(sender: &str, company: &str) -> bool {
    match (split_registrable(sender), split_registrable(company)) {
        (Some(a), Some(b)) => a.name == b.name && a.suffix == b.suffix,
        _ => sender == company,
    }
}

fn allowed(sender: &str, cfg: &RuleConfig) -> bool {
    SENDING_PLATFORMS.iter().any(|d| under(sender, d))
        || cfg
            .param_domains("allow_domains")
            .iter()
            .any(|d| under(sender, d))
}

/// Provenance of the claimed company domain for evidence (`VERIFIED` / `CONTACT` / null).
pub(super) fn source_json(ctx: &RuleContext<'_>) -> serde_json::Value {
    json!(ctx
        .snapshot
        .claimed_company_domain_source
        .map(|s| s.as_str()))
}

/// Explanation suffix saying what the company domain is worth as a reference.
pub(super) fn source_note(ctx: &RuleContext<'_>) -> &'static str {
    match ctx.snapshot.claimed_company_domain_source {
        Some(DomainSource::Verified) => " [회사 도메인: 신고자가 공식 사이트에서 확인]",
        Some(DomainSource::Contact) => " [회사 도메인: 상대가 밝힌 값, 미확인]",
        None => "",
    }
}

/// `(sender, claimed company domain)` as display hosts.
fn identity(ctx: &RuleContext<'_>) -> Option<(String, Option<String>)> {
    let sender = display_host(ctx.snapshot.sender_email_domain.as_deref()?);
    let company = ctx
        .snapshot
        .claimed_company_domain
        .as_deref()
        .map(display_host);
    Some((sender, company))
}

pub struct SenderDomainLookalike;

impl Rule for SenderDomainLookalike {
    fn code(&self) -> &'static str {
        "META_SENDER_DOMAIN_LOOKALIKE"
    }

    fn evaluate(&self, ctx: &RuleContext<'_>, cfg: &RuleConfig) -> Option<Hit> {
        let (sender, company) = identity(ctx)?;
        let company = company?;
        if same_organisation(&sender, &company) || allowed(&sender, cfg) {
            return None;
        }
        // Same name under another TLD is common for real companies: the weak rule's case.
        let kind =
            classify(&sender, &company, &lookalike_params(cfg)).filter(|k| *k != Kind::TldSwap)?;
        Some(Hit {
            explanation: format!(
                "발신 이메일 도메인 {sender}이(가) 주장하는 회사 도메인 {company}을(를) 흉내 냄 ({}){}",
                kind.describe(),
                source_note(ctx)
            ),
            evidence: json!({
                "sender_domain": sender,
                "claimed_company_domain": company,
                "claimed_company_domain_source": source_json(ctx),
                "kind": kind.as_str(),
            }),
        })
    }
}

pub struct SenderDomainMismatch;

impl Rule for SenderDomainMismatch {
    fn code(&self) -> &'static str {
        "META_SENDER_DOMAIN_MISMATCH"
    }

    fn evaluate(&self, ctx: &RuleContext<'_>, cfg: &RuleConfig) -> Option<Hit> {
        let (sender, company) = identity(ctx)?;
        let claims_company = company.is_some()
            || ctx
                .snapshot
                .claimed_company
                .as_deref()
                .is_some_and(|c| !c.trim().is_empty());
        if !claims_company || allowed(&sender, cfg) {
            return None;
        }
        if company
            .as_deref()
            .is_some_and(|c| same_organisation(&sender, c))
        {
            return None;
        }
        let free = FREE_MAIL.iter().any(|d| under(&sender, d))
            || cfg
                .param_domains("free_mail_domains")
                .iter()
                .any(|d| under(&sender, d));
        let kind = if free {
            "FREE_MAIL"
        } else {
            let company = company.as_deref()?; // a company name alone says nothing about a domain
            match classify(&sender, company, &lookalike_params(cfg)) {
                Some(Kind::TldSwap) => "TLD_SWAP",
                Some(_) => return None, // a look-alike: the strong rule reports it
                None => "OTHER_DOMAIN",
            }
        };
        let describe = match kind {
            "FREE_MAIL" => "무료 메일 서비스",
            "TLD_SWAP" => "회사 이름은 같고 최상위 도메인만 다름",
            _ => "회사와 무관한 도메인",
        };
        Some(Hit {
            explanation: format!(
                "회사를 주장하지만 발신 이메일 도메인 {sender}은(는) 그 회사 것이 아님 ({describe}){}",
                if company.is_some() { source_note(ctx) } else { "" }
            ),
            evidence: json!({
                "sender_domain": sender,
                "claimed_company_domain": company,
                "claimed_company_domain_source": source_json(ctx),
                "kind": kind,
            }),
        })
    }
}
