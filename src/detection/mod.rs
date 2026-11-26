//! Rule-based detection engine.
//!
//! Every rule is a small struct implementing [`Rule`]. Weights, thresholds and activation come
//! from [`RuleConfig`] (loaded from the `detection_rules` table), so analysts can tune behaviour
//! without redeploying. [`RULE_SPECS`] is the single source of truth for defaults and is also
//! used to seed the database.

mod brand;
mod content;
mod image;
mod ioc;
mod lookalike;
pub mod meeting;
mod metadata;
mod normalize;
mod registration;
mod request;
mod sender;
pub mod sequence;

use std::collections::{HashMap, HashSet};

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use url::Url;

use crate::domain::{RequestType, RiskLevel, SnapshotInput};
use crate::scoring::{self, Signal};

/// Everything a rule may look at. Rules are pure functions of this context.
pub struct RuleContext<'a> {
    pub now: DateTime<Utc>,
    /// When the reporter says the account first contacted them, if known.
    pub contact_at: Option<DateTime<Utc>>,
    /// Normalised handle of the reported account.
    pub handle: &'a str,
    pub snapshot: &'a SnapshotInput,
    pub request_types: &'a [RequestType],
    pub attachments_received: bool,
    pub urls: &'a [String],
    pub iocs: &'a IocSet,
    /// The same profile-image hash was already seen on a *different* reported account.
    pub image_hash_seen_elsewhere: bool,
    /// Stored conversation, oldest first. Empty for a fresh report or after retention purged it.
    pub messages: &'a [ContextMessage],
    /// How many *other* reported accounts sent a near-identical inbound message template.
    pub template_reuse_accounts: u32,
    /// Registry facts about the identity and link domains (see [`lookup_domains`]), keyed by
    /// [`registrable_domain`]. Looked up before evaluation; empty when lookups are disabled.
    pub domain_checks: &'a DomainChecks,
}

/// What the domain registry says about a registered domain.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DomainStatus {
    Registered,
    /// The authoritative registry answered that the domain does not exist.
    NotFound,
    /// No answer that decides it (lookup failed, TLD without RDAP service, ...). Never a signal.
    Unknown,
}

impl DomainStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Registered => "REGISTERED",
            Self::NotFound => "NOT_FOUND",
            Self::Unknown => "UNKNOWN",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "REGISTERED" => Some(Self::Registered),
            "NOT_FOUND" => Some(Self::NotFound),
            "UNKNOWN" => Some(Self::Unknown),
            _ => None,
        }
    }
}

#[derive(Debug, Clone)]
pub struct DomainCheck {
    pub status: DomainStatus,
    /// Registration date from the registry, when it publishes one.
    pub registered_at: Option<DateTime<Utc>>,
    pub checked_at: DateTime<Utc>,
}

pub type DomainChecks = HashMap<String, DomainCheck>;

/// True when `host` (lowercased, with or without `[...]` IPv6 brackets) is an IP literal.
pub(crate) fn is_ip_host(host: &str) -> bool {
    let bare = host
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(host);
    bare.parse::<std::net::IpAddr>().is_ok()
}

/// The domain a registry knows about, in ASCII (`careers.acme.co.kr` → `acme.co.kr`,
/// `аcme.com` → `xn--cme-8cd.com`). `None` for IP addresses and single labels.
pub fn registrable_domain(domain: &str) -> Option<String> {
    let host = host_of(domain)?;
    if is_ip_host(&host) {
        return None;
    }
    let r = lookalike::split_registrable(&host)?;
    Some(format!("{}.{}", r.name, r.suffix))
}

/// Which identity claim a domain came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum IdentityRole {
    SenderEmail,
    ClaimedCompany,
}

impl IdentityRole {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::SenderEmail => "SENDER_EMAIL",
            Self::ClaimedCompany => "CLAIMED_COMPANY",
        }
    }

    fn label(roles: &[IdentityRole]) -> &'static str {
        match roles {
            [Self::SenderEmail] => "발신 이메일 도메인",
            [Self::ClaimedCompany] => "주장하는 회사 도메인",
            _ => "발신·회사 도메인",
        }
    }
}

/// Registered domains of the reported identity worth a registry lookup, with where each came
/// from. Hiring platforms and free mailboxes are skipped: their age says nothing about the contact.
pub fn identity_domains(s: &SnapshotInput) -> Vec<(String, Vec<IdentityRole>)> {
    let mut out: Vec<(String, Vec<IdentityRole>)> = Vec::new();
    let claims = [
        (s.sender_email_domain.as_deref(), IdentityRole::SenderEmail),
        (
            s.claimed_company_domain.as_deref(),
            IdentityRole::ClaimedCompany,
        ),
    ];
    for (domain, role) in claims {
        let Some(d) = domain.and_then(registrable_domain) else {
            continue;
        };
        if sender::is_shared_mail_domain(&d) {
            continue;
        }
        match out.iter_mut().find(|(x, _)| *x == d) {
            Some((_, roles)) => roles.push(role),
            None => out.push((d, vec![role])),
        }
    }
    out
}

/// At most this many link domains are asked about per report: a message pasted with dozens of
/// links must not turn one report into dozens of registry requests.
pub const MAX_LINK_DOMAINS: usize = 10;

/// Registered domains of the report's links worth a registry lookup, in first-seen order.
///
/// Skipped, because their age says nothing about the contact: the identity domains (asked about
/// already, and scored by `NET_DOMAIN_NEW`), well-known and trusted hiring/meeting platforms, URL
/// shorteners (the link leads elsewhere), and shared hosting where anyone gets a subdomain of an
/// old domain (`*.github.io`, `*.vercel.app`, ...; see [`registration::SHARED_HOSTING`]).
pub fn link_domains(urls: &[String], snapshot: &SnapshotInput) -> Vec<String> {
    let identity: Vec<String> = identity_domains(snapshot)
        .into_iter()
        .map(|(d, _)| d)
        .collect();
    let mut out: Vec<String> = Vec::new();
    for host in urls.iter().filter_map(|u| host_of(u)) {
        if ioc::is_allowed(&lookalike::display_host(&host), &[])
            || sequence::is_shortener_host(&host)
            || registration::is_shared_hosting(&host)
        {
            continue;
        }
        let Some(d) = registrable_domain(&host) else {
            continue; // IP address or not a domain
        };
        if identity.contains(&d) || out.contains(&d) {
            continue;
        }
        out.push(d);
        if out.len() == MAX_LINK_DOMAINS {
            break;
        }
    }
    out
}

/// Every domain a report needs registry answers for: the identity domains, then the link domains.
pub fn lookup_domains(snapshot: &SnapshotInput, urls: &[String]) -> Vec<String> {
    let mut out: Vec<String> = identity_domains(snapshot)
        .into_iter()
        .map(|(d, _)| d)
        .collect();
    out.extend(link_domains(urls, snapshot));
    out
}

impl RuleContext<'_> {
    /// The moment account age should be measured at: the first contact, because a fake account is
    /// usually created shortly *before* it approaches someone, not shortly before it is reported.
    /// Measuring at evaluation time would make the verdict drift as the report ages (a 5-day-old
    /// account reported four months later would look 125 days old) and make re-assessment
    /// non-reproducible. A contact time in the future is ignored.
    pub fn reference_time(&self) -> DateTime<Utc> {
        self.contact_at
            .filter(|c| *c <= self.now)
            .unwrap_or(self.now)
    }

    /// Every domain the domain rules should look at, in [`host_of`] form (lower-case, punycode):
    /// the hosts of all links, plus the domain the contact sent e-mail from. A look-alike or
    /// threat-intel domain is just as telling in a sender address as in a link.
    pub fn hosts(&self) -> Vec<(String, HostSource)> {
        let mut hosts: Vec<(String, HostSource)> = self
            .urls
            .iter()
            .filter_map(|u| host_of(u))
            .map(|h| (h, HostSource::Link))
            .collect();
        if let Some(d) = self
            .snapshot
            .sender_email_domain
            .as_deref()
            .and_then(host_of)
        {
            hosts.push((d, HostSource::SenderEmail));
        }
        hosts.sort();
        hosts.dedup();
        hosts
    }
}

/// Where a domain inspected by a domain rule came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum HostSource {
    Link,
    SenderEmail,
}

impl HostSource {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Link => "LINK",
            Self::SenderEmail => "SENDER_EMAIL",
        }
    }

    /// "링크 도메인" / "발신 이메일 도메인" / both, for explanations.
    pub fn label(sources: impl IntoIterator<Item = HostSource>) -> &'static str {
        let mut s: Vec<HostSource> = sources.into_iter().collect();
        s.sort();
        s.dedup();
        match s.as_slice() {
            [Self::SenderEmail] => "발신 이메일 도메인",
            [Self::Link, Self::SenderEmail] => "링크·발신 이메일 도메인",
            _ => "링크 도메인",
        }
    }
}

/// The part of a stored message that rules may inspect.
#[derive(Debug, Clone)]
pub struct ContextMessage {
    pub inbound: bool,
    pub body: String,
}

#[derive(Debug, Default, Clone)]
pub struct IocSet {
    pub domains: HashSet<String>,
    pub handles: HashSet<String>,
}

impl IocSet {
    /// Returns the matching IOC domain if `host` equals it or is a subdomain of it.
    pub fn match_domain(&self, host: &str) -> Option<String> {
        self.domains
            .iter()
            .find(|d| host == d.as_str() || host.ends_with(&format!(".{d}")))
            .cloned()
    }
}

/// Lower-cased host of a url; tolerates a missing scheme.
///
/// The root-label dot is dropped: `evil.example.` and `evil.example%2e` reach the same server as
/// `evil.example`, so keeping the dot would let a trailing `.` slip past every host comparison.
pub fn host_of(raw: &str) -> Option<String> {
    let parsed = Url::parse(raw)
        .ok()
        .filter(|u| u.host_str().is_some())
        .or_else(|| Url::parse(&format!("https://{raw}")).ok())?;
    parsed
        .host_str()
        .map(|h| h.trim_end_matches('.').to_lowercase())
        .filter(|h| !h.is_empty())
}

/// Rule parameters that hold a list of domains. They are validated on write so that a typo
/// (`acmecom`) is rejected instead of silently protecting or allowing nothing.
const DOMAIN_LIST_PARAMS: &[&str] = &[
    "protected_domains",
    "allow_domains",
    "trusted_domains",
    "free_mail_domains",
];
const MAX_DOMAIN_LIST: usize = 200;
const MAX_PARAMS_BYTES: usize = 32_768;

/// A domain as written by an admin (`Acme.com`, `https://acme.com/`, `acme.com.`) in the form
/// rules compare against: lower-case host, punycode decoded, no root dot (and never an IP literal).
pub fn normalize_domain(raw: &str) -> Option<String> {
    let raw = raw.trim();
    if raw.is_empty()
        || raw.len() > 1024
        || raw.chars().any(|c| c.is_whitespace() || c.is_control())
    {
        return None;
    }
    let raw_host = host_of(raw)?;
    if is_ip_host(&raw_host) {
        return None;
    }
    let host = lookalike::display_host(&raw_host);
    (host.len() <= 253 && host.contains('.') && !host.starts_with('.')).then_some(host)
}

/// Checks the domain-list parameters and serialized size of any rule. Used by `PUT /rules/:code`
/// and `POST /rules/simulate`; other parameters are not inspected structurally.
pub fn validate_params(params: &Value) -> Result<(), String> {
    if serde_json::to_string(params).map_or(usize::MAX, |s| s.len()) > MAX_PARAMS_BYTES {
        return Err(format!("params exceeds {MAX_PARAMS_BYTES} bytes"));
    }
    for key in DOMAIN_LIST_PARAMS {
        let Some(v) = params.get(*key) else { continue };
        let list = v
            .as_array()
            .ok_or_else(|| format!("{key} must be an array of domains"))?;
        if list.len() > MAX_DOMAIN_LIST {
            return Err(format!("{key} may hold at most {MAX_DOMAIN_LIST} domains"));
        }
        for item in list {
            let s = item
                .as_str()
                .ok_or_else(|| format!("{key} must contain strings only"))?;
            if normalize_domain(s).is_none() {
                return Err(format!("{key}: '{s}' is not a domain"));
            }
        }
    }
    Ok(())
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RuleConfig {
    pub weight: f64,
    pub is_critical: bool,
    pub params: Value,
    pub is_active: bool,
}

impl RuleConfig {
    pub fn param_i64(&self, key: &str, default: i64) -> i64 {
        self.params
            .get(key)
            .and_then(Value::as_i64)
            .unwrap_or(default)
    }

    /// A domain-list parameter, normalised with [`normalize_domain`]; invalid entries are skipped
    /// (they cannot be stored through the API, see [`validate_params`]).
    pub fn param_domains(&self, key: &str) -> Vec<String> {
        let mut v: Vec<String> = self
            .param_strings(key)
            .iter()
            .filter_map(|s| normalize_domain(s))
            .collect();
        v.sort();
        v.dedup();
        v
    }

    /// A JSON array of strings, trimmed and lower-cased; empty when missing or the wrong type.
    pub fn param_strings(&self, key: &str) -> Vec<String> {
        self.params
            .get(key)
            .and_then(Value::as_array)
            .map(|a| {
                a.iter()
                    .filter_map(Value::as_str)
                    .map(|s| s.trim().to_lowercase())
                    .filter(|s| !s.is_empty())
                    .collect()
            })
            .unwrap_or_default()
    }
}

pub struct Hit {
    pub explanation: String,
    pub evidence: Value,
}

pub trait Rule: Send + Sync {
    fn code(&self) -> &'static str;
    fn evaluate(&self, ctx: &RuleContext<'_>, cfg: &RuleConfig) -> Option<Hit>;
}

pub struct RuleSpec {
    pub code: &'static str,
    pub category: &'static str,
    pub description: &'static str,
    pub explanation_template: &'static str,
    pub weight: f64,
    pub is_critical: bool,
    pub params_json: &'static str,
}

impl RuleSpec {
    pub fn default_config(&self) -> RuleConfig {
        RuleConfig {
            weight: self.weight,
            is_critical: self.is_critical,
            params: serde_json::from_str(self.params_json).unwrap_or(Value::Null),
            is_active: true,
        }
    }
}

pub const RULE_SPECS: &[RuleSpec] = &[
    RuleSpec {
        code: "META_NEW_ACCOUNT",
        category: "METADATA",
        description: "Account was created recently",
        explanation_template: "계정 생성 후 {days}일 경과 (기준 {limit}일 미만)",
        weight: 15.0,
        is_critical: false,
        params_json: r#"{"days":90}"#,
    },
    RuleSpec {
        code: "META_CLAIM_MISMATCH",
        category: "METADATA",
        description: "Brand-new account claiming a senior role",
        explanation_template: "생성 {days}일 된 계정이 고위 직함('{title}')을 주장",
        weight: 20.0,
        is_critical: false,
        params_json: r#"{"days":180}"#,
    },
    RuleSpec {
        code: "META_SENDER_DOMAIN_LOOKALIKE",
        category: "METADATA",
        description: "Sender e-mail domain imitates the domain of the company the contact claims",
        explanation_template:
            "발신 이메일 도메인 {sender}이(가) 주장하는 회사 도메인 {company}을(를) 흉내 냄 ({kind})",
        weight: 35.0,
        is_critical: false,
        params_json: r#"{"max_distance":1,"min_len":6,"allow_domains":[]}"#,
    },
    RuleSpec {
        code: "META_SENDER_DOMAIN_MISMATCH",
        category: "METADATA",
        description: "Claims a company but writes from a free mailbox or an unrelated domain",
        explanation_template: "회사를 주장하지만 발신 이메일 도메인 {sender}은(는) 그 회사 것이 아님 ({kind})",
        weight: 15.0,
        is_critical: false,
        params_json: r#"{"allow_domains":[],"free_mail_domains":[]}"#,
    },
    RuleSpec {
        code: "META_LOW_ACTIVITY_HIGH_CLAIM",
        category: "METADATA",
        description: "Very little public activity despite professional claims",
        explanation_template: "게시물 {posts}개·팔로워 {followers}명뿐인데 경력 정보를 내세움",
        weight: 10.0,
        is_critical: false,
        params_json: r#"{"max_posts":3,"max_followers":100}"#,
    },
    RuleSpec {
        code: "META_FOLLOW_IMBALANCE",
        category: "METADATA",
        description: "Follows a very large number of accounts but has almost no followers",
        explanation_template:
            "{following}명을 팔로우하지만 팔로워는 {followers}명뿐 (대량 팔로우 패턴)",
        weight: 10.0,
        is_critical: false,
        params_json: r#"{"min_following":500,"ratio":10,"max_age_days":730}"#,
    },
    RuleSpec {
        code: "REQ_FILE_INSTALL",
        category: "REQUEST",
        description: "Asked to install or run a file, or sent an attachment",
        explanation_template: "설치/실행 파일 요청 또는 첨부 파일 수신",
        weight: 25.0,
        is_critical: false,
        params_json: "{}",
    },
    RuleSpec {
        code: "REQ_CODING_TEST_EXTERNAL",
        category: "REQUEST",
        description: "Asked to clone and run external code as a 'coding test'",
        explanation_template: "외부 저장소를 받아 실행하는 코딩 테스트 요청 포함",
        weight: 25.0,
        is_critical: false,
        params_json: "{}",
    },
    RuleSpec {
        code: "REQ_CHANNEL_MOVE",
        category: "REQUEST",
        description: "Pushed the conversation to an unofficial channel",
        explanation_template: "비공식 메신저로 대화 이동을 유도",
        weight: 10.0,
        is_critical: false,
        params_json: "{}",
    },
    RuleSpec {
        code: "REQ_VIDEO_AVOID",
        category: "REQUEST",
        description: "Repeatedly avoids live video calls",
        explanation_template: "영상 통화를 반복적으로 회피",
        weight: 15.0,
        is_critical: false,
        params_json: "{}",
    },
    RuleSpec {
        code: "REQ_REMOTE_CONTROL",
        category: "REQUEST",
        description: "Asked to allow remote control or install a remote-access tool",
        explanation_template: "원격 제어 허용 또는 원격 접속 도구 설치를 요청",
        // Same as REQ_FILE_INSTALL: handing over the keyboard is as bad as running their code.
        weight: 25.0,
        is_critical: false,
        params_json: "{}",
    },
    RuleSpec {
        code: "REQ_ACTION_DURING_CALL",
        category: "REQUEST",
        description: "Install / remote control / link requested on a video call, where the face proves nothing",
        explanation_template: "화상 통화 중(또는 직후)에 기기 조작을 요구: {requests}",
        weight: 15.0,
        is_critical: false,
        params_json: "{}",
    },
    RuleSpec {
        code: "REQ_UNSCHEDULED_CALL",
        category: "REQUEST",
        description: "Pushed into a call without notice or with urgency",
        explanation_template: "예고 없이 또는 급하게 통화를 요구",
        weight: 10.0,
        is_critical: false,
        params_json: "{}",
    },
    RuleSpec {
        code: "IOC_DOMAIN_MATCH",
        category: "IOC",
        description: "A link or the sender e-mail domain is on the threat-intelligence list",
        explanation_template: "{source} {domains}이(가) 위협 지표와 일치",
        weight: 100.0,
        is_critical: true,
        params_json: "{}",
    },
    RuleSpec {
        code: "IOC_DOMAIN_LOOKALIKE",
        category: "IOC",
        description: "A link or sender domain imitates a domain on the threat-intelligence list",
        explanation_template: "{source} {host}이(가) 위협 지표 {ioc}와 유사 ({kind})",
        weight: 35.0,
        is_critical: false,
        params_json: r#"{"max_distance":1,"min_len":6,"allow_domains":[]}"#,
    },
    RuleSpec {
        code: "NET_BRAND_LOOKALIKE",
        category: "NETWORK",
        description: "A link or sender domain imitates one of the organisation's protected domains",
        explanation_template: "{source} {host}이(가) 보호 대상 도메인 {protected}을(를) 사칭 ({kind})",
        weight: 35.0,
        is_critical: false,
        params_json: r#"{"protected_domains":[],"max_distance":1,"min_len":6,"allow_domains":[]}"#,
    },
    RuleSpec {
        code: "NET_MEETING_LOOKALIKE",
        category: "NETWORK",
        description: "Link or sender domain imitates a video-meeting or scheduling platform (Zoom, Teams, Meet, ...)",
        explanation_template: "{source} {host}이(가) 회의 플랫폼 {platform}을(를) 사칭 ({kind})",
        // Same weight as the other imitation rules (NET_BRAND_LOOKALIKE, IOC_DOMAIN_LOOKALIKE).
        weight: 35.0,
        is_critical: false,
        params_json: r#"{"allow_domains":[]}"#,
    },
    RuleSpec {
        code: "NET_DOMAIN_UNREGISTERED",
        category: "NETWORK",
        description: "The sender or claimed company domain does not exist at its registry",
        explanation_template: "{role} {domain}은(는) 등록 기관에 존재하지 않는 도메인",
        weight: 30.0,
        is_critical: false,
        params_json: "{}",
    },
    RuleSpec {
        code: "NET_DOMAIN_NEW",
        category: "NETWORK",
        description: "The sender or claimed company domain was registered shortly before first contact",
        explanation_template: "{role} {domain}은(는) 등록 {days}일 된 신규 도메인 (기준 {limit}일 미만)",
        weight: 30.0,
        is_critical: false,
        params_json: r#"{"max_age_days":180}"#,
    },
    RuleSpec {
        code: "NET_LINK_DOMAIN_NEW",
        category: "NETWORK",
        description: "A link in the report points to a domain registered shortly before first contact",
        explanation_template: "링크 도메인 {domain}은(는) 등록 {days}일 된 신규 도메인 (기준 {limit}일 미만)",
        // Below MEDIUM on its own: genuine new sites exist (a startup, an event page). Together
        // with what the link is for (a meeting imitation, an install request) it adds up.
        weight: 20.0,
        is_critical: false,
        params_json: r#"{"max_age_days":30}"#,
    },
    RuleSpec {
        code: "IOC_HANDLE_MATCH",
        category: "IOC",
        description: "The account handle is on the threat-intelligence list",
        explanation_template: "계정 핸들 '{handle}'이(가) 위협 지표와 일치",
        weight: 100.0,
        is_critical: true,
        params_json: "{}",
    },
    RuleSpec {
        code: "IMG_HASH_REUSE",
        category: "IMAGE",
        description: "Same profile picture seen on another reported account",
        explanation_template: "동일한 프로필 이미지가 다른 신고 계정에서도 발견됨",
        weight: 20.0,
        is_critical: false,
        params_json: "{}",
    },
    RuleSpec {
        code: "TEXT_TEMPLATE_REUSE",
        category: "CONTENT",
        description: "Near-identical message template received via other reported accounts",
        explanation_template: "동일한 메시지 템플릿이 다른 신고 계정 {n}곳에서도 발견됨",
        weight: 20.0,
        is_critical: false,
        params_json: r#"{"max_distance":8}"#,
    },
    RuleSpec {
        code: "SEQ_GROOMING_TO_PAYLOAD",
        category: "BEHAVIOR",
        description: "Conversation moves to another channel, then asks to run/download something (rapport optional)",
        explanation_template: "대화 흐름이 단계 순서와 일치: {stages}",
        weight: 20.0,
        is_critical: false,
        params_json: r#"{"min_stages":2,"trusted_domains":[]}"#,
    },
    RuleSpec {
        code: "SEQ_DIRECT_PAYLOAD",
        category: "BEHAVIOR",
        description: "Hiring contact asks to run/install something without moving to another channel first",
        explanation_template: "다른 채널로 옮기지 않고 채용 맥락에서 바로 실행·설치를 요청 ({n}번째 메시지)",
        // Half of SEQ_GROOMING_TO_PAYLOAD: honest take-homes have this exact shape, and there is
        // no channel move to corroborate it. It lifts a quiet report into review, never alone
        // into an alert.
        weight: 10.0,
        is_critical: false,
        params_json: r#"{"trusted_domains":[]}"#,
    },
];

pub fn spec_for(code: &str) -> Option<&'static RuleSpec> {
    RULE_SPECS.iter().find(|s| s.code == code)
}

fn all_rules() -> Vec<Box<dyn Rule>> {
    vec![
        Box::new(metadata::NewAccount),
        Box::new(metadata::ClaimMismatch),
        Box::new(sender::SenderDomainLookalike),
        Box::new(sender::SenderDomainMismatch),
        Box::new(metadata::LowActivityHighClaim),
        Box::new(metadata::FollowImbalance),
        Box::new(request::FileInstall),
        Box::new(request::CodingTestExternal),
        Box::new(request::ChannelMove),
        Box::new(request::VideoAvoid),
        Box::new(request::RemoteControl),
        Box::new(request::ActionDuringCall),
        Box::new(request::UnscheduledCall),
        Box::new(ioc::DomainMatch),
        Box::new(ioc::DomainLookalike),
        Box::new(brand::BrandLookalike),
        Box::new(meeting::MeetingLookalike),
        Box::new(registration::DomainUnregistered),
        Box::new(registration::DomainNew),
        Box::new(registration::LinkDomainNew),
        Box::new(ioc::HandleMatch),
        Box::new(image::HashReuse),
        Box::new(content::TemplateReuse),
        Box::new(sequence::GroomingSequence),
        Box::new(sequence::DirectPayloadRequest),
    ]
}

#[derive(Debug, Clone, Serialize)]
pub struct Evaluation {
    pub score: f64,
    pub level: RiskLevel,
    pub engine_version: String,
    pub signals: Vec<Signal>,
}

pub struct Engine {
    rules: Vec<(Box<dyn Rule>, RuleConfig, &'static RuleSpec)>,
    version: String,
}

impl Engine {
    /// Builds an engine from defaults, overridden per rule code by `overrides` (from the DB).
    /// Inactive rules are dropped.
    pub fn new(overrides: &HashMap<String, RuleConfig>) -> Self {
        let mut rules = Vec::new();
        for rule in all_rules() {
            let Some(spec) = spec_for(rule.code()) else {
                continue;
            };
            let cfg = overrides
                .get(rule.code())
                .cloned()
                .unwrap_or_else(|| spec.default_config());
            if cfg.is_active {
                rules.push((rule, cfg, spec));
            }
        }
        let version = fingerprint(&rules);
        Self { rules, version }
    }

    pub fn with_defaults() -> Self {
        Self::new(&HashMap::new())
    }

    pub fn version(&self) -> &str {
        &self.version
    }

    pub fn evaluate(&self, ctx: &RuleContext<'_>) -> Evaluation {
        let mut signals: Vec<Signal> = self
            .rules
            .iter()
            .filter_map(|(rule, cfg, spec)| {
                rule.evaluate(ctx, cfg).map(|hit| Signal {
                    rule: spec.code.to_string(),
                    category: spec.category,
                    contribution: cfg.weight,
                    explanation: hit.explanation,
                    evidence: hit.evidence,
                    critical: cfg.is_critical,
                })
            })
            .collect();
        signals.sort_by(|a, b| b.contribution.total_cmp(&a.contribution));
        let (score, level) = scoring::combine(&signals);
        Evaluation {
            score,
            level,
            engine_version: self.version.clone(),
            signals,
        }
    }
}

/// Stable 64-bit FNV-1a over the active rule set, so a stored assessment can be tied to the
/// exact configuration that produced it.
fn fingerprint(rules: &[(Box<dyn Rule>, RuleConfig, &'static RuleSpec)]) -> String {
    let mut h: u64 = 0xcbf29ce484222325;
    let mut feed = |bytes: &[u8]| {
        for b in bytes {
            h ^= u64::from(*b);
            h = h.wrapping_mul(0x100000001b3);
        }
    };
    for (rule, cfg, _) in rules {
        feed(rule.code().as_bytes());
        feed(&cfg.weight.to_bits().to_le_bytes());
        feed(&[u8::from(cfg.is_critical)]);
        feed(cfg.params.to_string().as_bytes());
    }
    format!(
        "{}-{:012x}",
        env!("CARGO_PKG_VERSION"),
        h & 0xffff_ffff_ffff
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Duration;

    struct Fixture {
        snapshot: SnapshotInput,
        request_types: Vec<RequestType>,
        attachments: bool,
        urls: Vec<String>,
        iocs: IocSet,
        image_seen: bool,
        handle: String,
        messages: Vec<ContextMessage>,
        template_reuse: u32,
        contact_at: Option<DateTime<Utc>>,
        domain_checks: DomainChecks,
    }

    impl Fixture {
        fn benign() -> Self {
            Self {
                snapshot: SnapshotInput {
                    account_created_at: Some(Utc::now() - Duration::days(365 * 5)),
                    followers_count: Some(1200),
                    post_count: Some(300),
                    claimed_title: Some("Engineer".into()),
                    ..Default::default()
                },
                request_types: vec![RequestType::Collab],
                attachments: false,
                urls: vec![],
                iocs: IocSet::default(),
                image_seen: false,
                handle: "someone".into(),
                messages: vec![],
                template_reuse: 0,
                contact_at: None,
                domain_checks: DomainChecks::new(),
            }
        }

        fn eval(&self, engine: &Engine) -> Evaluation {
            engine.evaluate(&RuleContext {
                now: Utc::now(),
                contact_at: self.contact_at,
                handle: &self.handle,
                snapshot: &self.snapshot,
                request_types: &self.request_types,
                attachments_received: self.attachments,
                urls: &self.urls,
                iocs: &self.iocs,
                image_hash_seen_elsewhere: self.image_seen,
                messages: &self.messages,
                template_reuse_accounts: self.template_reuse,
                domain_checks: &self.domain_checks,
            })
        }
    }

    fn codes(e: &Evaluation) -> Vec<&str> {
        e.signals.iter().map(|s| s.rule.as_str()).collect()
    }

    #[test]
    fn established_account_with_normal_request_is_low() {
        let e = Fixture::benign().eval(&Engine::with_defaults());
        assert!(e.signals.is_empty(), "unexpected: {:?}", codes(&e));
        assert_eq!(e.level, RiskLevel::Low);
    }

    #[test]
    fn new_senior_account_asking_for_coding_test_is_high() {
        let mut f = Fixture::benign();
        f.snapshot.account_created_at = Some(Utc::now() - Duration::days(40));
        f.snapshot.claimed_title = Some("Senior Blockchain Engineer".into());
        f.request_types = vec![RequestType::JobOffer, RequestType::CodingTest];
        f.urls = vec!["https://github.com/x/test-task".into()];
        let e = f.eval(&Engine::with_defaults());
        let c = codes(&e);
        assert!(c.contains(&"META_NEW_ACCOUNT"));
        assert!(c.contains(&"META_CLAIM_MISMATCH"));
        assert!(c.contains(&"REQ_CODING_TEST_EXTERNAL"));
        assert_eq!(e.score, 60.0);
        assert_eq!(e.level, RiskLevel::High);
        // explanations are rendered with real values
        assert!(e.signals.iter().any(|s| s.explanation.contains("40일")));
    }

    #[test]
    fn ioc_domain_match_is_critical_even_for_subdomains() {
        let mut f = Fixture::benign();
        f.iocs.domains.insert("evil.example".into());
        f.urls = vec!["https://meet.evil.example/room/1".into()];
        let e = f.eval(&Engine::with_defaults());
        assert_eq!(e.level, RiskLevel::Critical);
        assert!(codes(&e).contains(&"IOC_DOMAIN_MATCH"));
    }

    #[test]
    fn lookalike_domain_does_not_match_ioc() {
        let mut f = Fixture::benign();
        f.iocs.domains.insert("evil.example".into());
        f.urls = vec!["https://notevil.example/".into()];
        let e = f.eval(&Engine::with_defaults());
        assert!(!codes(&e).contains(&"IOC_DOMAIN_MATCH"));
    }

    #[test]
    fn inactive_rules_are_skipped_and_weights_overridden() {
        let mut f = Fixture::benign();
        f.request_types = vec![RequestType::ChannelMove, RequestType::VideoCallAvoid];

        let mut overrides = HashMap::new();
        let mut off = spec_for("REQ_CHANNEL_MOVE").unwrap().default_config();
        off.is_active = false;
        overrides.insert("REQ_CHANNEL_MOVE".to_string(), off);
        let mut heavy = spec_for("REQ_VIDEO_AVOID").unwrap().default_config();
        heavy.weight = 40.0;
        overrides.insert("REQ_VIDEO_AVOID".to_string(), heavy);

        let engine = Engine::new(&overrides);
        let e = f.eval(&engine);
        assert_eq!(codes(&e), vec!["REQ_VIDEO_AVOID"]);
        assert_eq!(e.score, 40.0);
        assert_ne!(engine.version(), Engine::with_defaults().version());
    }

    #[test]
    fn image_reuse_and_file_install_stack() {
        let mut f = Fixture::benign();
        f.image_seen = true;
        f.attachments = true;
        let e = f.eval(&Engine::with_defaults());
        assert_eq!(e.score, 45.0);
        assert_eq!(e.level, RiskLevel::Medium);
    }

    #[test]
    fn template_reuse_and_sequence_fire_and_explain() {
        let mut f = Fixture::benign();
        f.template_reuse = 2;
        f.messages = [
            "I came across your profile, impressed",
            "let's continue on telegram",
            "please git clone the repo",
        ]
        .iter()
        .map(|b| ContextMessage {
            inbound: true,
            body: b.to_string(),
        })
        .collect();
        let e = f.eval(&Engine::with_defaults());
        assert_eq!(e.score, 40.0, "{:?}", codes(&e));
        assert!(codes(&e).contains(&"TEXT_TEMPLATE_REUSE"));
        let seq = e
            .signals
            .iter()
            .find(|s| s.rule == "SEQ_GROOMING_TO_PAYLOAD")
            .unwrap();
        assert!(seq
            .explanation
            .contains("친밀감 형성 → 채널 이동 → 파일/링크 요청"));
        // evidence carries positions, not message text
        assert!(!seq.evidence.to_string().contains("telegram"));
    }

    #[test]
    fn channel_move_and_payload_fire_by_default_strict_mode_needs_rapport() {
        let mut f = Fixture::benign();
        f.messages = ["add me on telegram", "run this installer"]
            .iter()
            .map(|b| ContextMessage {
                inbound: true,
                body: b.to_string(),
            })
            .collect();
        assert_eq!(
            codes(&f.eval(&Engine::with_defaults())),
            vec!["SEQ_GROOMING_TO_PAYLOAD"]
        );

        let mut cfg = spec_for("SEQ_GROOMING_TO_PAYLOAD")
            .unwrap()
            .default_config();
        cfg.params = serde_json::json!({ "min_stages": 3 });
        let engine = Engine::new(&HashMap::from([(
            "SEQ_GROOMING_TO_PAYLOAD".to_string(),
            cfg,
        )]));
        assert!(f.eval(&engine).signals.is_empty());
    }

    #[test]
    fn trusted_domains_exempt_the_organisations_own_links_only() {
        let seq_engine = |trusted: serde_json::Value| {
            let mut cfg = spec_for("SEQ_GROOMING_TO_PAYLOAD")
                .unwrap()
                .default_config();
            cfg.params = serde_json::json!({ "min_stages": 2, "trusted_domains": trusted });
            Engine::new(&HashMap::from([(
                "SEQ_GROOMING_TO_PAYLOAD".to_string(),
                cfg,
            )]))
        };
        let fires = |engine: &Engine, link: &str| {
            let mut f = Fixture::benign();
            f.messages = [
                "HR is also on WhatsApp".to_string(),
                format!("Please install the VPN client from {link} before day one"),
            ]
            .into_iter()
            .map(|body| ContextMessage {
                inbound: true,
                body,
            })
            .collect();
            codes(&f.eval(engine)).contains(&"SEQ_GROOMING_TO_PAYLOAD")
        };
        let none = seq_engine(serde_json::json!([]));
        let ours = seq_engine(serde_json::json!(["acme-corp.com"]));

        assert!(fires(&none, "https://vpn.acme-corp.com/client"));
        assert!(!fires(&ours, "https://vpn.acme-corp.com/client"));
        assert!(!fires(&ours, "https://acme-corp.com/client"));
        // look-alikes of the trusted domain stay untrusted
        assert!(fires(&ours, "https://acme-c0rp.com/client"));
        assert!(fires(
            &ours,
            "https://vpn.acme-corp.com.evil.example/client"
        ));
        // Cyrillic "а" reads as "acme-corp.com" once folded; trust is decided on the original host
        assert!(fires(&ours, "https://vpn.\u{0430}cme-corp.com/client"));
    }

    #[test]
    fn account_age_is_measured_at_first_contact_not_at_evaluation() {
        let now = Utc::now();
        let mut f = Fixture::benign();
        f.snapshot.account_created_at = Some(now - Duration::days(130));

        // Judged today it is 130 days old: outside the 90-day window.
        assert!(!codes(&f.eval(&Engine::with_defaults())).contains(&"META_NEW_ACCOUNT"));

        // But it was only 5 days old when it first reached out, which is what matters.
        f.contact_at = Some(now - Duration::days(125));
        let e = f.eval(&Engine::with_defaults());
        let hit = e
            .signals
            .iter()
            .find(|s| s.rule == "META_NEW_ACCOUNT")
            .expect("should fire");
        assert_eq!(hit.evidence["account_age_days"], 5);
        assert_eq!(hit.evidence["age_basis"], "first_contact");
    }

    #[test]
    fn a_contact_time_in_the_future_is_ignored() {
        let now = Utc::now();
        let mut f = Fixture::benign();
        f.snapshot.account_created_at = Some(now - Duration::days(5));
        f.contact_at = Some(now + Duration::days(10));
        let e = f.eval(&Engine::with_defaults());
        let hit = e
            .signals
            .iter()
            .find(|s| s.rule == "META_NEW_ACCOUNT")
            .expect("should fire");
        assert_eq!(hit.evidence["age_basis"], "evaluation");
        assert_eq!(hit.evidence["account_age_days"], 5);
    }

    #[test]
    fn follow_imbalance_needs_mass_following_few_followers_and_a_non_established_account() {
        let fires = |f: &Fixture| {
            codes(&f.eval(&Engine::with_defaults())).contains(&"META_FOLLOW_IMBALANCE")
        };
        let mut f = Fixture::benign();
        f.snapshot.account_created_at = Some(Utc::now() - Duration::days(200));
        f.snapshot.following_count = Some(2000);
        f.snapshot.followers_count = Some(40);
        assert!(fires(&f));

        f.snapshot.followers_count = Some(400); // only 5:1
        assert!(!fires(&f));
        f.snapshot.followers_count = Some(40);
        f.snapshot.following_count = Some(300); // below the absolute floor
        assert!(!fires(&f));
        f.snapshot.following_count = None; // unknown is not suspicious
        assert!(!fires(&f));

        // A long-established account that follows far more than follow it back is common.
        f.snapshot.following_count = Some(2000);
        f.snapshot.account_created_at = Some(Utc::now() - Duration::days(365 * 5));
        assert!(!fires(&f));
        // Zero followers still needs the absolute floor and ratio.
        f.snapshot.account_created_at = Some(Utc::now() - Duration::days(30));
        f.snapshot.followers_count = Some(0);
        assert!(fires(&f));
    }

    #[test]
    fn host_parsing_tolerates_missing_scheme() {
        assert_eq!(host_of("https://A.Example/x").as_deref(), Some("a.example"));
        assert_eq!(host_of("a.example/x").as_deref(), Some("a.example"));
    }

    #[test]
    fn a_trailing_dot_does_not_hide_an_ioc_domain() {
        assert_eq!(
            host_of("https://A.Example./x").as_deref(),
            Some("a.example")
        );
        assert_eq!(
            host_of("https://a.example%2e/x").as_deref(),
            Some("a.example")
        );
        let mut f = Fixture::benign();
        f.iocs.domains.insert("evil.example".into());
        f.urls = vec!["https://evil.example./payload".into()];
        let e = f.eval(&Engine::with_defaults());
        assert!(codes(&e).contains(&"IOC_DOMAIN_MATCH"), "{:?}", codes(&e));
        assert_eq!(e.level, RiskLevel::Critical);
    }

    fn lookalike_eval(ioc: &str, url: &str) -> Evaluation {
        let mut f = Fixture::benign();
        f.iocs.domains.insert(ioc.into());
        f.urls = vec![url.into()];
        f.eval(&Engine::with_defaults())
    }

    #[test]
    fn lookalike_domain_is_a_moderate_non_critical_signal() {
        let e = lookalike_eval("verifyid.example", "https://verifyid-login.example/x");
        assert_eq!(codes(&e), vec!["IOC_DOMAIN_LOOKALIKE"]);
        assert_eq!(e.score, 35.0);
        assert_eq!(
            e.level,
            RiskLevel::Medium,
            "fuzzy match must not be critical on its own"
        );
        let s = &e.signals[0];
        assert_eq!(s.evidence["matches"][0]["kind"], "EMBEDDED_LABEL");
        assert_eq!(s.evidence["matches"][0]["ioc"], "verifyid.example");
        assert!(s.explanation.contains("verifyid-login.example"));
    }

    #[test]
    fn idn_homograph_of_an_ioc_domain_is_caught() {
        // Cyrillic "е" in the first letter: the URL parser turns it into punycode, which is not
        // equal to the IOC, so the exact rule misses it.
        let e = lookalike_eval("evil.example", "https://\u{0435}vil.example/login");
        assert_eq!(codes(&e), vec!["IOC_DOMAIN_LOOKALIKE"]);
        assert_eq!(e.signals[0].evidence["matches"][0]["kind"], "CONFUSABLE");
    }

    #[test]
    fn exact_match_is_not_also_reported_as_a_lookalike() {
        let e = lookalike_eval("evil.example", "https://cdn.evil.example/a");
        assert_eq!(codes(&e), vec!["IOC_DOMAIN_MATCH"]);
    }

    #[test]
    fn genuine_well_known_sites_are_never_flagged_as_imitations() {
        // The IOC is an attacker's typosquat of LinkedIn; the real site in a report is innocent.
        let e = lookalike_eval("linkedln.com", "https://www.linkedin.com/in/someone");
        assert!(
            !codes(&e).contains(&"IOC_DOMAIN_LOOKALIKE"),
            "{:?}",
            codes(&e)
        );
        // ...while the typosquat itself, spelled with a different suffix, is.
        let e = lookalike_eval("linkedln.com", "https://linkedln-jobs.com/apply");
        assert!(codes(&e).contains(&"IOC_DOMAIN_LOOKALIKE"));
    }

    #[test]
    fn analysts_can_allow_a_domain_through_rule_params() {
        let mut f = Fixture::benign();
        f.iocs.domains.insert("verifyid.example".into());
        f.urls = vec!["https://verifyid-login.example/x".into()];
        assert!(codes(&f.eval(&Engine::with_defaults())).contains(&"IOC_DOMAIN_LOOKALIKE"));

        let mut cfg = spec_for("IOC_DOMAIN_LOOKALIKE").unwrap().default_config();
        cfg.params = serde_json::json!({ "allow_domains": ["Verifyid-Login.example"] });
        let engine = Engine::new(&HashMap::from([("IOC_DOMAIN_LOOKALIKE".to_string(), cfg)]));
        assert!(!codes(&f.eval(&engine)).contains(&"IOC_DOMAIN_LOOKALIKE"));
    }

    fn brand_engine(params: serde_json::Value) -> Engine {
        let mut cfg = spec_for("NET_BRAND_LOOKALIKE").unwrap().default_config();
        cfg.params = params;
        Engine::new(&HashMap::from([("NET_BRAND_LOOKALIKE".to_string(), cfg)]))
    }

    /// `(rule, kind)` of every META_SENDER_* signal for the given identity.
    fn sender_hits(
        sender: Option<&str>,
        company_domain: Option<&str>,
        company: Option<&str>,
    ) -> Vec<(String, String)> {
        let mut f = Fixture::benign();
        f.snapshot.sender_email_domain = sender.map(String::from);
        f.snapshot.claimed_company_domain = company_domain.map(String::from);
        f.snapshot.claimed_company = company.map(String::from);
        f.eval(&Engine::with_defaults())
            .signals
            .into_iter()
            .filter(|s| s.rule.starts_with("META_SENDER_"))
            .map(|s| (s.rule, s.evidence["kind"].as_str().unwrap().to_string()))
            .collect()
    }

    #[test]
    fn sender_domain_rules_separate_imitation_from_weak_mismatch() {
        let hit = |rule: &str, kind: &str| vec![(rule.to_string(), kind.to_string())];
        let acme = Some("acme-corp.com");

        // consistent identities are never reported
        assert!(sender_hits(Some("acme-corp.com"), acme, Some("Acme")).is_empty());
        assert!(sender_hits(Some("careers.acme-corp.com"), acme, None).is_empty());
        assert!(sender_hits(Some("acme-corp.com"), Some("www.acme-corp.com"), None).is_empty());
        assert!(sender_hits(None, acme, Some("Acme")).is_empty());
        // hiring platforms send on a recruiter's behalf
        assert!(sender_hits(Some("us.greenhouse.io"), acme, Some("Acme")).is_empty());

        // imitation of the claimed domain: strong rule only
        let strong = "META_SENDER_DOMAIN_LOOKALIKE";
        assert_eq!(
            sender_hits(Some("acme-c0rp.com"), acme, None),
            hit(strong, "CONFUSABLE")
        );
        assert_eq!(
            sender_hits(Some("acme-corp-careers.net"), acme, None),
            hit(strong, "EMBEDDED_LABEL")
        );
        assert_eq!(
            sender_hits(Some("acme-corp.com.evil.example"), acme, None),
            hit(strong, "EMBEDDED_SUBDOMAIN")
        );

        // weak mismatches
        let weak = "META_SENDER_DOMAIN_MISMATCH";
        assert_eq!(
            sender_hits(Some("acme-corp.co.kr"), acme, None),
            hit(weak, "TLD_SWAP")
        );
        assert_eq!(
            sender_hits(Some("randomhr.io"), acme, None),
            hit(weak, "OTHER_DOMAIN")
        );
        assert_eq!(
            sender_hits(Some("gmail.com"), None, Some("Acme")),
            hit(weak, "FREE_MAIL")
        );
        assert_eq!(
            sender_hits(Some("naver.com"), acme, None),
            hit(weak, "FREE_MAIL")
        );

        // nothing to compare against
        assert!(sender_hits(Some("gmail.com"), None, None).is_empty());
        assert!(sender_hits(Some("randomhr.io"), None, Some("Acme")).is_empty());
    }

    #[test]
    fn sender_lookalike_alone_is_medium_and_mismatch_alone_stays_low() {
        let level = |sender: &str| {
            let mut f = Fixture::benign();
            f.snapshot.sender_email_domain = Some(sender.into());
            f.snapshot.claimed_company_domain = Some("acme-corp.com".into());
            f.eval(&Engine::with_defaults()).level
        };
        assert_eq!(level("acme-c0rp.com"), RiskLevel::Medium);
        assert_eq!(level("gmail.com"), RiskLevel::Low);
    }

    #[test]
    fn domain_rules_also_check_the_sender_domain() {
        let mut f = Fixture::benign();
        f.iocs.domains.insert("evil-hr.example".into());
        f.snapshot.sender_email_domain = Some("mail.evil-hr.example".into());
        let e = f.eval(&Engine::with_defaults());
        let m = e
            .signals
            .iter()
            .find(|s| s.rule == "IOC_DOMAIN_MATCH")
            .expect("sender domain on the IOC list");
        assert!(
            m.explanation.contains("발신 이메일 도메인"),
            "{}",
            m.explanation
        );
        assert_eq!(m.evidence["sender_email_matched"], true);
        assert_eq!(e.level, RiskLevel::Critical);

        let engine = brand_engine(serde_json::json!({ "protected_domains": ["acme-corp.com"] }));
        let mut f = Fixture::benign();
        f.snapshot.sender_email_domain = Some("acme-c0rp.com".into());
        let s = f
            .eval(&engine)
            .signals
            .into_iter()
            .find(|s| s.rule == "NET_BRAND_LOOKALIKE")
            .expect("sender imitates a protected domain");
        assert_eq!(s.evidence["matches"][0]["source"], "SENDER_EMAIL");
        // a link keeps its own label
        assert!(brand_hit(&engine, "https://acme-c0rp.com/x")
            .unwrap()
            .explanation
            .starts_with("링크 도메인"));

        // Claiming to be us while writing from a look-alike of our domain: both rules, HIGH.
        f.snapshot.claimed_company_domain = Some("acme-corp.com".into());
        let e = f.eval(&engine);
        assert!(codes(&e).contains(&"META_SENDER_DOMAIN_LOOKALIKE"));
        assert!(codes(&e).contains(&"NET_BRAND_LOOKALIKE"));
        assert_eq!(e.level, RiskLevel::High);
    }

    fn registered(days_ago: i64) -> DomainCheck {
        DomainCheck {
            status: DomainStatus::Registered,
            registered_at: Some(Utc::now() - Duration::days(days_ago)),
            checked_at: Utc::now(),
        }
    }

    fn check(status: DomainStatus) -> DomainCheck {
        DomainCheck {
            status,
            registered_at: None,
            checked_at: Utc::now(),
        }
    }

    #[test]
    fn registry_facts_defeat_a_self_consistent_fake_identity() {
        // The attacker names acme-c0rp.com as the company domain and writes from it, so the
        // sender rules see a perfectly consistent identity ...
        let mut f = Fixture::benign();
        f.snapshot.claimed_company = Some("Acme".into());
        f.snapshot.sender_email_domain = Some("acme-c0rp.com".into());
        f.snapshot.claimed_company_domain = Some("acme-c0rp.com".into());
        assert!(f.eval(&Engine::with_defaults()).signals.is_empty());

        // ... but the registry says the domain is 12 days old.
        f.domain_checks
            .insert("acme-c0rp.com".into(), registered(12));
        let e = f.eval(&Engine::with_defaults());
        let s = e
            .signals
            .iter()
            .find(|s| s.rule == "NET_DOMAIN_NEW")
            .expect("freshly registered domain");
        assert_eq!(
            s.evidence["domains"][0]["roles"],
            serde_json::json!(["SENDER_EMAIL", "CLAIMED_COMPANY"])
        );
        assert!(
            s.explanation.contains("발신·회사 도메인"),
            "{}",
            s.explanation
        );
        assert_eq!(e.level, RiskLevel::Medium);

        // A claimed domain that does not exist at all.
        f.domain_checks
            .insert("acme-c0rp.com".into(), check(DomainStatus::NotFound));
        assert_eq!(
            codes(&f.eval(&Engine::with_defaults())),
            vec!["NET_DOMAIN_UNREGISTERED"]
        );
    }

    #[test]
    fn claimed_domain_provenance_is_shown_but_does_not_change_the_score() {
        use crate::domain::DomainSource;
        let eval = |source: Option<DomainSource>| {
            let mut f = Fixture::benign();
            f.snapshot.claimed_company = Some("Acme".into());
            f.snapshot.sender_email_domain = Some("acme-c0rp.com".into());
            f.snapshot.claimed_company_domain = Some("acme-corp.com".into());
            f.snapshot.claimed_company_domain_source = source;
            f.domain_checks
                .insert("acme-c0rp.com".into(), registered(12));
            f.eval(&Engine::with_defaults())
        };
        let none = eval(None);
        let verified = eval(Some(DomainSource::Verified));
        let contact = eval(Some(DomainSource::Contact));
        assert_eq!(none.score, verified.score);
        assert_eq!(none.score, contact.score);

        let lookalike = |e: &Evaluation| {
            e.signals
                .iter()
                .find(|s| s.rule == "META_SENDER_DOMAIN_LOOKALIKE")
                .cloned()
                .expect("look-alike sender")
        };
        assert_eq!(
            lookalike(&verified).evidence["claimed_company_domain_source"],
            "VERIFIED"
        );
        assert!(lookalike(&verified)
            .explanation
            .contains("공식 사이트에서 확인"));
        assert!(lookalike(&contact).explanation.contains("상대가 밝힌 값"));
        assert!(lookalike(&none).evidence["claimed_company_domain_source"].is_null());
        // NET_DOMAIN_NEW is about the sender domain here, so it carries no company note
        let new = verified
            .signals
            .iter()
            .find(|s| s.rule == "NET_DOMAIN_NEW")
            .unwrap();
        assert!(
            !new.explanation.contains("공식 사이트"),
            "{}",
            new.explanation
        );
    }

    #[test]
    fn domain_age_is_measured_at_first_contact_and_undecided_answers_are_quiet() {
        let mut f = Fixture::benign();
        f.snapshot.claimed_company_domain = Some("careers.acme-corp.com".into());
        let new_domain = |f: &Fixture| {
            f.eval(&Engine::with_defaults())
                .signals
                .into_iter()
                .find(|s| s.rule == "NET_DOMAIN_NEW")
        };

        // 200 days old today, but only 20 days old when it first reached out 180 days ago.
        f.domain_checks
            .insert("acme-corp.com".into(), registered(200));
        assert!(new_domain(&f).is_none());
        f.contact_at = Some(Utc::now() - Duration::days(180));
        let s = new_domain(&f).expect("young at first contact");
        assert_eq!(s.evidence["age_basis"], "first_contact");
        assert_eq!(s.evidence["domains"][0]["domain_age_days"], 20);
        assert_eq!(
            s.evidence["domains"][0]["roles"],
            serde_json::json!(["CLAIMED_COMPANY"])
        );

        // An established domain, an undecided lookup and a registry without dates are quiet.
        for c in [
            registered(3650),
            check(DomainStatus::Unknown),
            check(DomainStatus::Registered),
        ] {
            f.domain_checks.insert("acme-corp.com".into(), c);
            assert!(f
                .eval(&Engine::with_defaults())
                .signals
                .iter()
                .all(|s| !s.rule.starts_with("NET_DOMAIN")));
        }
    }

    #[test]
    fn only_identity_domains_worth_asking_about_are_looked_up() {
        let s = SnapshotInput {
            sender_email_domain: Some("gmail.com".into()),
            claimed_company_domain: Some("www.acme.co.kr".into()),
            ..Default::default()
        };
        assert_eq!(
            identity_domains(&s),
            vec![("acme.co.kr".to_string(), vec![IdentityRole::ClaimedCompany])]
        );
        assert_eq!(
            registrable_domain("mail.recruit.acme.co.kr").as_deref(),
            Some("acme.co.kr")
        );
        assert_eq!(registrable_domain("203.0.113.9"), None);
        // IDN look-alikes are asked about in punycode, the form registries use
        assert!(registrable_domain("\u{0430}cme.com")
            .unwrap()
            .starts_with("xn--"));
    }

    fn brand_hit(engine: &Engine, url: &str) -> Option<Signal> {
        let mut f = Fixture::benign();
        f.urls = vec![url.into()];
        f.eval(engine)
            .signals
            .into_iter()
            .find(|s| s.rule == "NET_BRAND_LOOKALIKE")
    }

    #[test]
    fn brand_rule_is_inert_until_domains_are_configured() {
        let e = Engine::with_defaults();
        assert!(brand_hit(&e, "https://acme-c0rp.com/login").is_none());
    }

    #[test]
    fn imitations_of_a_protected_domain_are_flagged_and_the_real_one_is_not() {
        let e = brand_engine(serde_json::json!({ "protected_domains": ["acme-corp.com"] }));
        for genuine in [
            "https://acme-corp.com/careers",
            "https://jobs.acme-corp.com/apply",
            "https://ACME-CORP.com./x",
        ] {
            assert!(
                brand_hit(&e, genuine).is_none(),
                "{genuine} is the real site"
            );
        }
        for (fake, kind) in [
            ("https://acme-c0rp.com/login", "CONFUSABLE"),
            ("https://acmecorp.com/login", "CONFUSABLE"), // hyphen dropped
            ("https://\u{0430}cme-corp.com/sso", "CONFUSABLE"), // Cyrillic а (IDN)
            ("https://acme-corp.net/hr", "TLD_SWAP"),
            ("https://acme-corp-careers.net/apply", "EMBEDDED_LABEL"),
            (
                "https://acme-corp.com.hr-portal.net/x",
                "EMBEDDED_SUBDOMAIN",
            ),
        ] {
            let s = brand_hit(&e, fake).unwrap_or_else(|| panic!("{fake} should be flagged"));
            assert_eq!(s.evidence["matches"][0]["kind"], kind, "{fake}");
            assert_eq!(s.evidence["matches"][0]["protected"], "acme-corp.com");
            assert_eq!(s.contribution, 35.0);
            assert!(!s.critical);
        }
        assert!(brand_hit(&e, "https://weather.example/today").is_none());
    }

    #[test]
    fn protected_domains_may_be_written_as_urls_or_with_odd_casing() {
        let e = brand_engine(
            serde_json::json!({ "protected_domains": [" https://Acme-Corp.com/ ", "acme-corp.com."] }),
        );
        assert!(brand_hit(&e, "https://acme-c0rp.com/").is_some());
        assert!(brand_hit(&e, "https://acme-corp.com/").is_none());
    }

    #[test]
    fn brand_rule_honours_allow_domains_and_well_known_sites() {
        let e = brand_engine(serde_json::json!({
            "protected_domains": ["acme-corp.com"],
            "allow_domains": ["acme-corp-careers.net"],
        }));
        assert!(brand_hit(&e, "https://acme-corp-careers.net/").is_none());
        // Protecting a name close to a well-known platform never flags the platform itself.
        let e = brand_engine(serde_json::json!({ "protected_domains": ["githubs.com"] }));
        assert!(brand_hit(&e, "https://github.com/acme").is_none());
    }

    #[test]
    fn domain_list_parameters_are_validated() {
        let ok = serde_json::json!({ "protected_domains": ["acme.com", "https://acme.co.kr/"], "min_len": 6 });
        assert!(validate_params(&ok).is_ok());
        assert!(validate_params(&serde_json::json!({ "weight_hint": "anything" })).is_ok());
        for bad in [
            serde_json::json!({ "protected_domains": ["acmecom"] }),
            serde_json::json!({ "protected_domains": ["acme .com"] }),
            serde_json::json!({ "protected_domains": [""] }),
            serde_json::json!({ "protected_domains": [42] }),
            serde_json::json!({ "protected_domains": "acme.com" }),
            serde_json::json!({ "allow_domains": ["localhost"] }),
            serde_json::json!({ "trusted_domains": ["acmecom"] }),
        ] {
            assert!(validate_params(&bad).is_err(), "{bad} should be rejected");
        }
        let too_many: Vec<String> = (0..201).map(|i| format!("d{i}.example")).collect();
        assert!(validate_params(&serde_json::json!({ "protected_domains": too_many })).is_err());
        // An IDN entry ends up decoded, whichever way the admin typed it.
        let punycode = host_of("https://\u{0430}cme-corp.com/").unwrap();
        assert!(punycode.starts_with("xn--"), "{punycode}");
        assert_eq!(
            normalize_domain(&punycode).as_deref(),
            Some("\u{0430}cme-corp.com")
        );
        assert_eq!(
            normalize_domain("https://\u{0430}cme-corp.com/").as_deref(),
            Some("\u{0430}cme-corp.com")
        );
    }

    #[test]
    fn no_iocs_means_no_lookalike_work() {
        let mut f = Fixture::benign();
        f.urls = vec!["https://verifyid-login.example/x".into()];
        assert!(f.eval(&Engine::with_defaults()).signals.is_empty());
    }

    #[test]
    fn direct_payload_fires_without_a_channel_move_and_never_with_one() {
        let msgs = |bodies: &[&str]| -> Vec<ContextMessage> {
            bodies
                .iter()
                .map(|b| ContextMessage {
                    inbound: true,
                    body: b.to_string(),
                })
                .collect()
        };
        let engine = Engine::with_defaults();

        // An established (possibly taken-over) account that keeps the lure on LinkedIn.
        let mut f = Fixture::benign();
        f.snapshot.claimed_title = Some("Technical Recruiter".into());
        f.request_types = vec![RequestType::JobOffer, RequestType::CodingTest];
        f.urls = vec!["https://github.com/defi-labs-hr/assessment".into()];
        f.messages = msgs(&[
            "Hi, we are hiring",
            "Take-home: https://github.com/defi-labs-hr/assessment clone it and run npm start",
        ]);
        let e = f.eval(&engine);
        assert_eq!(
            codes(&e),
            vec!["REQ_CODING_TEST_EXTERNAL", "SEQ_DIRECT_PAYLOAD"]
        );
        assert_eq!(e.score, 35.0);
        assert_eq!(e.level, RiskLevel::Medium); // into review, not into an alert
        let s = e
            .signals
            .iter()
            .find(|s| s.rule == "SEQ_DIRECT_PAYLOAD")
            .unwrap();
        assert_eq!(s.evidence["payload_position"], 2);
        assert_eq!(s.evidence["hiring_context"], "MESSAGE");
        assert!(!s.evidence.to_string().contains("github"));

        // a channel move first: only SEQ_GROOMING_TO_PAYLOAD, the same evidence is not counted twice
        f.messages = msgs(&[
            "Hi, we are hiring",
            "Let's talk on Telegram",
            "Take-home: https://github.com/defi-labs-hr/assessment clone it and run npm start",
        ]);
        let c = codes(&f.eval(&engine)).join(",");
        assert!(c.contains("SEQ_GROOMING_TO_PAYLOAD") && !c.contains("SEQ_DIRECT_PAYLOAD"));

        // hiring context from the reporter's request type alone
        let mut g = Fixture::benign();
        g.messages = msgs(&["run the attached installer before Monday"]);
        assert!(!codes(&g.eval(&engine)).contains(&"SEQ_DIRECT_PAYLOAD"));
        g.request_types = vec![RequestType::Investment];
        let e = g.eval(&engine);
        let s = e
            .signals
            .iter()
            .find(|s| s.rule == "SEQ_DIRECT_PAYLOAD")
            .unwrap();
        assert_eq!(s.evidence["hiring_context"], "REQUEST_TYPE");

        // the organisation's own domains are trusted through the rule's parameter
        let mut h = Fixture::benign();
        h.messages = msgs(&[
            "Welcome aboard! Before your first day in the role",
            "please install the VPN client from https://vpn.acme-corp.com/client",
        ]);
        assert!(codes(&h.eval(&engine)).contains(&"SEQ_DIRECT_PAYLOAD"));
        let mut cfg = spec_for("SEQ_DIRECT_PAYLOAD").unwrap().default_config();
        cfg.params = serde_json::json!({ "trusted_domains": ["acme-corp.com"] });
        let ours = Engine::new(&HashMap::from([("SEQ_DIRECT_PAYLOAD".to_string(), cfg)]));
        assert!(!codes(&h.eval(&ours)).contains(&"SEQ_DIRECT_PAYLOAD"));
    }

    #[test]
    fn call_context_rules_score_what_was_asked_on_a_call() {
        use RequestType::*;
        let engine = Engine::with_defaults();
        let run = |types: &[RequestType]| {
            let mut f = Fixture::benign();
            f.request_types = types.to_vec();
            f.eval(&engine)
        };
        let codes_of = |types: &[RequestType]| {
            let mut c: Vec<String> = run(types).signals.iter().map(|s| s.rule.clone()).collect();
            c.sort();
            c
        };

        assert_eq!(codes_of(&[RemoteControl]), vec!["REQ_REMOTE_CONTROL"]);
        assert_eq!(
            codes_of(&[DuringCall, FileInstall]),
            vec!["REQ_ACTION_DURING_CALL", "REQ_FILE_INSTALL"]
        );
        assert_eq!(
            codes_of(&[DuringCall, RemoteControl]),
            vec!["REQ_ACTION_DURING_CALL", "REQ_REMOTE_CONTROL"]
        );
        // screen sharing on a call is routine in live-coding interviews: recorded, not scored
        assert!(codes_of(&[DuringCall, ScreenShare]).is_empty());
        assert!(codes_of(&[ScreenShare]).is_empty());
        // a call alone, or a request outside a call, is not a call request
        assert!(codes_of(&[DuringCall]).is_empty());
        assert!(!codes_of(&[FileInstall]).contains(&"REQ_ACTION_DURING_CALL".to_string()));
        assert_eq!(codes_of(&[UnscheduledCall]), vec!["REQ_UNSCHEDULED_CALL"]);

        // evidence names what was asked, and whether the screen was shared too
        let e = run(&[DuringCall, LinkClick, ScreenShare]);
        let s = e
            .signals
            .iter()
            .find(|s| s.rule == "REQ_ACTION_DURING_CALL")
            .unwrap();
        assert_eq!(s.evidence["requests"], serde_json::json!(["LINK_CLICK"]));
        assert_eq!(s.evidence["screen_shared"], true);

        // a convincing interviewer on a real Zoom call who asks for a tool and remote control
        let e = run(&[JobOffer, DuringCall, RemoteControl, FileInstall]);
        assert_eq!(e.score, 65.0);
        assert_eq!(e.level, RiskLevel::High);
    }

    #[test]
    fn every_rule_has_a_spec_and_vice_versa() {
        let rule_codes: HashSet<_> = all_rules().iter().map(|r| r.code()).collect();
        let spec_codes: HashSet<_> = RULE_SPECS.iter().map(|s| s.code).collect();
        assert_eq!(rule_codes, spec_codes);
    }

    #[test]
    fn ip_literals_and_huge_labels_are_handled_safely() {
        assert_eq!(registrable_domain("https://[::ffff:1.2.3.4]/x"), None);
        assert_eq!(normalize_domain("127.0.0.1"), None);
        assert_eq!(normalize_domain("[::1]"), None);
        let mut f = Fixture::benign();
        f.snapshot.followers_count = Some(i32::MAX);
        f.snapshot.following_count = Some(1000);
        let mut cfg = spec_for("META_FOLLOW_IMBALANCE").unwrap().default_config();
        cfg.params = serde_json::json!({ "ratio": i64::MAX });
        let eng = Engine::new(&HashMap::from([("META_FOLLOW_IMBALANCE".to_string(), cfg)]));
        assert!(!codes(&f.eval(&eng)).contains(&"META_FOLLOW_IMBALANCE"));
    }
}
