use serde_json::json;

use super::lookalike::{classify, display_host, Kind, Params};
use super::sequence::TRUSTED_HOSTS;
use super::{Hit, HostSource, Rule, RuleConfig, RuleContext};

/// Domains that are never treated as an imitation, even when a threat-intel entry resembles them.
/// The usual case is an IOC that is itself a typosquat of one of these: the genuine site must not
/// be flagged just because the attacker copied its name. Analysts can add more through the rule's
/// `allow_domains` parameter.
const WELL_KNOWN: &[&str] = &[
    "github.com",
    "gitlab.com",
    "bitbucket.org",
    "google.com",
    "microsoft.com",
    "apple.com",
    "amazon.com",
    "slack.com",
    "notion.so",
    "dropbox.com",
    "docker.com",
    "npmjs.com",
    "linkedin.com",
    // LinkedIn's own shortener: genuine (never an imitation), but no longer a trusted link host
    // in `sequence`, since it can wrap any destination.
    "lnkd.in",
    "x.com",
    "twitter.com",
    "facebook.com",
    "kakao.com",
    "naver.com",
];

/// At most this many resemblances are listed in the evidence.
pub(super) const MAX_REPORTED: usize = 5;

/// `max_distance` / `min_len` as configured on a look-alike rule.
pub(super) fn lookalike_params(cfg: &RuleConfig) -> Params {
    Params {
        max_distance: cfg.param_i64("max_distance", 1).clamp(0, 2) as usize,
        min_len: cfg.param_i64("min_len", 6).clamp(4, 32) as usize,
    }
}

/// Genuine sites that are never reported as imitations: well-known platforms, trusted hiring and
/// meeting hosts, and the rule's own `allow_domains`. `host` is a display host.
pub(super) fn is_allowed(host: &str, extra: &[String]) -> bool {
    let under = |d: &str| host == d || host.ends_with(&format!(".{d}"));
    WELL_KNOWN
        .iter()
        .chain(TRUSTED_HOSTS.iter())
        .any(|d| under(d))
        || extra.iter().any(|d| under(d))
}

pub struct DomainMatch;

impl Rule for DomainMatch {
    fn code(&self) -> &'static str {
        "IOC_DOMAIN_MATCH"
    }

    fn evaluate(&self, ctx: &RuleContext<'_>, _cfg: &RuleConfig) -> Option<Hit> {
        let found: Vec<(String, HostSource)> = ctx
            .hosts()
            .into_iter()
            .filter_map(|(h, src)| ctx.iocs.match_domain(&h).map(|d| (d, src)))
            .collect();
        let mut matched: Vec<String> = found.iter().map(|(d, _)| d.clone()).collect();
        matched.sort();
        matched.dedup();
        let sources: Vec<HostSource> = found.iter().map(|(_, s)| *s).collect();
        (!matched.is_empty()).then(|| Hit {
            explanation: format!(
                "{} {}이(가) 위협 지표와 일치",
                HostSource::label(sources.iter().copied()),
                matched.join(", ")
            ),
            evidence: json!({
                "matched_domains": matched,
                "sender_email_matched": sources.contains(&HostSource::SenderEmail),
            }),
        })
    }
}

/// A link whose domain *imitates* a threat-intel domain without matching it exactly.
/// Fuzzy by nature, so it carries a moderate weight and is not critical: an analyst decides.
pub struct DomainLookalike;

impl Rule for DomainLookalike {
    fn code(&self) -> &'static str {
        "IOC_DOMAIN_LOOKALIKE"
    }

    fn evaluate(&self, ctx: &RuleContext<'_>, cfg: &RuleConfig) -> Option<Hit> {
        if ctx.iocs.domains.is_empty() {
            return None;
        }
        let params = lookalike_params(cfg);
        let allow = cfg.param_domains("allow_domains");

        // Sorted so the reported pairing never depends on hash-set iteration order.
        let mut iocs: Vec<String> = ctx.iocs.domains.iter().map(|d| display_host(d)).collect();
        iocs.sort();
        let mut hosts: Vec<(String, HostSource)> = ctx
            .hosts()
            .into_iter()
            // An exact IOC match is the other rule's (critical) finding.
            .filter(|(h, _)| ctx.iocs.match_domain(h).is_none())
            .map(|(h, src)| (display_host(&h), src))
            .collect();
        hosts.sort();
        hosts.dedup();

        let mut found: Vec<(String, String, Kind, HostSource)> = Vec::new();
        for (shown, src) in hosts.iter().filter(|(shown, _)| !is_allowed(shown, &allow)) {
            if let Some((ioc, kind)) = iocs
                .iter()
                .find_map(|ioc| classify(shown, ioc, &params).map(|k| (ioc, k)))
            {
                found.push((shown.clone(), ioc.clone(), kind, *src));
            }
        }
        let (host, ioc, kind, src) = found.first()?;
        Some(Hit {
            explanation: format!(
                "{} {host}이(가) 위협 지표 {ioc}와 유사 ({})",
                HostSource::label([*src]),
                kind.describe()
            ),
            evidence: json!({
                "matches": found
                    .iter()
                    .take(MAX_REPORTED)
                    .map(|(h, i, k, s)| json!({
                        "host": h, "ioc": i, "kind": k.as_str(), "source": s.as_str(),
                    }))
                    .collect::<Vec<_>>(),
            }),
        })
    }
}

pub struct HandleMatch;

impl Rule for HandleMatch {
    fn code(&self) -> &'static str {
        "IOC_HANDLE_MATCH"
    }

    fn evaluate(&self, ctx: &RuleContext<'_>, _cfg: &RuleConfig) -> Option<Hit> {
        ctx.iocs.handles.contains(ctx.handle).then(|| Hit {
            explanation: format!("계정 핸들 '{}'이(가) 위협 지표와 일치", ctx.handle),
            evidence: json!({ "handle": ctx.handle }),
        })
    }
}
