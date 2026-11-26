//! Imitations of video-meeting and scheduling platforms (`NET_MEETING_LOOKALIKE`).
//!
//! Fake-interview lures send the candidate to a meeting page that asks for a plugin, a driver
//! "fix" or a pasted command, on a host dressed up as Zoom, Teams or Meet. Those names are short,
//! so `lookalike::classify` deliberately ignores them (`zoom` has too many innocent neighbours),
//! and `NET_BRAND_LOOKALIKE` only knows what an admin configured. This rule ships a fixed list of
//! platforms and needs no configuration.
//!
//! A host imitates a platform when, after folding look-alike characters (`z00m`, `zoorn`,
//! Cyrillic `о`):
//! * a genuine platform domain sits in front of an unrelated one (`zoom.us.join-call.top`);
//! * the registered name has a platform's distinctive word as a hyphen-separated part
//!   (`zoom-us.online`, `us05web-zoom.us`, `skype-meet.app`, `googlemeet.live`);
//! * it has a platform's *ordinary* word together with a meeting word or the vendor's name
//!   (`teams-meeting.live`, `microsoft-teams.download`, `meet-google.us`), so that
//!   `dream-teams.co` stays quiet; for Meet the vendor's name is required, since "meet" is itself
//!   the meeting word;
//! * a subdomain carries a platform word and the registered name a meeting word
//!   (`zoom.meeting-join.top`); a company's own `zoom.acme-corp.com` stays quiet.
//!
//! The genuine platforms, the well-known/trusted hosts of `ioc::is_allowed` and the rule's
//! `allow_domains` are never reported. Invented meeting brands ("join our BlockMeet room") are not
//! imitations and are left to the behaviour rules (`SEQ_DIRECT_PAYLOAD`).

use serde_json::json;

use super::ioc::{is_allowed, MAX_REPORTED};
use super::lookalike::{display_host, skeleton, split_registrable};
use super::{Hit, HostSource, Rule, RuleConfig, RuleContext};

pub struct Platform {
    pub name: &'static str,
    /// Registered domains the platform really uses (subdomains included).
    genuine: &'static [&'static str],
    /// Words no one else uses in a host: a match on its own is enough.
    distinctive: &'static [&'static str],
    /// Ordinary words that name the platform only next to a meeting word or the vendor's name.
    ordinary: &'static [&'static str],
    /// The vendor's own name, which makes an ordinary word specific (`microsoft` + `teams`).
    vendor: &'static [&'static str],
    /// Whether an ordinary word needs the vendor's name (a meeting word is not enough).
    ordinary_needs_vendor: bool,
}

pub const PLATFORMS: &[Platform] = &[
    Platform {
        name: "Zoom",
        genuine: &["zoom.us", "zoom.com", "zoomgov.com", "zoom.com.cn"],
        distinctive: &["zoom", "zoommeeting", "zoomcall", "zoomapp"],
        ordinary: &[],
        vendor: &[],
        ordinary_needs_vendor: false,
    },
    Platform {
        name: "Microsoft Teams",
        genuine: &[
            "microsoft.com",
            "live.com",
            "office.com",
            "office.net",
            "microsoftonline.com",
            "cloud.microsoft",
            "skype.com",
        ],
        distinctive: &["msteams", "microsoftteams", "teamsmeeting", "teamsapp"],
        ordinary: &["teams"],
        vendor: &["microsoft", "ms", "msft"],
        ordinary_needs_vendor: false,
    },
    Platform {
        name: "Google Meet",
        genuine: &["google.com"],
        distinctive: &["gmeet", "googlemeet"],
        ordinary: &["meet"],
        vendor: &["google", "goog"],
        ordinary_needs_vendor: true,
    },
    Platform {
        name: "Webex",
        genuine: &["webex.com", "cisco.com"],
        distinctive: &["webex"],
        ordinary: &[],
        vendor: &[],
        ordinary_needs_vendor: false,
    },
    Platform {
        name: "Skype",
        genuine: &["skype.com", "live.com", "microsoft.com"],
        distinctive: &["skype"],
        ordinary: &[],
        vendor: &[],
        ordinary_needs_vendor: false,
    },
    Platform {
        name: "GoTo Meeting",
        genuine: &["goto.com", "gotomeeting.com", "gotomeet.me"],
        distinctive: &["gotomeeting", "gotomeet"],
        ordinary: &[],
        vendor: &[],
        ordinary_needs_vendor: false,
    },
    Platform {
        name: "Whereby",
        genuine: &["whereby.com"],
        distinctive: &["whereby"],
        ordinary: &[],
        vendor: &[],
        ordinary_needs_vendor: false,
    },
    Platform {
        name: "Jitsi",
        genuine: &["jit.si", "jitsi.org", "8x8.vc"],
        distinctive: &["jitsi"],
        ordinary: &[],
        vendor: &[],
        ordinary_needs_vendor: false,
    },
    Platform {
        name: "Calendly",
        genuine: &["calendly.com"],
        distinctive: &["calendly"],
        ordinary: &[],
        vendor: &[],
        ordinary_needs_vendor: false,
    },
];

/// Words that make a host about meetings. Compared as whole hyphen/dot-separated parts.
const MEETING_WORDS: &[&str] = &[
    "meet",
    "meeting",
    "meetings",
    "call",
    "calls",
    "join",
    "live",
    "online",
    "video",
    "conf",
    "conference",
    "invite",
    "invitation",
    "webinar",
    "room",
    "session",
    "app",
    "download",
    "update",
    "install",
    "web",
    "interview",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// A genuine platform domain placed in front of an unrelated one: `zoom.us.join-call.top`.
    EmbeddedDomain,
    /// The platform's word written with look-alike characters: `z00m-meeting`, `zoorn-meetings`.
    Confusable,
    /// The platform's word in the registered name: `zoom-us.online`, `teams-meeting.live`.
    NameWord,
    /// The platform's word in a subdomain of a meeting-themed name: `zoom.meeting-join.top`.
    SubdomainWord,
}

impl Kind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::EmbeddedDomain => "EMBEDDED_DOMAIN",
            Self::Confusable => "CONFUSABLE",
            Self::NameWord => "NAME_WORD",
            Self::SubdomainWord => "SUBDOMAIN_WORD",
        }
    }

    pub fn describe(self) -> &'static str {
        match self {
            Self::EmbeddedDomain => "진짜 회의 도메인을 하위 도메인처럼 앞에 붙인 형태",
            Self::Confusable => "비슷한 문자로 바꾼 플랫폼 이름",
            Self::NameWord => "도메인 이름에 플랫폼 이름을 넣은 형태",
            Self::SubdomainWord => "회의 관련 도메인의 하위 도메인에 플랫폼 이름을 넣은 형태",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Imitation {
    pub brand: &'static str,
    pub kind: Kind,
}

fn under(host: &str, domain: &str) -> bool {
    host == domain || host.ends_with(&format!(".{domain}"))
}

fn is_genuine(host: &str) -> bool {
    PLATFORMS
        .iter()
        .any(|p| p.genuine.iter().any(|g| under(host, g)))
}

/// A part as written (lower-case) and folded for comparison.
struct Part {
    raw: String,
    folded: String,
}

fn parts(s: &str) -> Vec<Part> {
    s.split(['.', '-'])
        .filter(|p| !p.is_empty())
        .map(|p| Part {
            raw: p.to_string(),
            folded: skeleton(p),
        })
        .collect()
}

fn find<'a>(ps: &'a [Part], words: &[&str]) -> Option<&'a Part> {
    ps.iter()
        .find(|p| words.iter().any(|w| p.folded == skeleton(w)))
}

/// The platform word of `p` among `ps`, judged by the rest of the host (`context`).
fn platform_word<'a>(p: &Platform, ps: &'a [Part], context: &[Part]) -> Option<&'a Part> {
    if let Some(hit) = find(ps, p.distinctive) {
        return Some(hit);
    }
    let hit = find(ps, p.ordinary)?;
    let vendor = find(context, p.vendor).is_some();
    let meeting = context
        .iter()
        .any(|c| c.folded != hit.folded && MEETING_WORDS.iter().any(|w| c.folded == skeleton(w)));
    (vendor || (!p.ordinary_needs_vendor && meeting)).then_some(hit)
}

/// Which platform `host` imitates, if any. `host` may be in URL form (punycode); genuine platform
/// hosts and the well-known sites of `ioc::is_allowed` are never imitations.
pub fn imitation(host: &str) -> Option<Imitation> {
    imitation_with(host, &[])
}

fn imitation_with(host: &str, allow: &[String]) -> Option<Imitation> {
    let host = display_host(host);
    if is_genuine(&host) || is_allowed(&host, allow) {
        return None;
    }
    let r = split_registrable(&host)?;
    for p in PLATFORMS {
        if !r.prefix.is_empty()
            && p.genuine
                .iter()
                .any(|g| r.prefix == *g || r.prefix.ends_with(&format!(".{g}")))
        {
            return Some(Imitation {
                brand: p.name,
                kind: Kind::EmbeddedDomain,
            });
        }
    }
    let name = parts(&r.name);
    let prefix = parts(&r.prefix);
    for p in PLATFORMS {
        if let Some(hit) = platform_word(p, &name, &name) {
            // written exactly as the platform word, or only equal once look-alikes are folded
            let exact = p
                .distinctive
                .iter()
                .chain(p.ordinary)
                .any(|w| *w == hit.raw);
            let kind = if exact {
                Kind::NameWord
            } else {
                Kind::Confusable
            };
            return Some(Imitation {
                brand: p.name,
                kind,
            });
        }
    }
    let name_is_meeting = name
        .iter()
        .any(|c| MEETING_WORDS.iter().any(|w| c.folded == skeleton(w)));
    if name_is_meeting {
        let all: Vec<Part> = parts(&format!("{}.{}", r.prefix, r.name));
        for p in PLATFORMS {
            if platform_word(p, &prefix, &all).is_some() {
                return Some(Imitation {
                    brand: p.name,
                    kind: Kind::SubdomainWord,
                });
            }
        }
    }
    None
}

pub struct MeetingLookalike;

impl Rule for MeetingLookalike {
    fn code(&self) -> &'static str {
        "NET_MEETING_LOOKALIKE"
    }

    fn evaluate(&self, ctx: &RuleContext<'_>, cfg: &RuleConfig) -> Option<Hit> {
        let allow = cfg.param_domains("allow_domains");
        let mut found: Vec<(String, Imitation, HostSource)> = ctx
            .hosts()
            .into_iter()
            .filter_map(|(h, src)| imitation_with(&h, &allow).map(|i| (display_host(&h), i, src)))
            .collect();
        found.sort_by(|a, b| a.0.cmp(&b.0));
        found.dedup_by(|a, b| a.0 == b.0);
        let (host, imit, src) = found.first()?;
        Some(Hit {
            explanation: format!(
                "{} {host}이(가) 회의 플랫폼 {}을(를) 사칭 ({})",
                HostSource::label([*src]),
                imit.brand,
                imit.kind.describe()
            ),
            evidence: json!({
                "matches": found
                    .iter()
                    .take(MAX_REPORTED)
                    .map(|(h, i, s)| json!({
                        "host": h, "platform": i.brand, "kind": i.kind.as_str(), "source": s.as_str(),
                    }))
                    .collect::<Vec<_>>(),
            }),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn kind(host: &str) -> Option<Kind> {
        imitation(host).map(|i| i.kind)
    }

    #[test]
    fn the_kind_of_imitation_is_recorded() {
        assert_eq!(kind("zoom.us.join-call.top"), Some(Kind::EmbeddedDomain));
        assert_eq!(
            kind("us05web.zoom.us.evil.example"),
            Some(Kind::EmbeddedDomain)
        );
        assert_eq!(kind("z00m-meeting.com"), Some(Kind::Confusable));
        assert_eq!(kind("zoorn-meetings.net"), Some(Kind::Confusable));
        assert_eq!(kind("xn--zm-meeting-evia.com"), Some(Kind::Confusable)); // Cyrillic о
        assert_eq!(kind("zoom-us.online"), Some(Kind::NameWord));
        assert_eq!(kind("microsoft-teams.download"), Some(Kind::NameWord));
        assert_eq!(kind("zoom.meeting-join.top"), Some(Kind::SubdomainWord));
    }

    #[test]
    fn ordinary_words_need_a_meeting_word_or_the_vendor() {
        assert!(imitation("dream-teams.co").is_none());
        assert!(imitation("teams-meeting.live").is_some());
        // "meet" is the meeting word itself, so Meet needs Google's name next to it
        assert!(imitation("meet-online.app").is_none());
        assert!(imitation("meet-google.us").is_some());
        // a platform word in a subdomain counts only under a meeting-themed name
        assert!(imitation("zoom.acme-corp.com").is_none());
        assert!(imitation("zoom.meeting-join.top").is_some());
    }

    #[test]
    fn rule_reads_links_and_the_sender_domain_and_honours_allow_domains() {
        use crate::detection::{DomainChecks, Engine, IocSet, RuleContext};
        use crate::domain::SnapshotInput;
        use std::collections::HashMap;

        let eval = |urls: &[&str], sender: Option<&str>, engine: &Engine| {
            let snapshot = SnapshotInput {
                sender_email_domain: sender.map(str::to_string),
                ..Default::default()
            };
            let urls: Vec<String> = urls.iter().map(|u| u.to_string()).collect();
            engine.evaluate(&RuleContext {
                now: chrono::Utc::now(),
                contact_at: None,
                handle: "x",
                snapshot: &snapshot,
                request_types: &[],
                attachments_received: false,
                urls: &urls,
                iocs: &IocSet::default(),
                image_hash_seen_elsewhere: false,
                messages: &[],
                template_reuse_accounts: 0,
                domain_checks: &DomainChecks::new(),
            })
        };
        let engine = Engine::with_defaults();
        let e = eval(&["https://us05web-zoom.us/j/8812?pwd=x"], None, &engine);
        let s = e
            .signals
            .iter()
            .find(|s| s.rule == "NET_MEETING_LOOKALIKE")
            .expect("fires");
        assert_eq!(s.contribution, 35.0);
        assert_eq!(s.evidence["matches"][0]["platform"], "Zoom");
        assert_eq!(s.evidence["matches"][0]["source"], "LINK");

        let e = eval(&[], Some("teams-meeting.live"), &engine);
        let s = e
            .signals
            .iter()
            .find(|s| s.rule == "NET_MEETING_LOOKALIKE")
            .expect("fires on the sender domain");
        assert_eq!(s.evidence["matches"][0]["source"], "SENDER_EMAIL");

        // the genuine platforms never fire
        let e = eval(
            &[
                "https://acme.zoom.us/j/1",
                "https://teams.microsoft.com/l/x",
            ],
            None,
            &engine,
        );
        assert!(e.signals.iter().all(|s| s.rule != "NET_MEETING_LOOKALIKE"));

        // a deployment's own meeting host can be allowed
        let mut cfg = crate::detection::spec_for("NET_MEETING_LOOKALIKE")
            .unwrap()
            .default_config();
        cfg.params = serde_json::json!({ "allow_domains": ["zoom-us.online"] });
        let allowed = Engine::new(&HashMap::from([("NET_MEETING_LOOKALIKE".to_string(), cfg)]));
        let e = eval(&["https://zoom-us.online/j/1"], None, &allowed);
        assert!(e.signals.iter().all(|s| s.rule != "NET_MEETING_LOOKALIKE"));
    }
}
