//! Labeled corpus for `NET_LINK_DOMAIN_NEW`: links to domains the registry says were registered
//! shortly before the first contact (a lure's meeting page, repository or "assessment portal"),
//! next to links whose domain is old, unknown, or whose age says nothing (platforms, shorteners,
//! shared hosting, the sender's own domain, which `NET_DOMAIN_NEW` already scores).
//!
//! Registry answers are given here, as the rules only ever read stored answers.
//!
//! Same caveat as the other corpora: written by the people who wrote the rule. Known blind spots,
//! by design: an attacker on an old domain (bought after it expired, or a compromised site) and
//! pages on shared hosting are not caught by age; a genuine new site (a startup's careers page) is
//! flagged, which is why the rule stays below MEDIUM on its own.

use chrono::{DateTime, Duration, Utc};
use persona_guard::detection::{
    link_domains, lookup_domains, DomainCheck, DomainChecks, DomainStatus, Engine, Evaluation,
    IocSet, RuleContext, MAX_LINK_DOMAINS,
};
use persona_guard::domain::{RequestType, RiskLevel, SnapshotInput};

const RULE: &str = "NET_LINK_DOMAIN_NEW";

/// Registry answer: registered `days` days ago (`None` = registered, date not published).
fn registered(days: Option<i64>) -> DomainCheck {
    DomainCheck {
        status: DomainStatus::Registered,
        registered_at: days.map(|d| Utc::now() - Duration::days(d)),
        checked_at: Utc::now(),
    }
}

fn status(s: DomainStatus) -> DomainCheck {
    DomainCheck {
        status: s,
        registered_at: None,
        checked_at: Utc::now(),
    }
}

struct Case<'a> {
    name: &'a str,
    urls: &'a [&'a str],
    /// (registered domain, registry answer)
    registry: Vec<(&'a str, DomainCheck)>,
    sender_domain: Option<&'a str>,
    contact_days_ago: Option<i64>,
    request_types: &'a [RequestType],
}

impl Case<'_> {
    fn new<'a>(
        name: &'a str,
        urls: &'a [&'a str],
        registry: Vec<(&'a str, DomainCheck)>,
    ) -> Case<'a> {
        Case {
            name,
            urls,
            registry,
            sender_domain: None,
            contact_days_ago: None,
            request_types: &[],
        }
    }

    fn eval(&self) -> Evaluation {
        let snapshot = SnapshotInput {
            sender_email_domain: self.sender_domain.map(str::to_string),
            ..Default::default()
        };
        let urls: Vec<String> = self.urls.iter().map(|u| u.to_string()).collect();
        let checks: DomainChecks = self
            .registry
            .iter()
            .map(|(d, c)| (d.to_string(), c.clone()))
            .collect();
        let contact_at: Option<DateTime<Utc>> = self
            .contact_days_ago
            .map(|d| Utc::now() - Duration::days(d));
        Engine::with_defaults().evaluate(&RuleContext {
            now: Utc::now(),
            contact_at,
            handle: "contact",
            snapshot: &snapshot,
            request_types: self.request_types,
            attachments_received: false,
            urls: &urls,
            iocs: &IocSet::default(),
            image_hash_seen_elsewhere: false,
            messages: &[],
            template_reuse_accounts: 0,
            domain_checks: &checks,
        })
    }

    fn fires(&self) -> bool {
        self.eval().signals.iter().any(|s| s.rule == RULE)
    }
}

fn attacks() -> Vec<Case<'static>> {
    vec![
        Case::new(
            "fake meeting page",
            &["https://zoom-us.online/j/81234567"],
            vec![("zoom-us.online", registered(Some(9)))],
        ),
        Case::new(
            "repository on the lure's own domain",
            &["https://git.devassess-portal.com/acme/task.git"],
            vec![("devassess-portal.com", registered(Some(14)))],
        ),
        Case::new(
            "assessment portal",
            &["https://hr-assessment.io/start?c=1"],
            vec![("hr-assessment.io", registered(Some(3)))],
        ),
        Case::new(
            "document viewer",
            &["https://docsview-secure.net/f/123"],
            vec![("docsview-secure.net", registered(Some(25)))],
        ),
        Case::new(
            "subdomain of a new two-part-suffix domain",
            &["https://login.acme-careers.co.kr/apply"],
            vec![("acme-careers.co.kr", registered(Some(6)))],
        ),
        Case::new(
            "new domain next to genuine links",
            &[
                "https://www.linkedin.com/in/someone",
                "https://github.com/acme/task",
                "https://setup-helper.dev/install.sh",
            ],
            vec![("setup-helper.dev", registered(Some(2)))],
        ),
        Case::new(
            "just under the limit",
            &["https://interview-room.app/r/1"],
            vec![("interview-room.app", registered(Some(29)))],
        ),
        Case {
            // registered two days ago, but the contact started ten days ago: the page did not
            // even exist yet when the conversation began
            contact_days_ago: Some(10),
            ..Case::new(
                "registered after the first contact",
                &["https://offer-letter.site/view"],
                vec![("offer-letter.site", registered(Some(2)))],
            )
        },
    ]
}

fn benign() -> Vec<Case<'static>> {
    use DomainStatus::*;
    vec![
        Case::new(
            "established employer",
            &["https://www.acme-corp.com/careers"],
            vec![("acme-corp.com", registered(Some(4000)))],
        ),
        Case::new(
            "at the limit",
            &["https://interview-room.app/r/1"],
            vec![("interview-room.app", registered(Some(31)))],
        ),
        Case::new(
            "registry did not decide",
            &["https://unknown-tld.example/x"],
            vec![("unknown-tld.example", status(Unknown))],
        ),
        Case::new(
            "domain does not exist (dead link or typo): not this rule's call",
            &["https://no-such-site.com/x"],
            vec![("no-such-site.com", status(NotFound))],
        ),
        Case::new(
            "registered, date not published",
            &["https://quiet-registry.ch/x"],
            vec![("quiet-registry.ch", registered(None))],
        ),
        Case::new(
            "no stored answer (lookups disabled)",
            &["https://brand-new.com/x"],
            vec![],
        ),
        // Even with a "new" answer in the cache, these are never asked about or scored:
        Case::new(
            "trusted platform",
            &["https://github.com/acme/task"],
            vec![("github.com", registered(Some(1)))],
        ),
        Case::new(
            "trusted meeting host",
            &["https://us05web.zoom.us/j/123"],
            vec![("zoom.us", registered(Some(1)))],
        ),
        Case::new(
            "URL shortener: the destination is elsewhere",
            &["https://bit.ly/3xyzAbc"],
            vec![("bit.ly", registered(Some(1)))],
        ),
        Case::new(
            "shared hosting",
            &[
                "https://acme-task.vercel.app/",
                "https://someone.github.io/task",
            ],
            vec![
                ("vercel.app", registered(Some(1))),
                ("github.io", registered(Some(1))),
            ],
        ),
        Case::new("IP address link", &["http://203.0.113.9/payload"], vec![]),
        Case {
            // the sender's own domain: NET_DOMAIN_NEW scores it, not this rule
            sender_domain: Some("acme-c0rp.top"),
            ..Case::new(
                "link to the sender's own domain",
                &["https://careers.acme-c0rp.top/apply"],
                vec![("acme-c0rp.top", registered(Some(5)))],
            )
        },
    ]
}

#[test]
fn link_domain_corpus_is_classified_correctly() {
    let mut wrong = Vec::new();
    for c in attacks() {
        if !c.fires() {
            wrong.push(format!("MISSED  {}", c.name));
        }
    }
    for c in benign() {
        if c.fires() {
            wrong.push(format!("FALSE+  {}", c.name));
        }
    }
    assert!(wrong.is_empty(), "misclassified:\n{}", wrong.join("\n"));
}

#[test]
fn a_new_link_domain_alone_stays_low_and_adds_up_with_what_the_link_is_for() {
    // alone: noted for the reporter, no alert
    let alone = Case::new(
        "alone",
        &["https://hr-assessment.io/start"],
        vec![("hr-assessment.io", registered(Some(3)))],
    )
    .eval();
    assert_eq!(alone.level, RiskLevel::Low, "{:?}", alone.signals);

    // a meeting imitation on a 9-day-old domain: two independent facts, HIGH
    let meeting = attacks().remove(0).eval();
    let rules: Vec<&str> = meeting.signals.iter().map(|s| s.rule.as_str()).collect();
    assert!(rules.contains(&"NET_MEETING_LOOKALIKE"), "{rules:?}");
    assert!(rules.contains(&RULE), "{rules:?}");
    assert!(
        meeting.level >= RiskLevel::High,
        "{rules:?} {}",
        meeting.score
    );

    // an install request pointing at a 2-day-old domain: more than either alone
    let install = Case {
        request_types: &[RequestType::FileInstall],
        ..Case::new(
            "install",
            &["https://setup-helper.dev/install.sh"],
            vec![("setup-helper.dev", registered(Some(2)))],
        )
    }
    .eval();
    assert!(install.level >= RiskLevel::Medium, "{:?}", install.signals);
}

#[test]
fn evidence_names_the_domain_its_hosts_and_its_age() {
    let e = attacks().remove(1).eval();
    let s = e.signals.iter().find(|s| s.rule == RULE).unwrap();
    assert!(
        s.explanation.contains("devassess-portal.com"),
        "{}",
        s.explanation
    );
    assert!(s.explanation.contains("등록 14일"), "{}", s.explanation);
    let d = &s.evidence["domains"][0];
    assert_eq!(d["hosts"], serde_json::json!(["git.devassess-portal.com"]));
    assert_eq!(d["domain_age_days"], 14);
    assert_eq!(s.evidence["limit_days"], 30);
}

#[test]
fn only_link_domains_whose_age_means_something_are_looked_up() {
    let snapshot = SnapshotInput {
        sender_email_domain: Some("mail.acme-c0rp.top".into()),
        ..Default::default()
    };
    let urls: Vec<String> = [
        "https://careers.acme-c0rp.top/apply", // identity domain: asked about once, as identity
        "https://github.com/acme/task",
        "https://lnkd.in/abc",
        "https://acme.github.io/",
        "https://zoom-us.online/j/1",
        "https://www.zoom-us.online/j/2", // same registered domain
        "http://203.0.113.9/x",
        "https://docs.devassess-portal.com/a",
    ]
    .iter()
    .map(|s| s.to_string())
    .collect();
    assert_eq!(
        link_domains(&urls, &snapshot),
        vec!["zoom-us.online", "devassess-portal.com"]
    );
    assert_eq!(
        lookup_domains(&snapshot, &urls),
        vec!["acme-c0rp.top", "zoom-us.online", "devassess-portal.com"]
    );

    // a pasted wall of links does not turn into a wall of registry requests
    let many: Vec<String> = (0..50).map(|i| format!("https://site{i}.com/")).collect();
    assert_eq!(
        link_domains(&many, &SnapshotInput::default()).len(),
        MAX_LINK_DOMAINS
    );
}
