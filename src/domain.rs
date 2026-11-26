use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::error::AppError;

/// Declares a string-backed enum that serialises to the same literal Postgres uses.
/// Values are always bound as text and cast in SQL (`$1::text::platform_type`).
macro_rules! text_enum {
    ($(#[$meta:meta])* $name:ident { $($variant:ident => $text:literal),+ $(,)? }) => {
        $(#[$meta])*
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
        pub enum $name {
            $( #[serde(rename = $text)] $variant ),+
        }

        impl $name {
            pub fn as_str(&self) -> &'static str {
                match self { $( Self::$variant => $text ),+ }
            }

            pub fn parse(s: &str) -> Option<Self> {
                match s { $( $text => Some(Self::$variant), )+ _ => None }
            }
        }
    };
}

text_enum!(Platform {
    Linkedin => "LINKEDIN",
    Github => "GITHUB",
    Telegram => "TELEGRAM",
    X => "X",
    Discord => "DISCORD",
    Email => "EMAIL",
    Kakao => "KAKAO",
    Other => "OTHER",
});

text_enum!(RequestType {
    JobOffer => "JOB_OFFER",
    CodingTest => "CODING_TEST",
    Investment => "INVESTMENT",
    Collab => "COLLAB",
    FileInstall => "FILE_INSTALL",
    LinkClick => "LINK_CLICK",
    ChannelMove => "CHANNEL_MOVE",
    VideoCallAvoid => "VIDEO_CALL_AVOID",
    // Call context (migration 0011). A real meeting platform can carry a fake participant, so
    // what matters is what was *asked* on the call, not how convincing the face looked.
    // Asked to allow remote control or install a remote-access tool (AnyDesk, TeamViewer, ...).
    RemoteControl => "REMOTE_CONTROL",
    // Asked to share the screen. Routine in live-coding interviews: recorded, not scored alone.
    ScreenShare => "SCREEN_SHARE",
    // The other requests in this report were made during a video call (or right after it).
    DuringCall => "DURING_CALL",
    // Pushed into a call without notice or with urgency ("jump on a call now").
    UnscheduledCall => "UNSCHEDULED_CALL",
    Other => "OTHER",
});

text_enum!(
    /// Declaration order matters: it defines `Ord` (Low < Medium < High < Critical).
    RiskLevel {
        Low => "LOW",
        Medium => "MEDIUM",
        High => "HIGH",
        Critical => "CRITICAL",
    }
);

text_enum!(CaseVerdict {
    TruePositive => "TRUE_POSITIVE",
    FalsePositive => "FALSE_POSITIVE",
    Undetermined => "UNDETERMINED",
});

text_enum!(
    /// Declaration order matters: Member < Analyst < Admin.
    Role {
        Member => "MEMBER",
        Analyst => "ANALYST",
        Admin => "ADMIN",
    }
);

impl Role {
    /// Case review (voting on a verdict and reopening a closed case for re-review) is the
    /// analysts' job alone. An admin manages the system (rules, IOCs, jobs, audit logs) and
    /// reads cases, but does not judge them: whoever can see the audit log and change the rules
    /// should not also be a vote, and reopening is a reviewer's call, not a manager's.
    pub fn require_reviewer(self) -> Result<(), AppError> {
        if self == Role::Analyst {
            Ok(())
        } else {
            Err(AppError::denied(
                "only analysts review cases: admins can neither vote nor reopen a case",
            ))
        }
    }

    pub fn is_reviewer(self) -> bool {
        self == Role::Analyst
    }

    pub fn require(self, min: Role) -> Result<(), AppError> {
        if self >= min {
            Ok(())
        } else {
            Err(AppError::Forbidden)
        }
    }
}

/// Profile facts as observed by the reporter at report time.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SnapshotInput {
    pub account_created_at: Option<DateTime<Utc>>,
    pub followers_count: Option<i32>,
    pub following_count: Option<i32>,
    pub post_count: Option<i32>,
    pub bio_text: Option<String>,
    pub claimed_company: Option<String>,
    pub claimed_title: Option<String>,
    pub claimed_location: Option<String>,
    /// Perceptual hash of the profile picture, computed client-side or by a collector.
    pub profile_image_hash: Option<String>,
    /// Domain of the e-mail address the contact wrote from (`recruiter@acme-corp.com` →
    /// `acme-corp.com`). Only the domain is kept: a full address may be sent for convenience, but
    /// the part before `@` is dropped on input (see [`CreateReport::normalize`]).
    #[serde(default)]
    pub sender_email_domain: Option<String>,
    /// The official domain of the company the contact claims to work for, as stated by the
    /// contact (signature, profile) or looked up by the reporter.
    #[serde(default)]
    pub claimed_company_domain: Option<String>,
    /// Where `claimed_company_domain` came from. A domain the contact named proves nothing on its
    /// own (an attacker names their own look-alike); one the reporter looked up on the company's
    /// official site does. Shown in the evidence of the identity rules; it does not change scores.
    #[serde(default)]
    pub claimed_company_domain_source: Option<DomainSource>,
}

text_enum!(
    /// Provenance of `claimed_company_domain`: `VERIFIED` = the reporter checked it on the
    /// company's official website; `CONTACT` = as stated by the contact (signature, profile,
    /// message).
    DomainSource {
        Verified => "VERIFIED",
        Contact => "CONTACT",
    }
);

/// The domain of an e-mail address or a bare domain, normalised like rule domain lists.
/// `None` for empty input; `Err` for something that is not a domain.
fn domain_field(raw: &Option<String>, field: &str) -> Result<Option<String>, AppError> {
    let Some(raw) = raw.as_deref().map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(None);
    };
    if raw.len() > 320 {
        return Err(AppError::bad_request(format!(
            "snapshot.{field} is too long"
        )));
    }
    let domain = raw.rsplit_once('@').map_or(raw, |(_, d)| d);
    crate::detection::normalize_domain(domain)
        .map(Some)
        .ok_or_else(|| AppError::bad_request(format!("snapshot.{field} must be a domain")))
}

#[derive(Debug, Clone, Deserialize)]
pub struct CreateReport {
    pub platform: Platform,
    pub handle: String,
    pub profile_url: Option<String>,
    pub channel: Platform,
    pub first_contact_at: Option<DateTime<Utc>>,
    pub summary: String,
    #[serde(default)]
    pub request_types: Vec<RequestType>,
    #[serde(default)]
    pub attachments_received: bool,
    pub action_taken: Option<String>,
    #[serde(default)]
    pub urls: Vec<String>,
    #[serde(default)]
    pub snapshot: SnapshotInput,
    /// The conversation, filed together with the report (in order). Stored like
    /// `POST /reports/:id/messages`, but before the first evaluation, so that evaluation already
    /// sees it (a member cannot ask for a reassessment).
    #[serde(default)]
    pub messages: Vec<NewMessage>,
}

/// Most messages one report may hold (the report form and `POST /reports/:id/messages` alike).
pub const MAX_MESSAGES_PER_REPORT: usize = 200;

/// One message of the reported conversation.
#[derive(Debug, Clone, Deserialize)]
pub struct NewMessage {
    /// `INBOUND` (from the contact, the default) or `OUTBOUND` (from the reporter).
    #[serde(default = "inbound")]
    pub direction: String,
    pub body: String,
    pub sent_at: Option<DateTime<Utc>>,
}

fn inbound() -> String {
    "INBOUND".to_string()
}

impl NewMessage {
    /// Checks the fields and upper-cases the direction.
    pub fn normalize(&mut self) -> Result<(), AppError> {
        self.direction = self.direction.trim().to_uppercase();
        if self.direction != "INBOUND" && self.direction != "OUTBOUND" {
            return Err(AppError::bad_request(
                "direction must be INBOUND or OUTBOUND",
            ));
        }
        check_text_bounds(&self.body, "body", 1, 10_000)
    }
}

/// Validates a bounded text field: rejects NUL bytes, checks character count (with an O(1) byte
/// pre-check so multi-megabyte payloads never scan characters), and checks optional emptiness.
pub(crate) fn check_text_bounds(
    raw: &str,
    field: &str,
    min_chars: usize,
    max_chars: usize,
) -> Result<(), AppError> {
    if raw.contains('\0') {
        return Err(AppError::bad_request(format!(
            "{field} contains invalid characters"
        )));
    }
    let trimmed = raw.trim();
    if min_chars > 0 && trimmed.is_empty() {
        return Err(AppError::bad_request(format!(
            "{field} must be {min_chars}-{max_chars} characters"
        )));
    }
    let len_chars = if raw.len() > max_chars.saturating_mul(4) {
        max_chars + 1
    } else {
        raw.chars().count()
    };
    if len_chars < min_chars || len_chars > max_chars {
        return Err(AppError::bad_request(if min_chars > 0 {
            format!("{field} must be {min_chars}-{max_chars} characters")
        } else {
            format!("{field} must be at most {max_chars} characters")
        }));
    }
    Ok(())
}

impl CreateReport {
    pub fn validate(&self) -> Result<(), AppError> {
        check_text_bounds(&self.handle, "handle", 1, 300)?;
        if self.handle.chars().any(char::is_control) {
            return Err(AppError::bad_request("handle contains invalid characters"));
        }
        check_text_bounds(&self.summary, "summary", 1, 5000)?;
        if let Some(u) = self
            .profile_url
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            check_text_bounds(u, "profile_url", 1, 2048)?;
            if u.chars().any(char::is_control) {
                return Err(AppError::bad_request(
                    "profile_url contains invalid characters",
                ));
            }
            let ok = url::Url::parse(u)
                .ok()
                .is_some_and(|p| matches!(p.scheme(), "http" | "https") && p.host_str().is_some());
            if !ok {
                return Err(AppError::bad_request("profile_url must be an http(s) url"));
            }
        }
        if let Some(a) = self.action_taken.as_deref() {
            check_text_bounds(a, "action_taken", 0, 2000)?;
        }
        if self.urls.len() > 20 {
            return Err(AppError::bad_request("at most 20 urls"));
        }
        for u in &self.urls {
            check_text_bounds(u, "url", 1, 2048)?;
            if u.chars().any(char::is_control) {
                return Err(AppError::bad_request("url contains invalid characters"));
            }
        }
        if self.request_types.len() > 16 {
            return Err(AppError::bad_request("too many request_types"));
        }
        if let Some(b) = self.snapshot.bio_text.as_deref() {
            check_text_bounds(b, "snapshot.bio_text", 0, 5000)?;
        }
        for (val, name) in [
            (
                self.snapshot.claimed_company.as_deref(),
                "snapshot.claimed_company",
            ),
            (
                self.snapshot.claimed_title.as_deref(),
                "snapshot.claimed_title",
            ),
            (
                self.snapshot.claimed_location.as_deref(),
                "snapshot.claimed_location",
            ),
        ] {
            if let Some(s) = val {
                check_text_bounds(s, name, 0, 300)?;
            }
        }
        if let Some(h) = self.snapshot.profile_image_hash.as_deref() {
            check_text_bounds(h, "snapshot.profile_image_hash", 0, 256)?;
            if h.chars().any(char::is_control) {
                return Err(AppError::bad_request(
                    "snapshot.profile_image_hash contains invalid characters",
                ));
            }
        }
        for n in [
            self.snapshot.followers_count,
            self.snapshot.following_count,
            self.snapshot.post_count,
        ]
        .into_iter()
        .flatten()
        {
            if n < 0 {
                return Err(AppError::bad_request("counts must not be negative"));
            }
        }
        Ok(())
    }

    /// Validates the report and normalises the sender-identity fields in place:
    /// both domains are reduced to their normalised domain (never the full address), and for an
    /// `EMAIL` contact the sender domain defaults to the domain of the handle.
    pub fn normalize(&mut self) -> Result<(), AppError> {
        self.validate()?;
        if self.messages.len() > MAX_MESSAGES_PER_REPORT {
            return Err(AppError::bad_request(format!(
                "at most {MAX_MESSAGES_PER_REPORT} messages"
            )));
        }
        for m in &mut self.messages {
            m.normalize()?;
        }
        self.profile_url = self
            .profile_url
            .take()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        self.action_taken = self
            .action_taken
            .take()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        self.snapshot.profile_image_hash = self
            .snapshot
            .profile_image_hash
            .take()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        self.urls = self
            .urls
            .iter()
            .map(|u| u.trim().to_string())
            .filter(|u| !u.is_empty())
            .collect();
        if self.snapshot.sender_email_domain.is_none() && self.platform == Platform::Email {
            if let Some((_, d)) = self.handle.trim().rsplit_once('@') {
                self.snapshot.sender_email_domain = Some(d.to_string());
            }
        }
        self.snapshot.sender_email_domain =
            domain_field(&self.snapshot.sender_email_domain, "sender_email_domain")?;
        self.snapshot.claimed_company_domain = domain_field(
            &self.snapshot.claimed_company_domain,
            "claimed_company_domain",
        )?;
        if self.snapshot.claimed_company_domain_source.is_some()
            && self.snapshot.claimed_company_domain.is_none()
        {
            return Err(AppError::bad_request(
                "snapshot.claimed_company_domain_source needs snapshot.claimed_company_domain",
            ));
        }
        Ok(())
    }

    /// Explicit urls plus any http(s) urls in the summary and the messages, de-duplicated.
    pub fn all_urls(&self) -> Vec<String> {
        let mut urls = self.urls.clone();
        urls.extend(extract_urls(&self.summary));
        for m in &self.messages {
            urls.extend(extract_urls(&m.body));
        }
        urls.sort();
        urls.dedup();
        urls
    }
}

/// Canonical form used for the `(platform, handle)` unique key.
pub fn normalize_handle(handle: &str) -> String {
    handle
        .trim()
        .trim_start_matches('@')
        .trim_end_matches('/')
        .to_lowercase()
}

pub fn extract_urls(text: &str) -> Vec<String> {
    let is_wrapper = |c: char| matches!(c, '(' | '[' | '<' | '"' | '\'');
    let is_trailing = |c: char| {
        matches!(
            c,
            '.' | ',' | ';' | ':' | '!' | '?' | ')' | ']' | '>' | '"' | '\''
        )
    };
    text.split_whitespace()
        .filter_map(|t| {
            let trimmed = t
                .trim_start_matches(is_wrapper)
                .trim_end_matches(is_trailing);
            if trimmed
                .get(..7)
                .is_some_and(|p| p.eq_ignore_ascii_case("http://"))
            {
                Some(format!("http://{}", &trimmed[7..]))
            } else if trimmed
                .get(..8)
                .is_some_and(|p| p.eq_ignore_ascii_case("https://"))
            {
                Some(format!("https://{}", &trimmed[8..]))
            } else {
                None
            }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn report(platform: &str, handle: &str, snapshot: serde_json::Value) -> CreateReport {
        serde_json::from_value(serde_json::json!({
            "platform": platform, "handle": handle, "channel": "EMAIL",
            "summary": "contact", "snapshot": snapshot,
        }))
        .unwrap()
    }

    #[test]
    fn sender_identity_keeps_only_the_domain() {
        let mut r = report(
            "LINKEDIN",
            "someone",
            serde_json::json!({
                "sender_email_domain": "Jane.Doe@Acme-Corp.com",
                "claimed_company_domain": "https://www.acme-corp.com/",
            }),
        );
        r.normalize().unwrap();
        assert_eq!(
            r.snapshot.sender_email_domain.as_deref(),
            Some("acme-corp.com")
        );
        assert_eq!(
            r.snapshot.claimed_company_domain.as_deref(),
            Some("www.acme-corp.com")
        );
        // the local part never survives normalisation
        assert!(!format!("{:?}", r.snapshot).contains("jane"));
    }

    #[test]
    fn email_contacts_take_the_sender_domain_from_the_handle() {
        let mut r = report("EMAIL", "hr@acme-c0rp.com", serde_json::json!({}));
        r.normalize().unwrap();
        assert_eq!(
            r.snapshot.sender_email_domain.as_deref(),
            Some("acme-c0rp.com")
        );
        // an explicit value wins, and other platforms are not guessed from the handle
        let mut r = report("LINKEDIN", "a@b.example", serde_json::json!({}));
        r.normalize().unwrap();
        assert_eq!(r.snapshot.sender_email_domain, None);
    }

    #[test]
    fn invalid_sender_identity_is_rejected() {
        for bad in ["not a domain", "jane@", "acmecom", "@"] {
            let mut r = report(
                "LINKEDIN",
                "someone",
                serde_json::json!({ "sender_email_domain": bad }),
            );
            assert!(r.normalize().is_err(), "{bad} should be rejected");
        }
        let mut blank = report(
            "LINKEDIN",
            "someone",
            serde_json::json!({ "claimed_company_domain": "  " }),
        );
        blank.normalize().unwrap();
        assert_eq!(blank.snapshot.claimed_company_domain, None);
    }

    #[test]
    fn claimed_domain_source_is_validated() {
        let mut ok = report(
            "LINKEDIN",
            "someone",
            serde_json::json!({ "claimed_company_domain": "acme.com", "claimed_company_domain_source": "VERIFIED" }),
        );
        ok.normalize().unwrap();
        assert_eq!(
            ok.snapshot.claimed_company_domain_source,
            Some(DomainSource::Verified)
        );
        // a source without a domain is meaningless
        let mut orphan = report(
            "LINKEDIN",
            "someone",
            serde_json::json!({ "claimed_company_domain_source": "CONTACT" }),
        );
        assert!(orphan.normalize().is_err());
        // unknown values are rejected when the request is parsed
        assert!(serde_json::from_value::<CreateReport>(serde_json::json!({
            "platform": "LINKEDIN", "handle": "x", "channel": "EMAIL", "summary": "s",
            "snapshot": { "claimed_company_domain": "acme.com", "claimed_company_domain_source": "TRUST_ME" },
        }))
        .is_err());
    }

    #[test]
    fn handle_is_normalised() {
        assert_eq!(normalize_handle("  @Some-Handle/ "), "some-handle");
    }

    #[test]
    fn urls_are_extracted_from_free_text() {
        let urls = extract_urls("clone https://example.org/a/b.git, then see (HTTP://x.test/y).");
        assert_eq!(urls, vec!["https://example.org/a/b.git", "http://x.test/y"]);
    }

    #[test]
    fn report_bounds_reject_oversized_nul_and_bad_profile_urls() {
        let mut r = report("LINKEDIN", "someone", serde_json::json!({}));
        r.profile_url = Some("javascript:alert(1)".into());
        assert!(r.normalize().is_err());

        let mut r = report("LINKEDIN", "someone", serde_json::json!({}));
        r.snapshot.profile_image_hash = Some("a".repeat(300));
        assert!(r.normalize().is_err());

        let mut r = report("LINKEDIN", "someone", serde_json::json!({}));
        r.summary = "hello\0world".into();
        assert!(r.normalize().is_err());

        let mut r = report("LINKEDIN", "someone", serde_json::json!({}));
        r.urls = vec!["https://example.com/".to_string() + &"a".repeat(2100)];
        assert!(r.normalize().is_err());

        let mut r = report("LINKEDIN", "someone", serde_json::json!({}));
        r.summary = "가".repeat(5000);
        r.profile_url = Some("  https://linkedin.com/in/someone  ".into());
        r.normalize().unwrap();
        assert_eq!(
            r.profile_url.as_deref(),
            Some("https://linkedin.com/in/someone")
        );
    }

    #[test]
    fn enums_round_trip() {
        for l in [
            RiskLevel::Low,
            RiskLevel::Medium,
            RiskLevel::High,
            RiskLevel::Critical,
        ] {
            assert_eq!(RiskLevel::parse(l.as_str()), Some(l));
        }
        assert!(RiskLevel::Critical > RiskLevel::High);
        assert!(Role::Admin > Role::Analyst && Role::Analyst > Role::Member);
        let json = serde_json::to_string(&RequestType::FileInstall).unwrap();
        assert_eq!(json, "\"FILE_INSTALL\"");
    }

    #[test]
    fn role_requirements() {
        assert!(Role::Analyst.require(Role::Member).is_ok());
        assert!(Role::Member.require(Role::Analyst).is_err());
        assert!(Role::Analyst.require_reviewer().is_ok());
        assert!(Role::Admin.require_reviewer().is_err());
        assert!(Role::Member.require_reviewer().is_err());
    }
}
