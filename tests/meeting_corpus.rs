//! Labeled host corpus for `NET_MEETING_LOOKALIKE`: links that imitate a video-meeting or
//! scheduling platform ("your Zoom is outdated, install the update from ..."), next to genuine
//! platform hosts and innocent domains that share a word with a platform name.
//!
//! Fake-interview lures increasingly send the candidate to a meeting page that asks for a plugin,
//! a driver "fix" or a pasted command. The platform names are short (`zoom`, `meet`, `teams`), so
//! the generic look-alike test (`lookalike::classify`) ignores them on purpose; this rule uses a
//! built-in brand list instead and needs no configuration.
//!
//! Same caveat as the conversation corpus: written by the people who wrote the rule. Unseen probes
//! are recorded below as they are run.
//!
//! * Probe 7 (22 hosts written after the rule, not tuned against): 10/12 imitations caught, 2/10
//!   innocent hosts flagged. Misses: an extra letter (`zooom-us.com`; no edit distance on purpose,
//!   short names have too many neighbours) and an unknown compound (`skypecall.download`). False
//!   positives: `zoom-lens-review.com` ("zoom" is also a camera word) and `the-teams-app.com`
//!   ("app" counts as a meeting word). Both are links an analyst dismisses at a glance, and
//!   `allow_domains` silences a recurring one; tightening either list costs recall elsewhere.

use persona_guard::detection::meeting::imitation;

const FAKES: &[(&str, &str)] = &[
    // (host, brand it imitates)
    ("zoom-us.online", "Zoom"),
    ("us05web-zoom.us", "Zoom"),
    ("zoom.us.join-call.top", "Zoom"),
    ("z00m-meeting.com", "Zoom"),
    ("zoorn-meetings.net", "Zoom"),
    ("zoommeeting.app", "Zoom"),
    ("zoom-update.example", "Zoom"),
    ("zoom.meeting-join.top", "Zoom"),
    ("teams-meeting.live", "Microsoft Teams"),
    ("meet-teams-online.com", "Microsoft Teams"),
    ("msteams-download.com", "Microsoft Teams"),
    ("microsoft-teams.download", "Microsoft Teams"),
    ("teams.microsoft.com.meeting-join.site", "Microsoft Teams"),
    ("meet-google.us", "Google Meet"),
    ("googlemeet.live", "Google Meet"),
    ("meet.google.com.verify-session.xyz", "Google Meet"),
    ("gmeet-invite.com", "Google Meet"),
    ("webex-download.net", "Webex"),
    ("skype-meet.app", "Skype"),
    ("gotomeeting-app.com", "GoTo Meeting"),
    ("calendly-invite.com", "Calendly"),
    // Cyrillic о in "zoom", arriving as punycode in a URL host
    ("xn--zm-meeting-evia.com", "Zoom"),
];

const GENUINE_OR_INNOCENT: &[&str] = &[
    // the platforms themselves, vanity and regional subdomains included
    "zoom.us",
    "us05web.zoom.us",
    "acme.zoom.us",
    "zoom.com",
    "zoomgov.com",
    "teams.microsoft.com",
    "teams.live.com",
    "www.microsoft.com",
    "meet.google.com",
    "calendar.google.com",
    "acme.webex.com",
    "www.webex.com",
    "join.skype.com",
    "global.gotomeeting.com",
    "app.goto.com",
    "calendly.com",
    // other companies whose names share a word with a platform
    "zoominfo.com",
    "teamsnap.com",
    "meetup.com",
    "dream-teams.co",
    "teams.acme-corp.com",
    "zoom.acme-corp.com",
    "meet-the-team.acme-corp.com",
    "webexample.org",
    "skyper.com",
    "google-analytics.com",
    "careers.acme-corp.com",
];

#[test]
fn meeting_hosts_are_classified_correctly() {
    let mut wrong = Vec::new();
    for (host, brand) in FAKES {
        match imitation(host) {
            Some(i) if i.brand == *brand => {}
            Some(i) => wrong.push(format!("WRONG BRAND {host}: {} (want {brand})", i.brand)),
            None => wrong.push(format!("MISSED      {host}")),
        }
    }
    for host in GENUINE_OR_INNOCENT {
        if let Some(i) = imitation(host) {
            wrong.push(format!(
                "FALSE+      {host}: {} ({})",
                i.brand,
                i.kind.as_str()
            ));
        }
    }
    for w in &wrong {
        println!("  {w}");
    }
    assert!(
        wrong.is_empty(),
        "misclassified hosts:\n{}",
        wrong.join("\n")
    );
}
