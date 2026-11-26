//! Randomized hosts for `NET_MEETING_LOOKALIKE`.
//!
//! `meeting_corpus.rs` is a fixed list: it shows the rule handles the hosts someone thought of.
//! This test builds different hosts on every run from the rule's own contract and checks all of
//! them, so a change that only keeps the listed examples working is caught sooner or later:
//!
//! * a genuine platform domain used as a subdomain of someone else's domain is an imitation;
//! * a platform's distinctive word in the registered name is an imitation of that platform;
//! * anything under a genuine platform domain is genuine, whatever its subdomain says;
//! * a host made of ordinary and meeting words, without a platform word, is nobody's imitation.
//!
//! `PG_TEST_SEED=<n>` replays a run; a failure prints its seed. A host this test rejects is a
//! finding: add it to `meeting_corpus.rs` (as a fake or as innocent) once it is understood.

use persona_guard::detection::meeting::imitation;
use persona_guard::testseed::{seed, Rng};

/// (genuine domain, brands it may be reported as: some domains belong to two platforms)
const GENUINE: &[(&str, &[&str])] = &[
    ("zoom.us", &["Zoom"]),
    ("zoom.com", &["Zoom"]),
    ("zoomgov.com", &["Zoom"]),
    ("microsoft.com", &["Microsoft Teams", "Skype"]),
    ("live.com", &["Microsoft Teams", "Skype"]),
    ("office.com", &["Microsoft Teams"]),
    ("google.com", &["Google Meet"]),
    ("webex.com", &["Webex"]),
    ("skype.com", &["Microsoft Teams", "Skype"]),
    ("gotomeeting.com", &["GoTo Meeting"]),
    ("goto.com", &["GoTo Meeting"]),
    ("whereby.com", &["Whereby"]),
    ("calendly.com", &["Calendly"]),
];

/// (word no one else uses in a host, platform)
const DISTINCTIVE: &[(&str, &str)] = &[
    ("zoom", "Zoom"),
    ("zoommeeting", "Zoom"),
    ("zoomcall", "Zoom"),
    ("msteams", "Microsoft Teams"),
    ("microsoftteams", "Microsoft Teams"),
    ("teamsmeeting", "Microsoft Teams"),
    ("gmeet", "Google Meet"),
    ("googlemeet", "Google Meet"),
    ("webex", "Webex"),
    ("skype", "Skype"),
    ("gotomeeting", "GoTo Meeting"),
    ("whereby", "Whereby"),
    ("jitsi", "Jitsi"),
    ("calendly", "Calendly"),
];

/// Words that name no platform. Some are the rule's meeting words: on their own they prove nothing.
const NEUTRAL: &[&str] = &[
    "acme",
    "corp",
    "careers",
    "portal",
    "secure",
    "talent",
    "hiring",
    "global",
    "partners",
    "studio",
    "labs",
    "verify",
    "login",
    "recruit",
    "staffing",
    "join",
    "call",
    "invite",
    "session",
    "interview",
    "update",
    "download",
    "online",
    "video",
    "room",
];

const TLDS: &[&str] = &[
    "com", "net", "org", "top", "site", "xyz", "online", "app", "io",
];

fn neutral_name(rng: &mut Rng) -> String {
    let n = 1 + rng.below(3);
    let mut words: Vec<String> = (0..n).map(|_| rng.pick(NEUTRAL).to_string()).collect();
    if rng.below(3) == 0 {
        words.push(format!("{}", rng.below(1000)));
    }
    words.join("-")
}

#[test]
fn generated_hosts_follow_the_rule() {
    let seed = seed();
    let mut rng = Rng::new(seed);
    let mut wrong = Vec::new();
    for _ in 0..500 {
        let tld = rng.pick(TLDS);

        // 1. a genuine platform domain embedded in front of somebody else's domain
        let (domain, brands) = rng.pick(GENUINE);
        let sub = if rng.below(2) == 0 { "" } else { "us05web." };
        let host = format!("{sub}{domain}.{}.{tld}", neutral_name(&mut rng));
        match imitation(&host) {
            Some(i) if brands.contains(&i.brand) => {}
            Some(i) => wrong.push(format!("WRONG BRAND {host}: {} (want {brands:?})", i.brand)),
            None => wrong.push(format!("MISSED      {host}")),
        }

        // 2. a distinctive platform word in the registered name
        let (word, brand) = rng.pick(DISTINCTIVE);
        let host = match rng.below(3) {
            0 => format!("{word}-{}.{tld}", neutral_name(&mut rng)),
            1 => format!("{}-{word}.{tld}", neutral_name(&mut rng)),
            _ => format!("{}-{word}-{}.{tld}", rng.pick(NEUTRAL), rng.pick(NEUTRAL)),
        };
        match imitation(&host) {
            Some(i) if i.brand == *brand => {}
            Some(i) => wrong.push(format!("WRONG BRAND {host}: {} (want {brand})", i.brand)),
            None => wrong.push(format!("MISSED      {host}")),
        }

        // 3. anything under a genuine platform domain
        let (domain, _) = rng.pick(GENUINE);
        let host = match rng.below(3) {
            0 => domain.to_string(),
            1 => format!("{}.{domain}", neutral_name(&mut rng)),
            _ => format!("{}.{}.{domain}", rng.pick(NEUTRAL), neutral_name(&mut rng)),
        };
        if let Some(i) = imitation(&host) {
            wrong.push(format!("FALSE+      {host}: {} (genuine)", i.brand));
        }

        // 4. ordinary and meeting words only, in the name and in a subdomain
        let host = match rng.below(2) {
            0 => format!("{}.{tld}", neutral_name(&mut rng)),
            _ => format!(
                "{}.{}.{tld}",
                neutral_name(&mut rng),
                neutral_name(&mut rng)
            ),
        };
        if let Some(i) = imitation(&host) {
            wrong.push(format!(
                "FALSE+      {host}: {} (no platform word)",
                i.brand
            ));
        }
    }
    wrong.sort();
    wrong.dedup();
    assert!(
        wrong.is_empty(),
        "seed {seed}: {} generated hosts misclassified (replay with PG_TEST_SEED={seed}):\n{}",
        wrong.len(),
        wrong.join("\n")
    );
}
