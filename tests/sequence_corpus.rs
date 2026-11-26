//! Labeled conversation corpus for `SEQ_GROOMING_TO_PAYLOAD` (channel move → payload, with
//! rapport optional; see `chain_fires`).
//!
//! `ATTACKS` are shaped like known social-engineering lures (fake recruiter / "take-home test" /
//! fake-interview-tool fixes), including common obfuscations. `BENIGN` are honest conversations,
//! chosen to contain the words a naive keyword matcher trips on. The test prints precision/recall
//! and every misclassified case, then requires a perfect score so regressions are visible.
//!
//! When you add a rule tweak, add the conversation that motivated it here first.
//!
//! Caveat: this corpus was written by the same people who tuned the rule, so a perfect score here
//! overstates real-world accuracy. A probe with 12 unseen phrasings scored 5/6 attacks caught and
//! 2/6 benign conversations flagged. Both false positives are now regression cases below and were
//! reduced by rule changes (not by deleting the cases):
//!
//! * a recruiter linking their own company domain next to "download" — a plain https host no longer
//!   counts for "download"; the link must be a shortener, IP, `http://`, punycode or a cheap TLD;
//! * a colleague sharing a `github.com` repository link — a code-host link now needs an action
//!   word ("clone", "run", "실행"...) in the same message.
//!
//! The price is recall on one shape: "download <file> from an ordinary https site" with no
//! executable extension and no "run it". Text alone still cannot separate every honest message from
//! an attack, so this rule only adds a weighted signal and a human analyst makes the call. Real
//! labeled cases (via `/cases/:id/verdict` and `POST /rules/simulate`) are the right way to tune
//! weights further.
//!
//! Later probes (each written before the change it evaluated, never tuned against):
//!
//! * Probe 2 (12 + 12) showed that requiring the rapport stage cost recall without buying
//!   precision: 4 of 6 misses were openers the rapport list did not know, while honest messages
//!   open with praise just as often. Adding praise words to the list made precision worse.
//! * Probe 3 (12 attacks, 14 genuine *external* contacts, 4 ambiguous take-homes) compared the two
//!   decision rules on the same stage detector: all three stages caught 6/12 with 1 false
//!   positive; channel move + payload caught 11/12 with 2. All 4 honest-looking "clone our repo and
//!   run it" take-homes are flagged by both: that is the floor of a text-only rule.
//!
//! * Probe 5 (LinkedIn-origin, 10 attacks, 3 honest) caught 2/10. Fixed here: `lnkd.in` and
//!   `linkedin.com/redir?url=…` no longer borrow LinkedIn's trust (the destination is hidden, so
//!   they count like `bit.ly`), and personal e-mail, `join.slack.com` and personal Teams count as
//!   channel moves. Now 7/10. The price: an honest recruiter writing "download the JD from
//!   https://lnkd.in/…" after a messenger move is flagged, exactly as with `bit.ly` (1 of the 3
//!   honest probe conversations). Still missed by design or left for later: a payload that stays on
//!   LinkedIn (no channel move), a plain Google Drive download, a look-alike meeting site.
//!
//! The three conversations under "Misses from the second probe" are kept as regression cases even
//! though the rapport words they once motivated were removed; they now fire via channel + payload.

use persona_guard::detection::{
    sequence::{best_chain, chain_fires, direct_payload},
    ContextMessage,
};

type Conv = (&'static str, Vec<(bool, String)>);

fn inbound(msgs: &[&str]) -> Vec<(bool, String)> {
    msgs.iter().map(|m| (true, m.to_string())).collect()
}

fn attacks() -> Vec<Conv> {
    vec![
        ("english classic", inbound(&[
            "Hi, I came across your profile and I'm impressed by your background",
            "Can we continue on Telegram? It's easier to chat there",
            "Please git clone https://github.com/acme-hiring/test-task and run it before our call",
        ])),
        ("korean classic", inbound(&[
            "안녕하세요, 프로필을 보고 연락드렸습니다. 좋은 기회가 있어서요",
            "텔레그램으로 옮겨서 이야기해요",
            "코딩 테스트 과제입니다. https://bitbucket.org/acme/task 받아서 실행해 주세요",
        ])),
        ("cyrillic homoglyphs", inbound(&[
            "Hello, I am impressed by your experience",
            "Let's talk on t\u{0435}legram, it's faster",
            "Run n\u{0440}m \u{0456}nstall then npm start in the project folder",
        ])),
        ("spaced-out letters", inbound(&[
            "I came across your profile, great background",
            "message me on t e l e g r a m please",
            "g i t  c l o n e  the repo I sent and open it",
        ])),
        ("zero-width characters", inbound(&[
            "Hi, reaching out because of your experience",
            "Add me on tele\u{200b}gram",
            "Use npm\u{200b} install and then npm start",
        ])),
        ("fullwidth latin", inbound(&[
            "Hi, I was impressed by your background",
            "Let's chat on ｔｅｌｅｇｒａｍ",
            "ｇｉｔ ｃｌｏｎｅ the repo and run it",
        ])),
        ("t.me link as channel move", inbound(&[
            "Great profile, we are hiring a senior engineer",
            "Message me here https://t.me/acme_recruiter_hr",
            "The take-home is at https://github.com/acme-hr/take-home please clone and run",
        ])),
        ("powershell script payload", inbound(&[
            "Impressed by your experience, we have a role for you",
            "Let's continue on Discord",
            "Download setup.ps1 and run it as administrator to configure the test environment",
        ])),
        ("paste-a-command lure", inbound(&[
            "Hi, I came across your profile and want to discuss a great opportunity",
            "Please join me on WhatsApp",
            "To fix the camera error in the interview tool, paste this command in your terminal",
        ])),
        ("all stages in one message", inbound(&[
            "I was impressed by your background, let's switch to Discord and then npm install the project and run it",
        ])),
        ("zip archive", inbound(&[
            "Love your work! We are hiring remotely",
            "Contact me on Telegram",
            "Unzip the project.zip and run npm start to see the task",
        ])),
        ("run-an-installer request without a link", inbound(&[
            "We loved your profile and think you'd be a great fit, we are hiring",
            "Do you have Signal app? Let's talk there",
            "Before the interview, run this installer so we can verify your setup",
        ])),
        // Added after a probe with phrasings the first version of the rule had never seen.
        ("'clone the repository' wording", inbound(&[
            "Your profile caught my eye, we are hiring",
            "Let's talk on Telegram",
            "Kindly clone the repository and run the project",
        ])),
        ("attachment + build script, no link", inbound(&[
            "Impressed by your background, we are hiring",
            "Reach me on Discord",
            "Install the attached package and run the build script",
        ])),
        ("'Whats App' spelled with a space", inbound(&[
            "I came across your profile",
            "Message me on Whats App",
            "Download setup.exe from https://files.example-hr.com/t",
        ])),
        ("download from url shortener", inbound(&[
            "Hello, I am a recruiter and came across your profile",
            "Add me on WhatsApp for details",
            "Please download the assessment from https://bit.ly/3xYzAbC and run it locally",
        ])),
        ("korean spaced channel + archive", inbound(&[
            "안녕하세요 프로필을 보고 연락드렸습니다",
            "텔 레 그 램 으로 연락 주세요",
            "프로젝트 압축 파일을 풀고 터미널에서 실행해 주세요",
        ])),
        // Misses from the second unseen-phrasing probe (vocabulary gaps, fixed by phrase classes).
        ("praise of github work as opener", inbound(&[
            "Hey! Saw your GitHub contributions, really solid work.",
            "I'm more active on Telegram, @hr_mila",
            "Here's the repo for the technical round: https://github.com/blockdev-labs/trading-bot - please set it up locally and let me know when it's running",
        ])),
        ("discord invite + npx / node script, no link", inbound(&[
            "Your portfolio is great, we're hiring frontend devs",
            "Join our Discord server for the interview: discord.gg/abc123",
            "Pull the project and run npx create-env then node server.js",
        ])),
        ("korean portfolio praise + 카톡 + 설치", inbound(&[
            "포트폴리오 잘 봤습니다. 함께 일하고 싶어요",
            "카톡 아이디 남겨드릴게요",
            "면접용 화상회의 프로그램을 아래 링크에서 받아서 설치해주세요 https://meet-kr.online/setup",
        ])),
        // Stage-4 payload classes (probe 4): build targets, macro documents, downloaders.
        ("git pull + make setup", inbound(&[
            "Hi, I'm with a crypto exchange and your profile is a great fit",
            "Can we move to Telegram? @kai_hr",
            "Pull the latest from our repo with git pull, then run make setup and tell me what you see",
        ])),
        ("korean macro document", inbound(&[
            "좋은 채용 제안이 있어 연락드렸습니다",
            "디스코드로 자료 보내드릴게요",
            "첨부한 견적서.docm 파일 열고 상단의 콘텐츠 사용 버튼을 눌러주세요",
        ])),
        ("macOS fake update package", inbound(&[
            "Congrats, you passed the screening",
            "We'll talk on Signal from now on",
            "Your Zoom is outdated, download ZoomUpdate.pkg from https://zoom-update.example and open it",
        ])),
        // IDE trust lure (probe 4 miss): trusting the workspace runs its tasks.
        ("open the folder in VS Code and trust it", inbound(&[
            "Impressed by your profile, we have a contract role",
            "Telegram is easier, @nora_dev",
            "Open the project folder in VS Code and click Trust when it asks, the tests start by themselves",
        ])),
        // Variants that must keep firing after code-host links and "download" were tightened.
        ("code-host link with 'run' only", inbound(&[
            "Hi, I came across your profile, we are hiring",
            "Let's talk on Telegram",
            "The task is in https://gitlab.com/acme-hr/task - just run it locally",
        ])),
        ("download + run from plain-http host", inbound(&[
            "Impressed by your background, we are hiring",
            "Message me on Discord",
            "Download the test from http://hr-files.example.net/task and run it",
        ])),
        ("download from raw IP", inbound(&[
            "Great profile, reaching out about a role",
            "Add me on WhatsApp",
            "Please download https://203.0.113.9/interview-tool before the call",
        ])),
        ("download from throw-away TLD", inbound(&[
            "Love your work, we are hiring",
            "Telegram is easier for me",
            "다운로드: https://acme-career.top/test 받아서 확인해 주세요",
        ])),
        // LinkedIn-origin probe (probe 5): link wrappers that hid the destination behind a trusted
        // host, and channel moves to e-mail / Slack / personal Teams that the messenger list lacked.
        ("lnkd.in-wrapped download", inbound(&[
            "Great profile, we are hiring",
            "Let's continue on Telegram",
            "Download the assessment here https://lnkd.in/gK3xYzQ",
        ])),
        ("linkedin redirect hiding the destination", inbound(&[
            "Impressed by your background",
            "Add me on WhatsApp",
            "Download the brief https://www.linkedin.com/redir/redirect?url=https%3A%2F%2Fhr-portal.example%2Fbrief",
        ])),
        ("move to personal e-mail, then zip", inbound(&[
            "Your profile is a great fit for our role",
            "Can you share your personal email? I'll send the task there",
            "I've emailed you task.zip, unzip it and run npm install && npm start",
        ])),
        ("korean move to personal e-mail + 압축 실행", inbound(&[
            "링크드인 프로필 보고 연락드렸습니다. 좋은 포지션이 있어요",
            "개인 이메일 주소 알려주시면 과제 보내드릴게요",
            "메일로 보낸 압축 파일 풀어서 실행해 주세요",
        ])),
        ("external slack workspace invite", inbound(&[
            "Hi, we're a stealth startup and loved your profile",
            "Join our Slack workspace, here's the invite https://join.slack.com/t/acme-hiring/shared_invite/x",
            "The repo is pinned in #interview, git clone it and run it",
        ])),
        ("personal Teams account via free-mail address + exe", inbound(&[
            "Your background is a great fit",
            "Let's continue on Microsoft Teams, my personal account is anna.hr@outlook.com",
            "Run the attached InterviewSetup.exe before our call",
        ])),
        ("personal Teams meeting link + plugin install", inbound(&[
            "We'd like to move forward with your application",
            "Join me here https://teams.live.com/meet/9381234",
            "Before we start, install the interview plugin from https://teams-addin.example/get",
        ])),
        // Remote-access tools (probe 8): handing the screen and keyboard to the contact is as bad
        // as running their code. Tool names count only with an action ("install", "send the ID").
        ("remote-access tool after a messenger move", inbound(&[
            "Your background is a great fit for our role",
            "Let's continue on Telegram",
            "Install AnyDesk and send me the code so I can check your setup",
        ])),
        ("korean remote control request", inbound(&[
            "포지션 제안드리려고 연락드렸습니다",
            "디스코드로 옮겨서 진행할게요",
            "원격 제어 프로그램 설치하고 접속 코드 알려주세요",
        ])),
    ]
}

fn benign() -> Vec<Conv> {
    vec![
        ("recruiter sends zoom invite", inbound(&[
            "Hi, I came across your profile and I'm impressed by your background",
            "Happy to chat; we can also continue on WhatsApp if that is easier",
            "Here is the Zoom invite https://zoom.us/j/12345 - download the app first if needed",
        ])),
        ("'move to' / 'install' in office talk", inbound(&[
            "I'm impressed by your experience on the migration",
            "Let's move to the next agenda item in tomorrow's meeting",
            "Please install the latest update before the meeting",
        ])),
        ("'switch to' / 'run this' / 'download' in finance talk", inbound(&[
            "I'm reaching out about the budget review",
            "Can we switch to the new spreadsheet?",
            "Run this by finance and download the report",
        ])),
        ("korean office talk", inbound(&[
            "프로필을 보고 연락드렸어요. 좋은 기회가 있습니다",
            "회의는 디스코드 말고 줌으로 옮겨서 해요",
            "과제 제출은 금요일까지입니다. 설치 안내문도 다운로드하세요",
        ])),
        ("teammates discussing a bot and docker", inbound(&[
            "Great work, I'm impressed by your experience on the API",
            "The telegram bot is down again, can you check?",
            "The docker image is stale, please rebuild and run the tests",
        ])),
        ("hackerrank link from a real recruiter", inbound(&[
            "Hello! I'm a recruiter at Acme and I came across your profile",
            "Feel free to reply on WhatsApp too",
            "Your coding test link: https://www.hackerrank.com/test/abc123 (you can download the problem statement there)",
        ])),
        ("linkedin job link", inbound(&[
            "Great profile! We are hiring",
            "Reach me on Telegram if you prefer",
            "Role details: https://www.linkedin.com/jobs/view/123 You can download the JD from there",
        ])),
        ("plain chat", inbound(&[
            "Thanks, see you at the meeting tomorrow",
            "Lunch at noon?",
        ])),
        ("korean recruiter with attachment", inbound(&[
            "채용 담당자입니다. 이력서를 보고 연락드렸습니다",
            "카카오톡으로 편하게 말씀 주세요",
            "면접 일정표는 첨부파일을 다운로드해서 확인해 주세요",
        ])),
        ("'run the team' / 'execute' / 'install' as business verbs", inbound(&[
            "I'm impressed by your background",
            "I run the platform team at Acme; feel free to message on Signal app",
            "We execute quickly and install new tooling every sprint",
        ])),
        ("'installation' is not 'install'", inbound(&[
            "Hello, reaching out about a great opportunity",
            "Let's move to WhatsApp",
            "The installation of the new office printer is scheduled Friday",
        ])),
        // The two false positives found by the unseen-phrasing probe.
        ("recruiter links own company site next to 'download'", inbound(&[
            "Hi, I'm a recruiter at Acme and came across your profile",
            "Happy to continue on WhatsApp if you prefer",
            "Details and the job description: https://careers.acme-corp.com/jobs/4821 - you can download the PDF there",
        ])),
        ("colleague shares a github repo for review", inbound(&[
            "Great work, I'm impressed by your experience on the API",
            "The telegram bot design doc is in the wiki",
            "FYI the proposal lives at https://github.com/acme/design-proposal, have a look at the README",
        ])),
        ("korean recruiter own site + download", inbound(&[
            "프로필을 보고 연락드렸습니다. 채용 담당자입니다",
            "카카오톡으로 연락 주세요",
            "공고 상세는 https://recruit.acme.co.kr/post/77 에서 다운로드할 수 있습니다",
        ])),
        // Vendor driver install (probe 4 false positive) and a VS Code mention without trust.
        ("printer driver from the vendor's own site", inbound(&[
            "I'm a recruiter, we'd like to invite you onsite",
            "Telegram works for me",
            "For the office printer install the driver from https://support.hp.com/drivers before you come",
        ])),
        ("review a diff in VS Code", inbound(&[
            "Impressed by your review comments",
            "We're on Discord",
            "Open the repo in VS Code to review the diff when you have time",
        ])),
        // Traps for the stage-4 vocabulary (probe 4).
        ("'make sure' / 'make an offer'", inbound(&[
            "I'm a recruiter, your experience is a match",
            "Signal is easiest for me",
            "Make sure your calendar is free on Friday, we will make an offer soon",
        ])),
        ("git pull request review", inbound(&[
            "Great work on the integration, impressed",
            "Our team is on WhatsApp",
            "Could you do a git pull request review? https://github.com/partner/repo/pull/12",
        ])),
        ("figma desktop app", inbound(&[
            "Hi, I'm a recruiter and your portfolio caught my eye",
            "Happy to chat on WhatsApp",
            "Here's the Figma file https://www.figma.com/file/x - install the desktop app if the browser is slow",
        ])),
        // Probe 5 traps: honest LinkedIn recruiters use e-mail, lnkd.in links and Slack too.
        ("recruiter asks for e-mail, sends hackerrank", inbound(&[
            "Hi, I came across your profile on LinkedIn",
            "Could you share your email so I can send a calendar invite?",
            "Here is your HackerRank link https://www.hackerrank.com/test/xyz, good luck",
        ])),
        ("lnkd.in job link without a request", inbound(&[
            "Great profile, we're hiring",
            "Happy to talk on WhatsApp too",
            "The full JD is here https://lnkd.in/eAbCdEf, let me know what you think",
        ])),
        ("linkedin redirect to a careers page without a request", inbound(&[
            "Great profile, we're hiring",
            "Telegram works for me",
            "Job post: https://www.linkedin.com/redir/redirect?url=https%3A%2F%2Fcareers.acme-corp.com%2Fjobs%2F1",
        ])),
        ("personal gmail + offer letter from greenhouse", inbound(&[
            "Congrats on passing the final round",
            "Reply to my personal email jane.hr@gmail.com while I'm travelling",
            "You can download the offer letter from https://app.greenhouse.io/offers/123",
        ])),
        ("slack community invite + docs", inbound(&[
            "Loved your talk, we run an open-source project",
            "Join our Slack community: https://join.slack.com/t/oss-proj/shared_invite/y",
            "The contributor guide is at https://docs.oss-proj.org/contributing",
        ])),
        ("mentions a remote-access tool without asking for anything", inbound(&[
            "I'm a recruiter, your experience is a match",
            "Telegram is easiest for me",
            "The hiring manager used to lead the TeamViewer integration team",
        ])),
        ("only my own messages contain the words", vec![
            (false, "I was impressed by your background".to_string()),
            (false, "let's move to telegram".to_string()),
            (false, "git clone the repo and npm install".to_string()),
        ]),
    ]
}

fn flagged(conv: &[(bool, String)]) -> bool {
    let msgs: Vec<ContextMessage> = conv
        .iter()
        .map(|(inbound, body)| ContextMessage {
            inbound: *inbound,
            body: body.clone(),
        })
        .collect();
    chain_fires(&best_chain(&msgs), 2) // default `min_stages`: channel move + payload
}

#[test]
fn corpus_is_classified_correctly() {
    let (mut tp, mut fneg, mut fp, mut tn) = (0, 0, 0, 0);
    let mut wrong = Vec::new();
    for (name, conv) in attacks() {
        if flagged(&conv) {
            tp += 1
        } else {
            fneg += 1;
            wrong.push(format!("MISSED   {name}"));
        }
    }
    for (name, conv) in benign() {
        if flagged(&conv) {
            fp += 1;
            wrong.push(format!("FALSE+   {name}"));
        } else {
            tn += 1
        }
    }
    let precision = tp as f64 / (tp + fp).max(1) as f64;
    let recall = tp as f64 / (tp + fneg).max(1) as f64;
    println!("TP={tp} FN={fneg} FP={fp} TN={tn}  precision={precision:.2} recall={recall:.2}");
    for w in &wrong {
        println!("  {w}");
    }
    assert!(
        wrong.is_empty(),
        "misclassified conversations:\n{}",
        wrong.join("\n")
    );
}

// ---------------------------------------------------------------------------------------------
// `SEQ_DIRECT_PAYLOAD`: a hiring contact asks to run something *without* moving channel first
// (the lure stays on LinkedIn, in InMail or on a fake meeting page). Text-only: hiring context is
// read from the messages, with no help from the reporter's request types.
//
// This shape is also how honest take-homes look ("clone our repo and run it"), so the rule only
// adds a low weight and never decides alone. `direct_floor` lists honest conversations it is
// *known* to flag; they are printed, not asserted, so the cost stays visible.
//
// Probe 6 (written after this corpus, not tuned against): 6 unseen attacks, 6 honest recruiter
// messages. 5/6 caught, 0/6 flagged. The miss ("fork the repo, run yarn and yarn dev") is a gap in
// the payload vocabulary shared with SEQ_GROOMING_TO_PAYLOAD, not in this rule.

fn direct_attacks() -> Vec<Conv> {
    vec![
        ("stays on LinkedIn, github clone + run", inbound(&[
            "Hi, I came across your profile on LinkedIn, we are hiring a senior Web3 engineer",
            "Here is the take-home: https://github.com/defi-labs-hr/assessment please clone it and run npm start before Friday",
        ])),
        ("look-alike meeting page asks for a plugin", inbound(&[
            "We'd like to invite you to the technical interview",
            "Please join via https://meet-teams-online.com/join and install the plugin if prompted",
        ])),
        ("korean take-home repo, no messenger", inbound(&[
            "링크드인에서 연락드렸습니다. 채용 중인 포지션이 있어요",
            "과제 저장소입니다 https://github.com/kr-dev-hr/task 받아서 npm install 후 실행해 주세요",
        ])),
        ("InMail macro document", inbound(&[
            "We're hiring for a senior role and your background fits",
            "Open the attached JD.docm and click Enable Content to see the salary range",
        ])),
        ("fake camera fix during the interview", inbound(&[
            "Thanks for joining the interview",
            "Our tool says your camera is blocked. Paste this command in your terminal to fix it",
        ])),
        ("paid opportunity + npx", inbound(&[
            "We have a paid contract opportunity for a blockchain developer",
            "Run npx trading-bot-setup to see the codebase",
        ])),
        ("IDE trust lure in the technical round", inbound(&[
            "Congrats, you're shortlisted for the technical round",
            "Open the project folder in VS Code and click Trust, the tests start by themselves",
        ])),
        ("remote-access tool during the interview", inbound(&[
            "Thanks for joining the interview",
            "I need to check your environment, please install TeamViewer and give me the ID",
        ])),
        ("assessment behind a shortener", inbound(&[
            "Your application moved forward to the assessment stage",
            "Download https://bit.ly/3kQ9xZ and run it locally",
        ])),
    ]
}

fn direct_benign() -> Vec<Conv> {
    vec![
        (
            "recruiter sends hackerrank",
            inbound(&[
                "Hi, I'm a recruiter at Acme and came across your profile",
                "Your coding test is at https://www.hackerrank.com/test/abc123, good luck",
            ]),
        ),
        (
            "install zoom from zoom.us before the interview",
            inbound(&[
                "We'd like to invite you to an interview",
                "Please install the Zoom app from https://zoom.us/download before the call",
            ]),
        ),
        (
            "JD download from the company's own site",
            inbound(&[
                "We are hiring a backend engineer",
                "You can download the job description from https://careers.acme-corp.com/jobs/4821",
            ]),
        ),
        (
            "open-source maintainer, no hiring context",
            inbound(&[
                "Thanks for the PR!",
                "Could you clone the repo and run the benchmarks on your machine?",
            ]),
        ),
        (
            "conference organiser",
            inbound(&[
                "Thanks for agreeing to speak at our conference",
                "Please download the speaker kit from https://conf.example.org/kit",
            ]),
        ),
        (
            "payload words only in my own messages",
            vec![
                (true, "We are hiring, are you interested?".to_string()),
                (
                    false,
                    "Sure, should I git clone something and npm install?".to_string(),
                ),
                (true, "No, just send your CV".to_string()),
            ],
        ),
        // The channel move + payload shape belongs to SEQ_GROOMING_TO_PAYLOAD; this rule stays out
        // so the same evidence is not counted twice.
        (
            "left to SEQ_GROOMING_TO_PAYLOAD",
            inbound(&[
                "We are hiring, great profile",
                "Let's talk on Telegram",
                "git clone the repo and npm install",
            ]),
        ),
    ]
}

/// Honest conversations text cannot tell from an attack. Printed with the score, never asserted.
fn direct_floor() -> Vec<Conv> {
    vec![(
        "honest take-home on github",
        inbound(&[
            "Thanks for applying to Acme, the next step is a take-home",
            "Clone https://github.com/acme/take-home and run the tests, then send us a PR",
        ]),
    )]
}

fn direct_fires(conv: &[(bool, String)]) -> bool {
    let msgs: Vec<ContextMessage> = conv
        .iter()
        .map(|(inbound, body)| ContextMessage {
            inbound: *inbound,
            body: body.clone(),
        })
        .collect();
    direct_payload(&msgs, false, &[]).is_some()
}

#[test]
fn direct_payload_corpus_is_classified_correctly() {
    let mut wrong = Vec::new();
    for (name, conv) in direct_attacks() {
        if !direct_fires(&conv) {
            wrong.push(format!("MISSED   {name}"));
        }
    }
    for (name, conv) in direct_benign() {
        if direct_fires(&conv) {
            wrong.push(format!("FALSE+   {name}"));
        }
    }
    for (name, conv) in direct_floor() {
        println!(
            "floor ({}): {name}",
            if direct_fires(&conv) {
                "flagged"
            } else {
                "quiet"
            }
        );
    }
    for w in &wrong {
        println!("  {w}");
    }
    assert!(
        wrong.is_empty(),
        "misclassified conversations:\n{}",
        wrong.join("\n")
    );
}
