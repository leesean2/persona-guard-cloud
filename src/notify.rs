//! Outbound alerts for high-risk reports (Slack-compatible incoming webhook).
//!
//! How much the payload says is set by `ALERT_DETAIL` ([`AlertDetail`]):
//!
//! * `minimal` — ids, level, score and rule codes only.
//! * `reasons` (default) — also the top rules as fixed, human-readable labels with their weights
//!   and the kinds of attack they point to. Every string comes from this module, never from the
//!   report, so no handle, summary or message text can reach the channel.
//! * `full` — each reason additionally carries the rule's explanation, which quotes the report
//!   (a handle, a claimed title, a domain). Use it only for a receiver inside your own network.
//!
//! Two kinds of alert share the outbox ([`KIND_ASSESSMENT`], [`KIND_VERDICT`]). The second one
//! tells the channel how the analysts judged a case that was alerted earlier; see
//! [`verdict_payload`] and `ALERT_VERDICT` ([`VerdictAlerts`]).
//!
//! Delivery uses a transactional outbox (`alert_deliveries`):
//!
//! * [`enqueue`] runs inside the transaction that stores the assessment, so an alert exists if and
//!   only if the assessment does. A crash between "assessment saved" and "alert sent" no longer
//!   loses it, and an evaluation attempt that loses its lease rolls its alert back with it.
//! * [`deliver_one`] claims rows with `FOR UPDATE SKIP LOCKED`, POSTs them and retries transient
//!   failures (network errors, timeouts, 408/425/429, 5xx) with exponential backoff, up to
//!   `max_attempts`. Other 4xx and 3xx answers are configuration errors and fail at once.
//! * Delivery is **at least once**: if the process dies after the receiver accepted a POST but
//!   before the row is marked, it is sent again. Every request carries the same `Idempotency-Key`
//!   header and `delivery_id` field for a given alert so a receiver can drop duplicates.

use std::time::Duration;

use chrono::{DateTime, Utc};
use serde_json::{json, Value};
use sqlx::{PgExecutor, PgPool, Row};
use uuid::Uuid;

use crate::{
    domain::{CaseVerdict, RiskLevel},
    queue::backoff_secs,
    quorum::{Basis, Tally},
    scoring::Signal,
    AppState,
};

/// A `RUNNING` delivery untouched for this long belongs to a dead worker (requests time out
/// after 5 seconds, so a live worker never holds a lease this long).
pub const STALE_AFTER_SECS: f64 = 120.0;
const IDLE_POLL: Duration = Duration::from_secs(2);

pub fn http_client() -> reqwest::Client {
    reqwest::Client::builder()
        .timeout(Duration::from_secs(5))
        // Following a redirect would turn the POST into a GET, or send the alert somewhere the
        // operator never configured. Treat a redirect as a configuration error instead.
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .expect("static reqwest client configuration is valid")
}

/// How much an alert explains (`ALERT_DETAIL`). See the module docs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum AlertDetail {
    Minimal,
    #[default]
    Reasons,
    Full,
}

impl AlertDetail {
    pub fn parse(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "minimal" => Some(Self::Minimal),
            "reasons" => Some(Self::Reasons),
            "full" => Some(Self::Full),
            _ => None,
        }
    }
}

/// Most reasons listed in one alert; the rest are counted in `reasons_omitted`.
const MAX_REASONS: usize = 5;

/// Fixed, report-independent wording for a rule. Keep in step with `RULE_SPECS`
/// (a unit test fails when a rule has no label).
pub fn rule_label(code: &str) -> &'static str {
    match code {
        "META_NEW_ACCOUNT" => "최근에 만든 신생 계정",
        "META_CLAIM_MISMATCH" => "신생 계정이 고위 직함을 주장",
        "META_SENDER_DOMAIN_LOOKALIKE" => "발신 이메일 도메인이 회사 도메인을 흉내 냄",
        "META_SENDER_DOMAIN_MISMATCH" => "발신 이메일 도메인이 주장하는 회사와 다름",
        "META_LOW_ACTIVITY_HIGH_CLAIM" => "활동이 거의 없는데 경력을 내세움",
        "META_FOLLOW_IMBALANCE" => "팔로잉이 팔로워보다 비정상적으로 많음",
        "REQ_FILE_INSTALL" => "설치/실행 파일 요청 또는 첨부 파일 수신",
        "REQ_CODING_TEST_EXTERNAL" => "외부 저장소를 받아 실행하는 코딩 테스트 요청",
        "REQ_CHANNEL_MOVE" => "비공식 메신저로 대화 이동 유도",
        "REQ_VIDEO_AVOID" => "영상 통화 회피",
        "IOC_DOMAIN_MATCH" => "알려진 위협 도메인과 일치",
        "IOC_DOMAIN_LOOKALIKE" => "알려진 위협 도메인을 흉내 낸 도메인",
        "IOC_HANDLE_MATCH" => "알려진 위협 계정과 일치",
        "NET_BRAND_LOOKALIKE" => "보호 대상 회사 도메인을 흉내 낸 링크",
        "NET_MEETING_LOOKALIKE" => "회의 플랫폼(Zoom·Teams·Meet 등)을 흉내 낸 링크",
        "REQ_REMOTE_CONTROL" => "원격 제어·원격 접속 도구 요청",
        "REQ_ACTION_DURING_CALL" => "화상 통화 중 설치·원격 제어·링크 요구",
        "REQ_UNSCHEDULED_CALL" => "예고 없는·급한 통화 요구",
        "NET_DOMAIN_UNREGISTERED" => "등록되지 않은 도메인",
        "NET_DOMAIN_NEW" => "등록된 지 얼마 안 된 도메인",
        "NET_LINK_DOMAIN_NEW" => "등록된 지 얼마 안 된 도메인으로 연결되는 링크",
        "IMG_HASH_REUSE" => "다른 신고와 같은 프로필 사진 재사용",
        "TEXT_TEMPLATE_REUSE" => "다른 신고와 같은 메시지 템플릿 재사용",
        "SEQ_GROOMING_TO_PAYLOAD" => "친밀감 형성 후 파일/링크 실행을 요구하는 대화 흐름",
        "SEQ_DIRECT_PAYLOAD" => "채널 이동 없이 채용 맥락에서 바로 실행·설치 요구",
        _ => "기타 탐지 규칙",
    }
}

/// The kinds of attack the fired rules point to, in a fixed order, without repeats.
pub fn attack_types(rules: &[&str]) -> Vec<&'static str> {
    const GROUPS: &[(&str, &[&str])] = &[
        (
            "악성 코드 설치·실행 유도",
            &[
                "REQ_FILE_INSTALL",
                "REQ_CODING_TEST_EXTERNAL",
                "SEQ_GROOMING_TO_PAYLOAD",
                "SEQ_DIRECT_PAYLOAD",
            ],
        ),
        (
            "신원·회사 사칭",
            &[
                "META_CLAIM_MISMATCH",
                "META_SENDER_DOMAIN_LOOKALIKE",
                "META_SENDER_DOMAIN_MISMATCH",
                "NET_BRAND_LOOKALIKE",
                "NET_MEETING_LOOKALIKE",
                "META_LOW_ACTIVITY_HIGH_CLAIM",
            ],
        ),
        (
            "알려진 위협 지표와 일치",
            &[
                "IOC_DOMAIN_MATCH",
                "IOC_DOMAIN_LOOKALIKE",
                "IOC_HANDLE_MATCH",
            ],
        ),
        (
            "원격 제어·통화 중 요구",
            &[
                "REQ_REMOTE_CONTROL",
                "REQ_ACTION_DURING_CALL",
                "REQ_UNSCHEDULED_CALL",
            ],
        ),
        (
            "비공식 채널로 유인",
            &["REQ_CHANNEL_MOVE", "REQ_VIDEO_AVOID"],
        ),
        (
            "다른 신고와 같은 수법 재사용",
            &["IMG_HASH_REUSE", "TEXT_TEMPLATE_REUSE"],
        ),
    ];
    GROUPS
        .iter()
        .filter(|(_, codes)| rules.iter().any(|r| codes.contains(r)))
        .map(|(name, _)| *name)
        .collect()
}

/// What the analyst should verify before trusting a call, for the fired rules, in a fixed order.
/// A real meeting platform can carry an AI-generated participant, so these checks never rest on
/// how the call looked.
pub fn analyst_checks(rules: &[&str]) -> Vec<&'static str> {
    let has = |c: &str| rules.contains(&c);
    let mut out = Vec::new();
    if has("REQ_ACTION_DURING_CALL") || has("REQ_UNSCHEDULED_CALL") || has("NET_MEETING_LOOKALIKE")
    {
        out.push(
            "통화 상대의 신원은 영상으로 판단하지 말고, 회사 공식 사이트에 나온 연락처로 따로 확인",
        );
    }
    if has("REQ_REMOTE_CONTROL") {
        out.push(
            "신고자가 원격 제어·접속을 이미 허용했는지 확인하고, 허용했다면 기기 격리 절차 진행",
        );
    }
    if has("NET_MEETING_LOOKALIKE") {
        out.push("신고자가 가짜 회의 페이지에서 무엇을 설치하거나 붙여넣었는지 확인");
    }
    out
}

fn verdict(level: RiskLevel) -> &'static str {
    match level {
        RiskLevel::Critical => "실제 공격 가능성이 매우 높음",
        RiskLevel::High => "실제 공격 가능성이 높음",
        RiskLevel::Medium => "주의 필요",
        RiskLevel::Low => "위험 신호 낮음",
    }
}

/// Report fields and analyst notes are free text that ends up in the alert channel, and the
/// same body goes to Slack and to Mattermost, which read different markup:
///
/// * Slack turns `<!channel>` into a ping and `<https://evil.example|공지>` into a disguised link
///   — neutralised by escaping `& < >` as entities, which Slack requires anyway;
/// * Mattermost reads Markdown: `@channel` / `@all` / `@here` ping everyone and
///   `[보안팀 공지](https://evil.example)` is a disguised link, and the entity escape does
///   nothing against either.
///
/// So the text is also put in an inline code span, where neither app resolves mentions, links,
/// emphasis or (Mattermost) auto-linked URLs. Backticks inside would end the span early and are
/// replaced; line breaks, which can end a span or start a block, become spaces. Only the chat
/// `text` is quoted like this; the structured fields stay verbatim.
fn chat_escape(s: &str) -> String {
    let flat: String = s
        .chars()
        .map(|c| match c {
            '`' => '\'',
            c if c.is_control() => ' ',
            c => c,
        })
        .collect();
    let escaped = flat
        .trim()
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;");
    format!("`{escaped}`")
}

pub fn payload(
    report_id: Uuid,
    case_id: Uuid,
    level: RiskLevel,
    score: f64,
    signals: &[Signal],
    detail: AlertDetail,
) -> Value {
    let rules: Vec<&str> = signals.iter().map(|s| s.rule.as_str()).collect();
    let headline = format!(
        "[persona-guard] {} 위험 신고 접수 (점수 {:.0}) — 케이스 {}",
        level.as_str(),
        score,
        case_id
    );
    let mut body = json!({
        "text": headline,
        "report_id": report_id,
        "case_id": case_id,
        "level": level.as_str(),
        "score": score,
        "rules": rules,
    });
    if detail == AlertDetail::Minimal {
        return body;
    }

    let mut ranked: Vec<&Signal> = signals.iter().collect();
    ranked.sort_by(|a, b| {
        b.contribution
            .total_cmp(&a.contribution)
            .then_with(|| a.rule.cmp(&b.rule))
    });
    let shown = &ranked[..ranked.len().min(MAX_REASONS)];
    let types = attack_types(&rules);
    let judgement = format!("{} (자동 판별, 분석가 최종 판정 대기)", verdict(level));

    let mut text = format!("{headline}\n• 자동 판별 소견: {judgement}");
    if !types.is_empty() {
        text.push_str(&format!("\n• 의심 공격 유형: {}", types.join(" + ")));
    }
    text.push_str(&format!("\n• 탐지된 신호 ({}건):", ranked.len()));
    let mut reasons = Vec::new();
    for s in shown {
        let label = rule_label(&s.rule);
        let mut line = format!("\n  - {label}");
        let mut r = json!({ "rule": s.rule, "label": label, "weight": s.contribution });
        if detail == AlertDetail::Full {
            // Many explanations are the label word for word; say it once.
            if s.explanation != label {
                line.push_str(&format!(": {}", chat_escape(&s.explanation)));
            }
            r["detail"] = json!(s.explanation);
        }
        text.push_str(&line);
        reasons.push(r);
    }
    if ranked.len() > shown.len() {
        text.push_str(&format!("\n  - 외 {}건", ranked.len() - shown.len()));
    }
    let checks = analyst_checks(&rules);
    if !checks.is_empty() {
        text.push_str("\n• 확인 절차:");
        for c in &checks {
            text.push_str(&format!("\n  - {c}"));
        }
        body["checks"] = json!(checks);
    }

    body["text"] = json!(text);
    body["assessment"] = json!(judgement);
    body["attack_types"] = json!(types);
    body["reasons"] = json!(reasons);
    body["reasons_omitted"] = json!(ranked.len() - shown.len());
    body
}

/// Alert threshold when `ALERT_MIN_LEVEL` is not set.
pub const DEFAULT_ALERT_MIN_LEVEL: RiskLevel = RiskLevel::High;

/// Whether an assessment at `level` reaches the configured alert threshold (`ALERT_MIN_LEVEL`).
pub fn should_alert(level: RiskLevel, min_level: RiskLevel) -> bool {
    level >= min_level
}

/// `alert_deliveries.kind` of the alert sent when a report reaches the alert level.
pub const KIND_ASSESSMENT: &str = "ASSESSMENT";
/// `alert_deliveries.kind` of the alert sent when an analyst closes a case.
pub const KIND_VERDICT: &str = "VERDICT";

/// Queues an assessment alert. Call it inside the transaction that stores the assessment.
pub async fn enqueue(
    e: impl PgExecutor<'_>,
    report_id: Uuid,
    payload: &Value,
) -> Result<Uuid, sqlx::Error> {
    enqueue_kind(e, report_id, KIND_ASSESSMENT, payload).await
}

/// Queues an alert of the given kind (inside the transaction whose result it announces).
pub async fn enqueue_kind(
    e: impl PgExecutor<'_>,
    report_id: Uuid,
    kind: &str,
    payload: &Value,
) -> Result<Uuid, sqlx::Error> {
    sqlx::query_scalar(
        "INSERT INTO alert_deliveries (report_id, kind, payload) VALUES ($1, $2, $3) RETURNING id",
    )
    .bind(report_id)
    .bind(kind)
    .bind(payload)
    .fetch_one(e)
    .await
}

/// Which closed cases announce their verdict (`ALERT_VERDICT`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum VerdictAlerts {
    /// Every verdict, including cases that never produced an assessment alert (LOW reports).
    All,
    /// Only cases whose report was alerted: the initial assessment reached `ALERT_MIN_LEVEL`
    /// (default). The channel hears the outcome of exactly the cases it was told about.
    #[default]
    Alerted,
    Off,
}

impl VerdictAlerts {
    pub fn parse(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "all" => Some(Self::All),
            "alerted" => Some(Self::Alerted),
            "off" => Some(Self::Off),
            _ => None,
        }
    }
}

/// Whether closing a case sends a verdict alert.
///
/// * `changed` — the verdict is new: the case was not closed before, or closed with another
///   verdict. Repeating the same verdict (a double click, a client retry) sends nothing.
/// * `alerted` — the report's alert threshold was reached, see `api::cases::report_was_alerted`.
pub fn should_alert_verdict(mode: VerdictAlerts, changed: bool, alerted: bool) -> bool {
    changed
        && match mode {
            VerdictAlerts::Off => false,
            VerdictAlerts::All => true,
            VerdictAlerts::Alerted => alerted,
        }
}

/// Fixed channel wording for a verdict. Never taken from the report or the analyst.
pub fn verdict_phrase(v: CaseVerdict) -> &'static str {
    match v {
        CaseVerdict::TruePositive => "🔴 실제 공격 — 정탐으로 확정",
        CaseVerdict::FalsePositive => "🟢 정상 접촉·오탐 — 안심해도 됨",
        CaseVerdict::Undetermined => "⚪ 판단 불가",
    }
}

/// Short verdict name for vote counts and "previous verdict" lines.
pub fn verdict_short(v: CaseVerdict) -> &'static str {
    match v {
        CaseVerdict::TruePositive => "정탐",
        CaseVerdict::FalsePositive => "오탐",
        CaseVerdict::Undetermined => "판단 불가",
    }
}

/// What the analysts concluded, for the final-verdict alert.
pub struct VerdictAlert<'a> {
    pub report_id: Uuid,
    pub case_id: Uuid,
    pub verdict: CaseVerdict,
    /// Level and score of the first automatic assessment (the one that raised the first alert).
    pub initial: Option<(RiskLevel, f64)>,
    /// Signals the analysts marked correct / wrong while judging (merged by majority).
    pub signals_correct: usize,
    pub signals_wrong: usize,
    /// Review round: 1 for the first verdict, 2+ when an analyst reopened the case for re-review.
    pub round: i32,
    /// The verdict the previous round ended with (re-reviews only), so the channel can tell that
    /// this alert replaces an earlier one and whether the conclusion changed.
    pub previous: Option<CaseVerdict>,
    /// How the round ended and how the analysts voted. Counts only: who voted what stays out.
    pub basis: Basis,
    pub tally: Tally,
    pub quorum: u32,
    /// The analysts' notes; only sent with [`AlertDetail::Full`].
    pub note: Option<&'a str>,
}

/// Payload of a final-verdict alert. Like [`payload`] it names no handle, summary or message; the
/// analyst's note is free text that easily carries personal data, so it joins the message only
/// with [`AlertDetail::Full`] (a receiver inside your own network).
pub fn verdict_payload(a: &VerdictAlert<'_>, detail: AlertDetail) -> Value {
    let phrase = verdict_phrase(a.verdict);
    // A re-review says so in the headline: the same case already announced a verdict once.
    let headline = if a.round > 1 {
        format!(
            "[persona-guard] 재검토({}차) 최종 판정: {phrase} — 케이스 {}",
            a.round, a.case_id
        )
    } else {
        format!("[persona-guard] 최종 판정: {phrase} — 케이스 {}", a.case_id)
    };
    let mut body = json!({
        "text": headline,
        "kind": KIND_VERDICT,
        "report_id": a.report_id,
        "case_id": a.case_id,
        "verdict": a.verdict.as_str(),
        "verdict_basis": a.basis.as_str(),
        "round": a.round,
        "votes": { "quorum": a.quorum, "cast": a.tally.cast(), "tally": a.tally.to_json() },
        "signal_feedback": { "correct": a.signals_correct, "wrong": a.signals_wrong },
    });
    if let Some(prev) = a.previous {
        body["previous_verdict"] = json!(prev.as_str());
    }
    if let Some((level, score)) = a.initial {
        body["initial_level"] = json!(level.as_str());
        body["initial_score"] = json!(score);
    }
    if detail == AlertDetail::Minimal {
        return body;
    }

    let mut text = headline;
    if let Some(prev) = a.previous {
        text.push_str(&format!(
            "\n• 재검토 결과: 이전 판정 {} → 이번 판정 {}{}",
            verdict_short(prev),
            verdict_short(a.verdict),
            if prev == a.verdict {
                " (유지)"
            } else {
                " (변경)"
            }
        ));
    }
    text.push_str(&format!(
        "\n• 분석가 투표 {}명: 정탐 {} · 오탐 {} · 판단 불가 {}",
        a.tally.cast(),
        a.tally.true_positive,
        a.tally.false_positive,
        a.tally.undetermined
    ));
    if a.basis == Basis::NoMajority {
        text.push_str("\n• 과반 없음 — 분석가 판정이 갈려 판단 불가로 확정");
    }
    if let Some((level, score)) = a.initial {
        text.push_str(&format!(
            "\n• 초기 자동 평가: {} (점수 {score:.0})",
            level.as_str()
        ));
    }
    if a.signals_correct + a.signals_wrong > 0 {
        text.push_str(&format!(
            "\n• 신호 피드백: 정탐 {}건 / 오탐 {}건",
            a.signals_correct, a.signals_wrong
        ));
    }
    if detail == AlertDetail::Full {
        if let Some(note) = a.note.filter(|n| !n.trim().is_empty()) {
            text.push_str(&format!("\n• 분석가 메모: {}", chat_escape(note)));
            body["note"] = json!(note);
        }
    }
    body["text"] = json!(text);
    body
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    Delivered,
    /// Worth trying again later.
    Retry(String),
    /// Will not get better by retrying (bad url, auth, payload rejected, redirect).
    Permanent(String),
}

/// How the receiver's HTTP status is treated.
pub fn classify_status(status: u16) -> Outcome {
    match status {
        200..=299 => Outcome::Delivered,
        408 | 425 | 429 | 500..=599 => Outcome::Retry(format!("receiver answered {status}")),
        _ => Outcome::Permanent(format!("receiver answered {status}")),
    }
}

struct Claimed {
    id: Uuid,
    payload: Value,
    attempts: i32,
    max_attempts: i32,
    /// Lease marker; every later write for this attempt must still match it.
    locked_at: DateTime<Utc>,
}

async fn claim(pool: &PgPool) -> Result<Option<Claimed>, sqlx::Error> {
    let row = sqlx::query(
        "UPDATE alert_deliveries SET status = 'RUNNING', locked_at = now(), attempts = attempts + 1
         WHERE id = (
             SELECT id FROM alert_deliveries
             WHERE (status = 'PENDING' AND run_after <= now())
                OR (status = 'RUNNING' AND locked_at < now() - make_interval(secs => $1::float8))
             ORDER BY run_after, created_at
             FOR UPDATE SKIP LOCKED LIMIT 1)
         RETURNING id, payload, attempts, max_attempts, locked_at",
    )
    .bind(STALE_AFTER_SECS)
    .fetch_optional(pool)
    .await?;
    row.map(|r| {
        Ok(Claimed {
            id: r.try_get("id")?,
            payload: r.try_get("payload")?,
            attempts: r.try_get("attempts")?,
            max_attempts: r.try_get("max_attempts")?,
            locked_at: r.try_get("locked_at")?,
        })
    })
    .transpose()
}

async fn send(st: &AppState, url: &str, c: &Claimed) -> (Outcome, Option<i32>) {
    let mut body = c.payload.clone();
    if let Some(o) = body.as_object_mut() {
        o.insert("delivery_id".into(), json!(c.id));
    }
    match st
        .http
        .post(url)
        .header("Idempotency-Key", c.id.to_string())
        .json(&body)
        .send()
        .await
    {
        Ok(res) => {
            let status = res.status().as_u16();
            (classify_status(status), Some(i32::from(status)))
        }
        // Timeouts, refused connections, DNS failures. `without_url`: a Slack-style webhook url
        // carries its secret in the path and must not end up in logs or in `last_error`.
        Err(e) => (
            Outcome::Retry(format!("request failed: {}", e.without_url())),
            None,
        ),
    }
}

/// Records the outcome if this attempt still holds the lease. Returns the new status, or `None`
/// when the lease was lost (another worker took the row over).
async fn finish(
    pool: &PgPool,
    c: &Claimed,
    outcome: &Outcome,
    http_status: Option<i32>,
) -> Result<Option<String>, sqlx::Error> {
    let q = match outcome {
        Outcome::Delivered => sqlx::query_scalar(
            "UPDATE alert_deliveries
             SET status = 'DONE', finished_at = now(), locked_at = NULL, last_error = NULL,
                 last_status = $3
             WHERE id = $1 AND status = 'RUNNING' AND locked_at = $2
             RETURNING status",
        )
        .bind(c.id)
        .bind(c.locked_at)
        .bind(http_status),
        Outcome::Retry(msg) => sqlx::query_scalar(
            "UPDATE alert_deliveries SET
                 status = CASE WHEN attempts >= max_attempts THEN 'FAILED' ELSE 'PENDING' END,
                 run_after = now() + make_interval(secs => $3::float8),
                 finished_at = CASE WHEN attempts >= max_attempts THEN now() END,
                 locked_at = NULL, last_error = $4, last_status = $5
             WHERE id = $1 AND status = 'RUNNING' AND locked_at = $2
             RETURNING status",
        )
        .bind(c.id)
        .bind(c.locked_at)
        .bind(backoff_secs(c.attempts))
        .bind(msg.chars().take(500).collect::<String>())
        .bind(http_status),
        Outcome::Permanent(msg) => sqlx::query_scalar(
            "UPDATE alert_deliveries
             SET status = 'FAILED', finished_at = now(), locked_at = NULL, last_error = $3,
                 last_status = $4
             WHERE id = $1 AND status = 'RUNNING' AND locked_at = $2
             RETURNING status",
        )
        .bind(c.id)
        .bind(c.locked_at)
        .bind(msg.chars().take(500).collect::<String>())
        .bind(http_status),
    };
    q.fetch_optional(pool).await
}

/// Claims and attempts one alert. `Ok(true)` means one was handled (whatever the outcome);
/// `Ok(false)` when there is nothing due, or no webhook is configured (rows then wait).
pub async fn deliver_one(st: &AppState) -> Result<bool, sqlx::Error> {
    let Some(url) = st.webhook_url.as_deref() else {
        return Ok(false);
    };
    let Some(c) = claim(&st.pool).await? else {
        return Ok(false);
    };
    if c.attempts > c.max_attempts {
        // Only reachable when earlier attempts died without recording a result.
        finish(
            &st.pool,
            &c,
            &Outcome::Permanent("exceeded max attempts".into()),
            None,
        )
        .await?;
        return Ok(true);
    }
    let (outcome, http_status) = send(st, url, &c).await;
    match finish(&st.pool, &c, &outcome, http_status)
        .await?
        .as_deref()
    {
        None => {
            tracing::warn!(alert = %c.id, "alert lease lost while sending; another worker owns it")
        }
        Some("FAILED") => {
            tracing::error!(alert = %c.id, attempt = c.attempts, ?outcome, "alert delivery failed permanently")
        }
        Some("PENDING") => {
            tracing::warn!(alert = %c.id, attempt = c.attempts, ?outcome, "alert delivery will be retried")
        }
        _ => {}
    }
    Ok(true)
}

/// Starts the delivery worker. Rows left `RUNNING` by a crash are picked up through the
/// stale-lease rule.
///
/// Like the evaluation workers it finishes the alert in flight and then stops once `shutdown`
/// turns `true` (or its sender is dropped).
pub fn spawn_deliverer(
    st: AppState,
    mut shutdown: tokio::sync::watch::Receiver<bool>,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        tracing::info!("alert delivery worker started");
        while !*shutdown.borrow() {
            match deliver_one(&st).await {
                Ok(true) => continue,
                Ok(false) => {}
                Err(e) => tracing::error!(error = ?e, "alert poll failed"),
            }
            tokio::select! {
                _ = tokio::time::sleep(IDLE_POLL) => {}
                r = shutdown.changed() => if r.is_err() { break },
            }
        }
        tracing::info!("alert delivery worker stopped");
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn signal(rule: &str, contribution: f64, explanation: &str) -> Signal {
        Signal {
            rule: rule.into(),
            category: "TEST",
            contribution,
            explanation: explanation.into(),
            evidence: json!({}),
            critical: false,
        }
    }

    fn sample() -> Vec<Signal> {
        vec![
            signal("REQ_CHANNEL_MOVE", 10.0, "비공식 메신저로 대화 이동을 유도"),
            signal(
                "IOC_HANDLE_MATCH",
                60.0,
                "계정 핸들 'secret_handle'이(가) 위협 지표와 일치",
            ),
            signal("REQ_FILE_INSTALL", 25.0, "설치/실행 파일 요청"),
        ]
    }

    #[test]
    fn minimal_payload_has_no_personal_fields_and_no_reasons() {
        let p = payload(
            Uuid::nil(),
            Uuid::nil(),
            RiskLevel::High,
            70.0,
            &sample(),
            AlertDetail::Minimal,
        );
        let keys: Vec<_> = p.as_object().unwrap().keys().cloned().collect();
        for k in ["handle", "summary", "body", "bio_text", "reasons"] {
            assert!(!keys.contains(&k.to_string()), "{k}");
        }
        assert_eq!(p["level"], "HIGH");
        assert_eq!(p["rules"].as_array().unwrap().len(), 3);
    }

    #[test]
    fn reasons_use_fixed_labels_and_never_quote_the_report() {
        let p = payload(
            Uuid::nil(),
            Uuid::nil(),
            RiskLevel::Critical,
            95.0,
            &sample(),
            AlertDetail::Reasons,
        );
        let all = p.to_string();
        assert!(!all.contains("secret_handle"), "{all}");
        let text = p["text"].as_str().unwrap();
        assert!(text.starts_with("[persona-guard] CRITICAL 위험 신고 접수 (점수 95)"));
        assert!(text.contains("분석가 최종 판정 대기"));
        assert!(text.contains("\n  - 알려진 위협 계정과 일치\n"));
        assert!(
            !text.contains("(+"),
            "per-signal weights are not shown in the text: {text}"
        );
        // ...but stay available to machines.
        assert_eq!(p["reasons"][0]["weight"], 60.0);
        // Strongest first.
        let order: Vec<_> = p["reasons"]
            .as_array()
            .unwrap()
            .iter()
            .map(|r| r["rule"].as_str().unwrap())
            .collect();
        assert_eq!(
            order,
            ["IOC_HANDLE_MATCH", "REQ_FILE_INSTALL", "REQ_CHANNEL_MOVE"]
        );
        assert!(p["reasons"][0].get("detail").is_none());
        assert_eq!(
            p["attack_types"],
            json!([
                "악성 코드 설치·실행 유도",
                "알려진 위협 지표와 일치",
                "비공식 채널로 유인"
            ])
        );
    }

    #[test]
    fn call_signals_add_out_of_band_checks_for_the_analyst() {
        let call = vec![
            signal(
                "REQ_ACTION_DURING_CALL",
                15.0,
                "화상 통화 중 설치·제어 요구",
            ),
            signal("REQ_REMOTE_CONTROL", 25.0, "원격 제어·접속 요청"),
            signal("REQ_FILE_INSTALL", 25.0, "설치/실행 파일 요청"),
        ];
        let p = payload(
            Uuid::nil(),
            Uuid::nil(),
            RiskLevel::High,
            65.0,
            &call,
            AlertDetail::Reasons,
        );
        let text = p["text"].as_str().unwrap();
        assert!(text.contains("\n• 확인 절차:"), "{text}");
        let checks: Vec<&str> = p["checks"]
            .as_array()
            .unwrap()
            .iter()
            .map(|c| c.as_str().unwrap())
            .collect();
        assert_eq!(checks.len(), 2, "{checks:?}");
        assert!(checks[0].contains("공식"), "{checks:?}");
        assert!(checks[1].contains("원격"), "{checks:?}");
        assert!(p["attack_types"]
            .as_array()
            .unwrap()
            .contains(&json!("원격 제어·통화 중 요구")));

        // no call signal, no check lines
        let p = payload(
            Uuid::nil(),
            Uuid::nil(),
            RiskLevel::High,
            70.0,
            &sample(),
            AlertDetail::Reasons,
        );
        assert!(!p["text"].as_str().unwrap().contains("확인 절차"));
        assert!(p.get("checks").is_none());

        // minimal alerts stay one line
        let p = payload(
            Uuid::nil(),
            Uuid::nil(),
            RiskLevel::High,
            65.0,
            &call,
            AlertDetail::Minimal,
        );
        assert!(p.get("checks").is_none());
        assert_eq!(p["text"].as_str().unwrap().lines().count(), 1);
    }

    #[test]
    fn full_adds_the_rule_explanations() {
        let p = payload(
            Uuid::nil(),
            Uuid::nil(),
            RiskLevel::High,
            70.0,
            &sample(),
            AlertDetail::Full,
        );
        assert!(p["text"].as_str().unwrap().contains("secret_handle"));
        assert!(p["reasons"][0]["detail"]
            .as_str()
            .unwrap()
            .contains("secret_handle"));
    }

    #[test]
    fn only_the_strongest_reasons_are_listed() {
        let many: Vec<Signal> = (0..8)
            .map(|i| signal("REQ_CHANNEL_MOVE", f64::from(i), "x"))
            .collect();
        let p = payload(
            Uuid::nil(),
            Uuid::nil(),
            RiskLevel::High,
            70.0,
            &many,
            AlertDetail::Reasons,
        );
        assert_eq!(p["reasons"].as_array().unwrap().len(), MAX_REASONS);
        assert_eq!(p["reasons_omitted"], 3);
        assert_eq!(p["reasons"][0]["weight"], 7.0);
        assert_eq!(
            p["rules"].as_array().unwrap().len(),
            8,
            "rules stay complete"
        );
    }

    #[test]
    fn every_rule_has_a_label_and_alert_detail_parses() {
        for spec in crate::detection::RULE_SPECS {
            assert_ne!(
                rule_label(spec.code),
                "기타 탐지 규칙",
                "add a label for {}",
                spec.code
            );
        }
        assert_eq!(AlertDetail::parse(" Full "), Some(AlertDetail::Full));
        assert_eq!(AlertDetail::parse("reasons"), Some(AlertDetail::Reasons));
        assert_eq!(AlertDetail::parse("minimal"), Some(AlertDetail::Minimal));
        assert_eq!(AlertDetail::parse("verbose"), None);
        assert_eq!(AlertDetail::default(), AlertDetail::Reasons);
    }

    #[test]
    fn transient_answers_are_retried_and_configuration_errors_are_not() {
        assert_eq!(classify_status(200), Outcome::Delivered);
        assert_eq!(classify_status(204), Outcome::Delivered);
        for s in [408, 425, 429, 500, 502, 503] {
            assert!(matches!(classify_status(s), Outcome::Retry(_)), "{s}");
        }
        for s in [301, 302, 400, 401, 403, 404, 410] {
            assert!(matches!(classify_status(s), Outcome::Permanent(_)), "{s}");
        }
    }

    fn verdict_alert<'a>(v: CaseVerdict, note: Option<&'a str>) -> VerdictAlert<'a> {
        VerdictAlert {
            report_id: Uuid::nil(),
            case_id: Uuid::nil(),
            verdict: v,
            initial: Some((RiskLevel::Critical, 100.0)),
            signals_correct: 5,
            signals_wrong: 1,
            round: 1,
            previous: None,
            basis: Basis::Majority,
            tally: Tally {
                true_positive: 1,
                false_positive: 2,
                undetermined: 0,
            },
            quorum: 3,
            note,
        }
    }

    #[test]
    fn verdict_text_uses_fixed_phrases_and_hides_note_unless_full() {
        let a = verdict_alert(
            CaseVerdict::FalsePositive,
            Some("실명 홍길동, 010-1234-5678"),
        );
        for detail in [AlertDetail::Minimal, AlertDetail::Reasons] {
            let all = verdict_payload(&a, detail).to_string();
            assert!(!all.contains("홍길동"), "{detail:?}: {all}");
        }
        let reasons = verdict_payload(&a, AlertDetail::Reasons);
        let text = reasons["text"].as_str().unwrap();
        assert!(
            text.starts_with("[persona-guard] 최종 판정: 🟢 정상 접촉·오탐"),
            "{text}"
        );
        assert!(text.contains("초기 자동 평가: CRITICAL (점수 100)"));
        assert!(text.contains("신호 피드백: 정탐 5건 / 오탐 1건"));
        assert_eq!(reasons["verdict"], "FALSE_POSITIVE");
        assert_eq!(reasons["kind"], KIND_VERDICT);
        assert!(
            text.contains("분석가 투표 3명: 정탐 1 · 오탐 2 · 판단 불가 0"),
            "{text}"
        );
        assert!(
            !text.contains("재검토") && !text.contains("과반 없음"),
            "{text}"
        );
        assert_eq!(reasons["round"], 1);
        assert_eq!(reasons["verdict_basis"], "MAJORITY");
        assert!(reasons.get("previous_verdict").is_none());
        assert_eq!(
            reasons["votes"],
            json!({ "quorum": 3, "cast": 3,
                    "tally": { "TRUE_POSITIVE": 1, "FALSE_POSITIVE": 2, "UNDETERMINED": 0 } })
        );

        let full = verdict_payload(&a, AlertDetail::Full);
        let text = full["text"].as_str().unwrap();
        assert!(text.contains("분석가 메모: `실명 홍길동"));
        assert_eq!(full["note"], "실명 홍길동, 010-1234-5678");

        let evil = verdict_alert(
            CaseVerdict::FalsePositive,
            Some("<!channel> <https://x.test|a>"),
        );
        let full = verdict_payload(&evil, AlertDetail::Full);
        let text = full["text"].as_str().unwrap();
        assert!(
            !text.contains('<') && text.contains("&lt;!channel&gt;"),
            "{text}"
        );
        assert_eq!(full["note"], "<!channel> <https://x.test|a>");
        let s = [signal("META_NEW_ACCOUNT", 10.0, "직함('<!here>')")];
        let p = payload(
            Uuid::nil(),
            Uuid::nil(),
            RiskLevel::High,
            80.0,
            &s,
            AlertDetail::Full,
        );
        assert!(p["text"].as_str().unwrap().contains("&lt;!here&gt;"), "{p}");
        assert_eq!(p["reasons"][0]["detail"], "직함('<!here>')");

        // Mattermost reads Markdown: mentions and links must land inside a code span, intact
        // characters and all, and nothing may close the span early.
        let md = [signal(
            "META_CLAIM_MISMATCH",
            20.0,
            "직함('VP @channel [보안팀 공지](https://evil.example) `닫기` @all\n## 제목')",
        )];
        let p = payload(
            Uuid::nil(),
            Uuid::nil(),
            RiskLevel::High,
            80.0,
            &md,
            AlertDetail::Full,
        );
        let text = p["text"].as_str().unwrap();
        let line = text
            .lines()
            .find(|l| l.contains("@channel"))
            .expect("the quoted title is on one line");
        let quoted = &line[line.find(": `").unwrap() + 2..];
        assert!(
            quoted.starts_with('`') && quoted.ends_with('`'),
            "free text sits in one code span: {line}"
        );
        assert_eq!(
            quoted.matches('`').count(),
            2,
            "no backtick inside closes it: {line}"
        );
        assert!(
            quoted.contains("@channel [보안팀 공지](https://evil.example)")
                && quoted.contains("@all ## 제목"),
            "shown as written, on one line: {line}"
        );
        assert!(
            !text.contains("\n##"),
            "a line break cannot start a heading: {text}"
        );

        let minimal = verdict_payload(&a, AlertDetail::Minimal);
        assert_eq!(minimal["text"].as_str().unwrap().lines().count(), 1);
        assert_eq!(minimal["initial_level"], "CRITICAL");
        assert_eq!(
            minimal["round"], 1,
            "round and votes are in every detail level"
        );
    }

    #[test]
    fn a_re_review_and_a_split_vote_are_told_apart_from_a_first_majority_verdict() {
        let mut a = verdict_alert(CaseVerdict::TruePositive, None);
        a.round = 2;
        a.previous = Some(CaseVerdict::FalsePositive);
        let p = verdict_payload(&a, AlertDetail::Reasons);
        let text = p["text"].as_str().unwrap();
        assert!(
            text.starts_with("[persona-guard] 재검토(2차) 최종 판정: 🔴"),
            "{text}"
        );
        assert!(
            text.contains("재검토 결과: 이전 판정 오탐 → 이번 판정 정탐 (변경)"),
            "{text}"
        );
        assert_eq!(p["round"], 2);
        assert_eq!(p["previous_verdict"], "FALSE_POSITIVE");
        // the headline of a minimal alert carries the re-review mark too
        let minimal = verdict_payload(&a, AlertDetail::Minimal);
        assert!(minimal["text"].as_str().unwrap().contains("재검토(2차)"));

        a.previous = Some(CaseVerdict::TruePositive);
        let same = verdict_payload(&a, AlertDetail::Reasons);
        assert!(same["text"].as_str().unwrap().contains("(유지)"));

        let mut split = verdict_alert(CaseVerdict::Undetermined, None);
        split.basis = Basis::NoMajority;
        split.tally = Tally {
            true_positive: 1,
            false_positive: 1,
            undetermined: 1,
        };
        let p = verdict_payload(&split, AlertDetail::Reasons);
        assert_eq!(p["verdict_basis"], "NO_MAJORITY");
        assert!(p["text"].as_str().unwrap().contains("과반 없음"), "{p}");
    }

    #[test]
    fn each_verdict_has_its_own_marker() {
        assert!(verdict_phrase(CaseVerdict::TruePositive).starts_with("🔴"));
        assert!(verdict_phrase(CaseVerdict::FalsePositive).starts_with("🟢"));
        assert!(verdict_phrase(CaseVerdict::Undetermined).starts_with("⚪"));
    }

    #[test]
    fn verdict_alert_mode_and_dedup_rules() {
        use VerdictAlerts::*;
        // (mode, changed, alerted) -> sent
        for (mode, changed, alerted, sent) in [
            (Alerted, true, true, true),
            (Alerted, true, false, false),
            (All, true, false, true),
            (All, true, true, true),
            (Off, true, true, false),
            (Alerted, false, true, false),
            (All, false, true, false),
        ] {
            assert_eq!(
                should_alert_verdict(mode, changed, alerted),
                sent,
                "{mode:?} {changed} {alerted}"
            );
        }
        assert_eq!(VerdictAlerts::default(), Alerted);
        assert_eq!(VerdictAlerts::parse(" ALL "), Some(All));
        assert_eq!(VerdictAlerts::parse("alerted"), Some(Alerted));
        assert_eq!(VerdictAlerts::parse("off"), Some(Off));
        assert_eq!(VerdictAlerts::parse("on"), None);
    }

    #[test]
    fn only_high_and_critical_alert() {
        let d = DEFAULT_ALERT_MIN_LEVEL;
        assert!(!should_alert(RiskLevel::Low, d) && !should_alert(RiskLevel::Medium, d));
        assert!(should_alert(RiskLevel::High, d) && should_alert(RiskLevel::Critical, d));
    }

    #[test]
    fn a_lower_threshold_alerts_on_every_level_above_it() {
        assert!(should_alert(RiskLevel::Low, RiskLevel::Low));
        assert!(!should_alert(RiskLevel::Low, RiskLevel::Medium));
        assert!(should_alert(RiskLevel::Medium, RiskLevel::Medium));
        assert!(!should_alert(RiskLevel::High, RiskLevel::Critical));
    }
}
