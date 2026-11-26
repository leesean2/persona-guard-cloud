use std::collections::BTreeMap;

use axum::{
    extract::{Path, Query, State},
    http::StatusCode,
    Json,
};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Deserializer};
use serde_json::{json, Value};
use sqlx::Row;
use uuid::Uuid;

use crate::{
    auth::{Auth, TokenSource},
    db,
    domain::{check_text_bounds, CaseVerdict, RiskLevel, Role},
    error::AppError,
    notify::{self, VerdictAlerts},
    quorum::{self, Outcome as QuorumOutcome, Tally},
    AppState,
};

#[derive(Deserialize)]
pub struct ListParams {
    status: Option<String>,
    level: Option<String>,
    /// `true`: only cases drawn by `POST /cases/review-sample`; `false`: only the others.
    sampled: Option<bool>,
}

/// `GET /cases` — analyst queue, most severe first.
pub async fn list(
    State(st): State<AppState>,
    Auth(claims): Auth,
    Query(p): Query<ListParams>,
) -> Result<Json<Value>, AppError> {
    claims.role.require(Role::Analyst)?;
    if let Some(s) = &p.status {
        if !["NEW", "IN_REVIEW", "CLOSED"].contains(&s.as_str()) {
            return Err(AppError::bad_request("unknown status"));
        }
    }
    if let Some(l) = &p.level {
        if RiskLevel::parse(l).is_none() {
            return Err(AppError::bad_request("unknown level"));
        }
    }
    let rows = sqlx::query(
        "SELECT c.id, c.report_id, c.status::text AS status, c.verdict::text AS verdict,
                c.verdict_basis, c.review_round,
                c.assigned_to, c.opened_at, c.review_sampled_at,
                l.level::text AS level, l.score::float8 AS score,
                a.platform::text AS platform, a.handle,
                COALESCE(vt.cast_votes, 0) AS cast_votes,
                COALESCE(vt.tp, 0) AS tp_votes,
                COALESCE(vt.fp, 0) AS fp_votes,
                COALESCE(vt.un, 0) AS un_votes,
                vt.my_verdict, vt.my_note,
                COALESCE(vt.my_feedback, '{}'::jsonb) AS my_feedback
         FROM cases c
         JOIN reports r ON r.id = c.report_id
         JOIN external_accounts a ON a.id = r.account_id
         LEFT JOIN LATERAL (
             SELECT level, score FROM assessments x
             WHERE x.report_id = r.id ORDER BY x.created_at DESC LIMIT 1
         ) l ON TRUE
         LEFT JOIN LATERAL (
             SELECT count(*)::int AS cast_votes,
                    count(*) FILTER (WHERE v.verdict = 'TRUE_POSITIVE')::int AS tp,
                    count(*) FILTER (WHERE v.verdict = 'FALSE_POSITIVE')::int AS fp,
                    count(*) FILTER (WHERE v.verdict = 'UNDETERMINED')::int AS un,
                    max(v.verdict::text) FILTER (WHERE v.analyst_id = $4) AS my_verdict,
                    max(v.note) FILTER (WHERE v.analyst_id = $4) AS my_note,
                    (array_agg(v.signal_feedback) FILTER (WHERE v.analyst_id = $4))[1] AS my_feedback
             FROM case_votes v
             WHERE v.case_id = c.id AND v.round = c.review_round
         ) vt ON TRUE
         WHERE ($1::text IS NULL OR c.status::text = $1)
           AND ($2::text IS NULL OR l.level::text = $2)
           AND ($3::bool IS NULL OR (c.review_sampled_at IS NOT NULL) = $3)
         ORDER BY l.level DESC NULLS LAST, c.opened_at DESC
         LIMIT 200",
    )
    .bind(p.status)
    .bind(p.level)
    .bind(p.sampled)
    .bind(claims.sub)
    .fetch_all(&st.pool)
    .await?;

    let quorum = st.verdict_quorum;
    let majority = quorum::majority(quorum);
    let items = rows
        .iter()
        .map(|r| -> Result<Value, sqlx::Error> {
            let status: String = r.try_get("status")?;
            let round: i32 = r.try_get("review_round")?;
            let cast = r.try_get::<i32, _>("cast_votes")?.max(0) as u32;
            let remaining = if status == "CLOSED" {
                0
            } else {
                quorum.saturating_sub(cast)
            };
            let tally = Tally {
                true_positive: r.try_get::<i32, _>("tp_votes")?.max(0) as u32,
                false_positive: r.try_get::<i32, _>("fp_votes")?.max(0) as u32,
                undetermined: r.try_get::<i32, _>("un_votes")?.max(0) as u32,
            };
            let votes_tally = visible_tally(&status, tally);
            Ok(json!({
                "id": r.try_get::<Uuid, _>("id")?,
                "report_id": r.try_get::<Uuid, _>("report_id")?,
                "status": status,
                "verdict": r.try_get::<Option<String>, _>("verdict")?,
                "verdict_basis": r.try_get::<Option<String>, _>("verdict_basis")?,
                "assigned_to": r.try_get::<Option<Uuid>, _>("assigned_to")?,
                "opened_at": r.try_get::<DateTime<Utc>, _>("opened_at")?,
                "review_sampled_at": r.try_get::<Option<DateTime<Utc>>, _>("review_sampled_at")?,
                "level": r.try_get::<Option<String>, _>("level")?,
                "score": r.try_get::<Option<f64>, _>("score")?,
                "platform": r.try_get::<String, _>("platform")?,
                "handle": r.try_get::<String, _>("handle")?,
                "votes": {
                    "round": round,
                    "quorum": quorum,
                    "majority": majority,
                    "cast": cast,
                    "remaining": remaining,
                    "my_verdict": r.try_get::<Option<String>, _>("my_verdict")?,
                    "my_note": r.try_get::<Option<String>, _>("my_note")?,
                    "my_signal_feedback": r.try_get::<Value, _>("my_feedback")?,
                    "tally": votes_tally,
                    // Only analysts vote and reopen; the analyst screen hides both for admins.
                    "can_review": claims.role.is_reviewer(),
                },
            }))
        })
        .collect::<Result<Vec<_>, _>>()?;
    Ok(Json(json!({ "items": items })))
}

/// `GET /cases/:id` — case, reported account, latest assessment and the event timeline.
pub async fn get_one(
    State(st): State<AppState>,
    Auth(claims): Auth,
    Path(id): Path<Uuid>,
) -> Result<Json<Value>, AppError> {
    claims.role.require(Role::Analyst)?;
    let c = sqlx::query(
        "SELECT c.id, c.report_id, c.status::text AS status, c.verdict::text AS verdict,
                c.verdict_basis, c.review_round,
                c.verdict_note, c.assigned_to, c.opened_at, c.closed_at,
                a.platform::text AS platform, a.handle, l.level::text AS level,
                l.score::float8 AS score,
                COALESCE(vt.cast_votes, 0) AS cast_votes,
                COALESCE(vt.tp, 0) AS tp_votes,
                COALESCE(vt.fp, 0) AS fp_votes,
                COALESCE(vt.un, 0) AS un_votes,
                vt.my_verdict, vt.my_note,
                COALESCE(vt.my_feedback, '{}'::jsonb) AS my_feedback
         FROM cases c
         JOIN reports r ON r.id = c.report_id
         JOIN external_accounts a ON a.id = r.account_id
         LEFT JOIN LATERAL (
             SELECT level, score FROM assessments x
             WHERE x.report_id = r.id ORDER BY x.created_at DESC LIMIT 1
         ) l ON TRUE
         LEFT JOIN LATERAL (
             SELECT count(*)::int AS cast_votes,
                    count(*) FILTER (WHERE v.verdict = 'TRUE_POSITIVE')::int AS tp,
                    count(*) FILTER (WHERE v.verdict = 'FALSE_POSITIVE')::int AS fp,
                    count(*) FILTER (WHERE v.verdict = 'UNDETERMINED')::int AS un,
                    max(v.verdict::text) FILTER (WHERE v.analyst_id = $2) AS my_verdict,
                    max(v.note) FILTER (WHERE v.analyst_id = $2) AS my_note,
                    (array_agg(v.signal_feedback) FILTER (WHERE v.analyst_id = $2))[1] AS my_feedback
             FROM case_votes v
             WHERE v.case_id = c.id AND v.round = c.review_round
         ) vt ON TRUE
         WHERE c.id = $1",
    )
    .bind(id)
    .bind(claims.sub)
    .fetch_optional(&st.pool)
    .await?
    .ok_or(AppError::NotFound)?;

    let status: String = c.try_get("status")?;
    let voting_open = status != "CLOSED";
    let events = sqlx::query(
        "SELECT id, actor_id, event_type, body, created_at
         FROM case_events WHERE case_id = $1 ORDER BY created_at, id",
    )
    .bind(id)
    .fetch_all(&st.pool)
    .await?
    .iter()
    .map(|e| -> Result<Value, sqlx::Error> {
        let event_type: String = e.try_get("event_type")?;
        // Blind voting: VOTE events written before votes became secret carry the verdict in their
        // body. While the case is open the timeline only says that someone voted.
        let body = e
            .try_get::<Option<String>, _>("body")?
            .filter(|_| !(voting_open && event_type == "VOTE"));
        Ok(json!({
            "id": e.try_get::<Uuid, _>("id")?,
            "actor_id": e.try_get::<Uuid, _>("actor_id")?,
            "type": event_type,
            "body": body,
            "created_at": e.try_get::<DateTime<Utc>, _>("created_at")?,
        }))
    })
    .collect::<Result<Vec<_>, _>>()?;

    db::audit(
        &st.pool,
        claims.sub,
        "VIEW_CASE",
        "case",
        Some(id),
        json!({}),
    )
    .await;

    let round: i32 = c.try_get("review_round")?;
    let quorum = st.verdict_quorum;
    let cast = c.try_get::<i32, _>("cast_votes")?.max(0) as u32;
    let remaining = if status == "CLOSED" {
        0
    } else {
        quorum.saturating_sub(cast)
    };
    let tally = Tally {
        true_positive: c.try_get::<i32, _>("tp_votes")?.max(0) as u32,
        false_positive: c.try_get::<i32, _>("fp_votes")?.max(0) as u32,
        undetermined: c.try_get::<i32, _>("un_votes")?.max(0) as u32,
    };

    let votes_tally = visible_tally(&status, tally);
    // Once the case is closed the individual votes are shown side by side, with each analyst's
    // note and per-signal judgements, so the reasoning behind a split can be compared.
    let ballots: Value = if voting_open {
        Value::Null
    } else {
        sqlx::query(
            "SELECT analyst_id, verdict::text AS verdict, note, signal_feedback, created_at
             FROM case_votes WHERE case_id = $1 AND round = $2
             ORDER BY created_at, analyst_id",
        )
        .bind(id)
        .bind(round)
        .fetch_all(&st.pool)
        .await?
        .iter()
        .map(|v| -> Result<Value, sqlx::Error> {
            Ok(json!({
                "analyst_id": v.try_get::<Uuid, _>("analyst_id")?,
                "verdict": v.try_get::<String, _>("verdict")?,
                "note": v.try_get::<Option<String>, _>("note")?,
                "signal_feedback": v.try_get::<Value, _>("signal_feedback")?,
                "voted_at": v.try_get::<DateTime<Utc>, _>("created_at")?,
            }))
        })
        .collect::<Result<Vec<_>, _>>()?
        .into()
    };
    Ok(Json(json!({
        "id": id,
        "report_id": c.try_get::<Uuid, _>("report_id")?,
        "status": status,
        "verdict": c.try_get::<Option<String>, _>("verdict")?,
        "verdict_basis": c.try_get::<Option<String>, _>("verdict_basis")?,
        "verdict_note": c.try_get::<Option<String>, _>("verdict_note")?,
        "assigned_to": c.try_get::<Option<Uuid>, _>("assigned_to")?,
        "opened_at": c.try_get::<DateTime<Utc>, _>("opened_at")?,
        "closed_at": c.try_get::<Option<DateTime<Utc>>, _>("closed_at")?,
        "account": {
            "platform": c.try_get::<String, _>("platform")?,
            "handle": c.try_get::<String, _>("handle")?,
        },
        "level": c.try_get::<Option<String>, _>("level")?,
        "score": c.try_get::<Option<f64>, _>("score")?,
        "votes": {
            "round": round,
            "quorum": quorum,
            "majority": quorum::majority(quorum),
            "cast": cast,
            "remaining": remaining,
            "my_verdict": c.try_get::<Option<String>, _>("my_verdict")?,
            "my_note": c.try_get::<Option<String>, _>("my_note")?,
            "my_signal_feedback": c.try_get::<Value, _>("my_feedback")?,
            "tally": votes_tally,
            "ballots": ballots,
            "can_review": claims.role.is_reviewer(),
        },
        "events": events,
    })))
}

/// Blind voting: how the others voted is shown only once the case is closed. While it is open an
/// analyst sees how many voted (`cast`) and their own vote, so a later vote cannot simply follow
/// the earlier ones and the quorum stays a set of independent judgements.
fn visible_tally(status: &str, tally: Tally) -> Value {
    if status == "CLOSED" {
        tally.to_json()
    } else {
        Value::Null
    }
}

/// Distinguishes "field absent" (`None`) from "explicit null" (`Some(None)`), so a PATCH can
/// both leave the assignee alone and clear it.
fn present<'de, D, T>(d: D) -> Result<Option<Option<T>>, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de>,
{
    Option::<T>::deserialize(d).map(Some)
}

#[derive(Deserialize)]
pub struct PatchBody {
    status: Option<String>,
    #[serde(default, deserialize_with = "present")]
    assigned_to: Option<Option<Uuid>>,
    /// Why a closed case is reopened. Required for that (and only used for that): a confirmed
    /// verdict is not thrown away without a stated reason.
    reason: Option<String>,
}

/// Shortest reopen reason accepted: enough to rule out "." or "x", not a quality check.
const MIN_REOPEN_REASON: usize = 5;
const MAX_REOPEN_REASON: usize = 1000;

/// `PATCH /cases/:id` — start review, reopen, assign or unassign.
/// Closing is only possible through `POST /cases/:id/verdict`, so a closed case always has a label.
/// Reopening a closed case is an analyst action (admins do not review cases) and needs a `reason`.
pub async fn patch(
    State(st): State<AppState>,
    Auth(claims): Auth,
    Path(id): Path<Uuid>,
    Json(body): Json<PatchBody>,
) -> Result<Json<Value>, AppError> {
    claims.role.require(Role::Analyst)?;
    let new_status = match body.status.as_deref() {
        None => None,
        Some(s @ ("NEW" | "IN_REVIEW")) => Some(s),
        Some("CLOSED") => {
            return Err(AppError::bad_request(
                "close a case with POST /cases/:id/verdict",
            ))
        }
        Some(_) => return Err(AppError::bad_request("unknown status")),
    };
    if new_status.is_none() && body.assigned_to.is_none() {
        return Err(AppError::bad_request("nothing to update"));
    }

    let mut tx = st.pool.begin().await?;
    let current = sqlx::query(
        "SELECT status::text AS status, assigned_to, review_round FROM cases
         WHERE id = $1 FOR UPDATE",
    )
    .bind(id)
    .fetch_optional(&mut *tx)
    .await?
    .ok_or(AppError::NotFound)?;
    let old_status: String = current.try_get("status")?;
    let old_assignee: Option<Uuid> = current.try_get("assigned_to")?;

    if let Some(Some(uid)) = body.assigned_to {
        let ok: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM users
                            WHERE id = $1 AND is_active AND role IN ('ANALYST','ADMIN'))",
        )
        .bind(uid)
        .fetch_one(&mut *tx)
        .await?;
        if !ok {
            return Err(AppError::bad_request(
                "assignee must be an active analyst or admin",
            ));
        }
    }

    let set_assignee = body.assigned_to.is_some();
    let assignee = body.assigned_to.flatten();
    // Reopening a closed case is an analyst action: it drops the confirmed verdict and its
    // per-signal feedback and starts a new voting round (earlier rounds stay in `case_votes`).
    let reopening = new_status.is_some() && old_status == "CLOSED";
    let reason = body.reason.as_deref().map(str::trim).unwrap_or("");
    if reopening {
        claims.role.require_reviewer()?;
        if reason.contains('\0') {
            return Err(AppError::bad_request("reason contains invalid characters"));
        }
        let len = reason.chars().count();
        if !(MIN_REOPEN_REASON..=MAX_REOPEN_REASON).contains(&len) {
            return Err(AppError::bad_request(format!(
                "reason: reopening a closed case needs a reason of {MIN_REOPEN_REASON}-{MAX_REOPEN_REASON} characters"
            )));
        }
        // The round being left keeps its verdict, who reopened it and why.
        let closed_round: i32 = current.try_get("review_round")?;
        sqlx::query(
            "UPDATE case_rounds SET reopened_at = now(), reopened_by = $3, reopen_reason = $4
             WHERE case_id = $1 AND round = $2",
        )
        .bind(id)
        .bind(closed_round)
        .bind(claims.sub)
        .bind(reason)
        .execute(&mut *tx)
        .await?;
        sqlx::query(
            "INSERT INTO case_events (case_id, actor_id, event_type, body)
             VALUES ($1, $2, 'REOPEN', $3)",
        )
        .bind(id)
        .bind(claims.sub)
        .bind(reason)
        .execute(&mut *tx)
        .await?;
        sqlx::query("DELETE FROM signal_feedback WHERE case_id = $1")
            .bind(id)
            .execute(&mut *tx)
            .await?;
    }
    sqlx::query(
        "UPDATE cases SET
             status = COALESCE($2::text::case_status, status),
             assigned_to = CASE WHEN $3 THEN $4 ELSE assigned_to END,
             review_round = CASE WHEN $2::text IS NOT NULL AND status = 'CLOSED' THEN review_round + 1 ELSE review_round END,
             verdict = CASE WHEN $2::text IS NOT NULL AND status = 'CLOSED' THEN NULL ELSE verdict END,
             verdict_basis = CASE WHEN $2::text IS NOT NULL AND status = 'CLOSED' THEN NULL ELSE verdict_basis END,
             verdict_note = CASE WHEN $2::text IS NOT NULL AND status = 'CLOSED' THEN NULL ELSE verdict_note END,
             closed_at = CASE WHEN $2::text IS NOT NULL AND status = 'CLOSED' THEN NULL ELSE closed_at END
         WHERE id = $1",
    )
    .bind(id)
    .bind(new_status)
    .bind(set_assignee)
    .bind(assignee)
    .execute(&mut *tx)
    .await?;

    if let Some(s) = new_status.filter(|s| *s != old_status) {
        sqlx::query(
            "INSERT INTO case_events (case_id, actor_id, event_type, body)
             VALUES ($1, $2, 'STATUS_CHANGE', $3)",
        )
        .bind(id)
        .bind(claims.sub)
        .bind(format!("{old_status} -> {s}"))
        .execute(&mut *tx)
        .await?;
    }
    if set_assignee && assignee != old_assignee {
        sqlx::query(
            "INSERT INTO case_events (case_id, actor_id, event_type, body)
             VALUES ($1, $2, 'ASSIGN', $3)",
        )
        .bind(id)
        .bind(claims.sub)
        .bind(assignee.map_or_else(|| "unassigned".to_string(), |u| u.to_string()))
        .execute(&mut *tx)
        .await?;
    }
    tx.commit().await?;

    db::audit(
        &st.pool,
        claims.sub,
        "UPDATE_CASE",
        "case",
        Some(id),
        json!({
            "status": new_status,
            "assigned_to": assignee,
            "assignee_changed": set_assignee,
            "reopened": reopening,
            "reopen_reason": reopening.then_some(reason),
        }),
    )
    .await;
    Ok(Json(json!({
        "id": id,
        "status": new_status.unwrap_or(&old_status),
        "assigned_to": if set_assignee { assignee } else { old_assignee },
    })))
}

#[derive(Deserialize)]
pub struct CommentBody {
    body: String,
}

/// `POST /cases/:id/comments` — analyst note on the case timeline.
pub async fn comment(
    State(st): State<AppState>,
    Auth(claims): Auth,
    Path(id): Path<Uuid>,
    Json(body): Json<CommentBody>,
) -> Result<(StatusCode, Json<Value>), AppError> {
    claims.role.require(Role::Analyst)?;
    let text = body.body.trim();
    check_text_bounds(text, "comment", 1, 5000)?;
    let event_id: Uuid = sqlx::query_scalar(
        "INSERT INTO case_events (case_id, actor_id, event_type, body)
         SELECT id, $2, 'COMMENT', $3 FROM cases WHERE id = $1
         RETURNING id",
    )
    .bind(id)
    .bind(claims.sub)
    .bind(text)
    .fetch_optional(&st.pool)
    .await?
    .ok_or(AppError::NotFound)?;

    db::audit(
        &st.pool,
        claims.sub,
        "CASE_COMMENT",
        "case",
        Some(id),
        json!({ "event_id": event_id }),
    )
    .await;
    Ok((StatusCode::CREATED, Json(json!({ "id": event_id }))))
}

#[derive(Deserialize)]
pub struct VerdictBody {
    verdict: CaseVerdict,
    note: Option<String>,
    /// Optional per-signal judgement on the assessment being judged: rule code -> CORRECT|WRONG.
    /// Only rules that fired in the latest assessment may be judged.
    #[serde(default)]
    signal_feedback: std::collections::BTreeMap<String, SignalJudgement>,
    /// The review round the analyst was looking at (`votes.round`). Optional; when given and the
    /// case has since been reopened into another round, the vote is refused instead of silently
    /// counting in a round the analyst never saw.
    round: Option<i32>,
}

#[derive(Debug, Clone, Copy, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum SignalJudgement {
    /// The signal's claim is true (the domain is new, the message did ask to run code, ...),
    /// whatever the case verdict.
    Correct,
    /// The signal's claim is false (it misread the message, the domain is old, ...).
    Wrong,
}

impl SignalJudgement {
    fn as_str(self) -> &'static str {
        match self {
            Self::Correct => "CORRECT",
            Self::Wrong => "WRONG",
        }
    }
}

const MAX_SIGNAL_FEEDBACK: usize = 32;

/// `POST /cases/:id/verdict` — record an analyst's verdict vote; close the case once a majority
/// of the quorum agrees (or the whole quorum has voted without one: UNDETERMINED / `NO_MAJORITY`).
/// A vote is final: an analyst votes once per round, so everyone in a round judged the case as it
/// was when they voted and nobody adjusts their vote to the others'. Closed cases refuse further
/// votes until an analyst reopens them (`PATCH /cases/:id`), which starts a new round.
/// Admins do not vote: case review is the analysts' job (see `Role::require_reviewer`).
///
/// One person, one vote. `case_votes` allows one vote per user id, so two more rules keep a user
/// id from standing for more or less than one independent person:
///
/// * where company SSO is configured, only SSO tokens may vote. A shared-secret (HS256) token
///   can be minted for any user id by whoever holds `JWT_SECRET`, so one person could vote as
///   three; an SSO token names the one person the identity provider signed in;
/// * whoever filed the report does not vote on its case: they are a party to it, not a reviewer.
pub async fn verdict(
    State(st): State<AppState>,
    Auth(claims): Auth,
    source: TokenSource,
    Path(id): Path<Uuid>,
    Json(body): Json<VerdictBody>,
) -> Result<Json<Value>, AppError> {
    claims.role.require_reviewer()?;
    if st.oidc.is_some() && source != TokenSource::Sso {
        return Err(AppError::denied(
            "votes need a company SSO token: a shared-secret token does not identify one person",
        ));
    }
    if let Some(n) = body.note.as_deref() {
        check_text_bounds(n, "note", 0, 2000)?;
    }
    if body.signal_feedback.len() > MAX_SIGNAL_FEEDBACK {
        return Err(AppError::bad_request(format!(
            "at most {MAX_SIGNAL_FEEDBACK} signal_feedback entries"
        )));
    }
    if let Some(k) = body
        .signal_feedback
        .keys()
        .find(|k| k.is_empty() || k.len() > 64 || k.chars().any(char::is_control))
    {
        return Err(AppError::bad_request(format!(
            "signal_feedback: invalid rule code '{}'",
            k.chars().take(32).collect::<String>()
        )));
    }

    let mut tx = st.pool.begin().await?;
    // Lock the case row so concurrent votes in the same round are serialized and only the vote
    // that decides the round closes the case and queues the verdict alert.
    let (was_closed, round, report_id, reporter_id): (bool, i32, Uuid, Option<Uuid>) =
        sqlx::query_as(
            "SELECT c.status = 'CLOSED', c.review_round, c.report_id, r.reporter_id
             FROM cases c JOIN reports r ON r.id = c.report_id
             WHERE c.id = $1 FOR UPDATE OF c",
        )
        .bind(id)
        .fetch_optional(&mut *tx)
        .await?
        .ok_or(AppError::NotFound)?;
    if reporter_id == Some(claims.sub) {
        return Err(AppError::denied(
            "you reported this case; its reporter cannot vote on it",
        ));
    }
    if was_closed {
        return Err(AppError::conflict(
            "case is already closed; an analyst can reopen it for re-review",
        ));
    }
    if body.round.is_some_and(|r| r != round) {
        return Err(AppError::conflict(
            "the case was reopened for a new review round; reload it and vote again",
        ));
    }

    let latest_assessment: Option<Uuid> = sqlx::query_scalar(
        "SELECT id FROM assessments WHERE report_id = $1 ORDER BY created_at DESC LIMIT 1",
    )
    .bind(report_id)
    .fetch_optional(&mut *tx)
    .await?;
    if !body.signal_feedback.is_empty() {
        let Some(assessment_id) = latest_assessment else {
            return Err(AppError::bad_request(
                "signal_feedback: the report has no assessment yet",
            ));
        };
        let fired: Vec<String> = sqlx::query_scalar(
            "SELECT d.code FROM signals s JOIN detection_rules d ON d.id = s.rule_id
             WHERE s.assessment_id = $1",
        )
        .bind(assessment_id)
        .fetch_all(&mut *tx)
        .await?;
        // Dropping `tx` on an error rolls the vote back too: all or nothing.
        if let Some(code) = body.signal_feedback.keys().find(|c| !fired.contains(c)) {
            return Err(AppError::bad_request(format!(
                "signal_feedback: {code} did not fire in the assessment being judged"
            )));
        }
    }

    let fb_map: BTreeMap<String, String> = body
        .signal_feedback
        .iter()
        .map(|(k, v)| (k.clone(), v.as_str().to_string()))
        .collect();
    let recorded = sqlx::query(
        "INSERT INTO case_votes (case_id, round, analyst_id, verdict, note, signal_feedback, assessment_id)
         VALUES ($1, $2, $3, $4::text::case_verdict, $5, $6, $7)
         ON CONFLICT (case_id, round, analyst_id) DO NOTHING",
    )
    .bind(id)
    .bind(round)
    .bind(claims.sub)
    .bind(body.verdict.as_str())
    .bind(&body.note)
    .bind(sqlx::types::Json(&fb_map))
    .bind(latest_assessment)
    .execute(&mut *tx)
    .await?;
    if recorded.rows_affected() == 0 {
        return Err(AppError::conflict(
            "you have already voted in this round; a vote cannot be changed",
        ));
    }

    let vote_rows = sqlx::query(
        "SELECT verdict::text AS verdict, note, signal_feedback
         FROM case_votes WHERE case_id = $1 AND round = $2
         ORDER BY created_at, analyst_id",
    )
    .bind(id)
    .bind(round)
    .fetch_all(&mut *tx)
    .await?;
    let mut verdicts = Vec::with_capacity(vote_rows.len());
    let mut notes = Vec::new();
    let mut feedbacks: Vec<BTreeMap<String, String>> = Vec::with_capacity(vote_rows.len());
    for r in &vote_rows {
        let v_str: String = r.try_get("verdict")?;
        if let Some(v) = CaseVerdict::parse(&v_str) {
            verdicts.push(v);
        }
        if let Some(n) = r
            .try_get::<Option<String>, _>("note")?
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
        {
            notes.push(n);
        }
        let fb: Value = r.try_get("signal_feedback")?;
        if let Some(obj) = fb.as_object() {
            let m = obj
                .iter()
                .filter_map(|(k, v)| v.as_str().map(|s| (k.clone(), s.to_string())))
                .collect();
            feedbacks.push(m);
        }
    }

    let tally = Tally::of(&verdicts);
    let quorum = st.verdict_quorum;
    let majority = quorum::majority(quorum);
    match quorum::tally(&verdicts, quorum) {
        QuorumOutcome::Pending { cast, remaining } => {
            sqlx::query(
                "UPDATE cases
                 SET status = 'IN_REVIEW', assigned_to = COALESCE(assigned_to, $2)
                 WHERE id = $1",
            )
            .bind(id)
            .bind(claims.sub)
            .execute(&mut *tx)
            .await?;
            // The timeline records that this analyst voted, not what: votes stay secret until the
            // case closes (the vote itself is in `case_votes`).
            sqlx::query(
                "INSERT INTO case_events (case_id, actor_id, event_type, body)
                 VALUES ($1, $2, 'VOTE', NULL)",
            )
            .bind(id)
            .bind(claims.sub)
            .execute(&mut *tx)
            .await?;
            tx.commit().await?;

            db::audit(
                &st.pool,
                claims.sub,
                "CASE_VOTE",
                "case",
                Some(id),
                // No verdict here: the audit log is readable while the case is still open, so
                // writing it would let its readers see open votes. The vote itself is kept in `case_votes` (and
                // shown as `ballots` once the case closes); the round's CASE_VERDICT entry
                // records the decision.
                json!({
                    "round": round,
                    "cast": cast,
                    "quorum": quorum,
                    "report_id": report_id,
                    "signal_feedback": body.signal_feedback.len(),
                }),
            )
            .await;

            Ok(Json(json!({
                "id": id,
                "status": "IN_REVIEW",
                "verdict": Value::Null,
                "verdict_basis": Value::Null,
                "my_verdict": body.verdict.as_str(),
                "signal_feedback": body.signal_feedback.len(),
                "alert_queued": false,
                "votes": {
                    "round": round,
                    "quorum": quorum,
                    "majority": majority,
                    "cast": cast,
                    "remaining": remaining,
                    "my_verdict": body.verdict.as_str(),
                    "tally": Value::Null,
                },
            })))
        }
        QuorumOutcome::Decided {
            verdict: final_verdict,
            basis,
        } => {
            let combined_note = (!notes.is_empty()).then(|| notes.join("\n"));
            sqlx::query(
                "UPDATE cases
                 SET verdict = $2::text::case_verdict, verdict_basis = $3, verdict_note = $4,
                     status = 'CLOSED', closed_at = now(), assigned_to = COALESCE(assigned_to, $5)
                 WHERE id = $1",
            )
            .bind(id)
            .bind(final_verdict.as_str())
            .bind(basis.as_str())
            .bind(&combined_note)
            .bind(claims.sub)
            .execute(&mut *tx)
            .await?;

            sqlx::query(
                "INSERT INTO case_rounds (case_id, round, verdict, verdict_basis)
                 VALUES ($1, $2, $3::text::case_verdict, $4)
                 ON CONFLICT (case_id, round) DO UPDATE SET
                     verdict = EXCLUDED.verdict, verdict_basis = EXCLUDED.verdict_basis,
                     closed_at = now(), reopened_at = NULL, reopened_by = NULL,
                     reopen_reason = NULL",
            )
            .bind(id)
            .bind(round)
            .bind(final_verdict.as_str())
            .bind(basis.as_str())
            .execute(&mut *tx)
            .await?;

            let merged_feedback = quorum::merge_feedback(&feedbacks);
            sqlx::query("DELETE FROM signal_feedback WHERE case_id = $1")
                .bind(id)
                .execute(&mut *tx)
                .await?;
            if !merged_feedback.is_empty() {
                if let Some(assessment_id) = latest_assessment {
                    for (code, judgement) in &merged_feedback {
                        sqlx::query(
                            "INSERT INTO signal_feedback (case_id, rule_code, assessment_id, judgement, actor_id)
                             VALUES ($1, $2, $3, $4, $5)",
                        )
                        .bind(id)
                        .bind(code)
                        .bind(assessment_id)
                        .bind(judgement)
                        .bind(claims.sub)
                        .execute(&mut *tx)
                        .await?;
                    }
                }
            }

            // What the previous round concluded, for a re-review's alert. Read before this
            // round's VERDICT event is written.
            let previous: Option<CaseVerdict> = if round > 1 {
                // `case_rounds` knows it; a round reopened before that table existed is only on
                // the timeline.
                sqlx::query_scalar::<_, Option<String>>(
                    "SELECT COALESCE(
                         (SELECT verdict::text FROM case_rounds
                          WHERE case_id = $1 AND round = $2 - 1),
                         (SELECT body FROM case_events
                          WHERE case_id = $1 AND event_type = 'VERDICT'
                          ORDER BY created_at DESC LIMIT 1))",
                )
                .bind(id)
                .bind(round)
                .fetch_one(&mut *tx)
                .await?
                .and_then(|v| CaseVerdict::parse(&v))
            } else {
                None
            };

            if quorum > 1 {
                sqlx::query(
                    "INSERT INTO case_events (case_id, actor_id, event_type, body)
                     VALUES ($1, $2, 'VOTE', NULL)",
                )
                .bind(id)
                .bind(claims.sub)
                .execute(&mut *tx)
                .await?;
            }
            sqlx::query(
                "INSERT INTO case_events (case_id, actor_id, event_type, body)
                 VALUES ($1, $2, 'VERDICT', $3)",
            )
            .bind(id)
            .bind(claims.sub)
            .bind(final_verdict.as_str())
            .execute(&mut *tx)
            .await?;

            let mut alert_queued = false;
            // The verdict alert is part of the confirmed verdict: queued in this transaction, so
            // it exists exactly when the case closes (see `notify`). Voting in progress sends nothing.
            if st.webhook_url.is_some() && st.alert_verdict != VerdictAlerts::Off {
                let alerted = st.alert_verdict == VerdictAlerts::All
                    || report_was_alerted(&mut tx, report_id, st.alert_min_level).await?;
                if notify::should_alert_verdict(st.alert_verdict, true, alerted) {
                    let initial = initial_assessment(&mut tx, report_id).await?;
                    let count =
                        |j: &str| merged_feedback.values().filter(|v| v.as_str() == j).count();
                    let payload = notify::verdict_payload(
                        &notify::VerdictAlert {
                            report_id,
                            case_id: id,
                            verdict: final_verdict,
                            initial,
                            signals_correct: count("CORRECT"),
                            signals_wrong: count("WRONG"),
                            round,
                            previous,
                            basis,
                            tally,
                            quorum,
                            note: combined_note.as_deref(),
                        },
                        st.alert_detail,
                    );
                    notify::enqueue_kind(&mut *tx, report_id, notify::KIND_VERDICT, &payload)
                        .await?;
                    alert_queued = true;
                }
            }
            tx.commit().await?;

            db::audit(
                &st.pool,
                claims.sub,
                "CASE_VERDICT",
                "case",
                Some(id),
                json!({
                    "round": round,
                    "verdict": final_verdict.as_str(),
                    "verdict_basis": basis.as_str(),
                    "my_verdict": body.verdict.as_str(),
                    "cast": tally.cast(),
                    "quorum": quorum,
                    "report_id": report_id,
                    "signal_feedback": merged_feedback.len(),
                }),
            )
            .await;

            Ok(Json(json!({
                "id": id,
                "status": "CLOSED",
                "verdict": final_verdict.as_str(),
                "verdict_basis": basis.as_str(),
                "my_verdict": body.verdict.as_str(),
                "signal_feedback": merged_feedback.len(),
                "alert_queued": alert_queued,
                "votes": {
                    "round": round,
                    "quorum": quorum,
                    "majority": majority,
                    "cast": tally.cast(),
                    "remaining": 0,
                    "my_verdict": body.verdict.as_str(),
                    "tally": tally.to_json(),
                },
            })))
        }
    }
}

/// Whether the report raised (or would have raised) an assessment alert: an `ASSESSMENT` alert was
/// queued for it, or its first automatic assessment reached `min_level`. The first covers a report
/// that only got there on re-evaluation, the second one alerted before `ALERT_MIN_LEVEL` changed.
async fn report_was_alerted(
    tx: &mut sqlx::PgConnection,
    report_id: Uuid,
    min_level: RiskLevel,
) -> Result<bool, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM alert_deliveries WHERE report_id = $1 AND kind = 'ASSESSMENT')
             OR COALESCE((SELECT level >= $2::text::risk_level FROM assessments
                          WHERE report_id = $1 ORDER BY created_at ASC LIMIT 1), FALSE)",
    )
    .bind(report_id)
    .bind(min_level.as_str())
    .fetch_one(tx)
    .await
}

/// Level and score of the report's first automatic assessment.
async fn initial_assessment(
    tx: &mut sqlx::PgConnection,
    report_id: Uuid,
) -> Result<Option<(RiskLevel, f64)>, sqlx::Error> {
    let row: Option<(String, f64)> = sqlx::query_as(
        "SELECT level::text, score::float8 FROM assessments
         WHERE report_id = $1 ORDER BY created_at ASC LIMIT 1",
    )
    .bind(report_id)
    .fetch_optional(tx)
    .await?;
    Ok(row.and_then(|(l, s)| RiskLevel::parse(&l).map(|l| (l, s))))
}

#[derive(Deserialize)]
pub struct SampleBody {
    level: String,
    n: Option<i64>,
}

/// `POST /cases/review-sample` — draw open cases of one level (LOW or MEDIUM) at random for review.
///
/// Analysts naturally work the HIGH cases first, so LOW cases rarely get a verdict and missed
/// attacks stay invisible. A random sample of the lower levels, labelled like any other case,
/// is what lets `/stats/labels` estimate how many attacks the rules miss. Drawn cases are marked
/// (`review_sampled_at`) and are not drawn again.
pub async fn review_sample(
    State(st): State<AppState>,
    Auth(claims): Auth,
    Json(body): Json<SampleBody>,
) -> Result<Json<Value>, AppError> {
    claims.role.require(Role::Analyst)?;
    if !["LOW", "MEDIUM"].contains(&body.level.as_str()) {
        return Err(AppError::bad_request(
            "level must be LOW or MEDIUM (HIGH and CRITICAL are reviewed anyway)",
        ));
    }
    let n = body.n.unwrap_or(10);
    if !(1..=50).contains(&n) {
        return Err(AppError::bad_request("n must be between 1 and 50"));
    }
    let rows = sqlx::query(
        "UPDATE cases SET review_sampled_at = now()
         WHERE id IN (
             SELECT c.id FROM cases c
             JOIN LATERAL (
                 SELECT level FROM assessments x
                 WHERE x.report_id = c.report_id ORDER BY x.created_at DESC LIMIT 1
             ) l ON TRUE
             WHERE c.status <> 'CLOSED' AND c.review_sampled_at IS NULL
               AND l.level::text = $1
             ORDER BY random()
             LIMIT $2
             FOR UPDATE OF c SKIP LOCKED)
         RETURNING id, report_id",
    )
    .bind(&body.level)
    .bind(n)
    .fetch_all(&st.pool)
    .await?;
    let items: Vec<Value> = rows
        .iter()
        .map(|r| -> Result<Value, sqlx::Error> {
            Ok(json!({
                "id": r.try_get::<Uuid, _>("id")?,
                "report_id": r.try_get::<Uuid, _>("report_id")?,
            }))
        })
        .collect::<Result<_, _>>()?;
    db::audit(
        &st.pool,
        claims.sub,
        "REVIEW_SAMPLE",
        "case",
        None,
        json!({ "level": body.level, "requested": n, "drawn": items.len() }),
    )
    .await;
    Ok(Json(json!({ "level": body.level, "items": items })))
}
