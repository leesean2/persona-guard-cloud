//! Analyst labels as data: how far collection has come, and a de-identified export for tuning.
//!
//! Rules are tuned with `POST /rules/simulate` against labelled cases, and a learned model would
//! need many more of them (see README, "실제 데이터"). These endpoints make the collection
//! measurable: how many decisive labels exist, how they are spread over risk levels, how often a
//! randomly sampled LOW/MEDIUM case turns out to be an attack (the rules' misses), and an export
//! that carries rule codes and verdicts but nothing about the people involved.
//!
//! With quorum voting a label is no longer one person's opinion, and how the analysts voted says
//! how far it can be trusted. `stats` therefore also reports (`quorum`, `signal_agreement`):
//!
//! * how often closed cases are reopened and how often the re-review changes the verdict
//!   (labels that did not survive a second look);
//! * how often the analysts agree — unanimous rounds, mean pairwise agreement — and how often a
//!   round ends without a majority;
//! * per rule, how often analysts judging the same signal in the same round disagreed about it
//!   (a contested rule is usually an ambiguous rule or an ambiguous guide entry).
//!
//! The export marks each label with its `label_confidence`, so tuning and any later model can
//! weight unanimous labels fully, treat majority labels with care and leave out the rest.

use axum::{
    extract::{Query, State},
    Json,
};
use serde::Deserialize;
use serde_json::{json, Map, Value};
use sqlx::Row;
use uuid::Uuid;

use crate::{auth::Auth, db, domain::Role, error::AppError, AppState};

/// Decisive labels (TRUE/FALSE_POSITIVE) worth a weight review with `/rules/simulate`.
pub const WEIGHT_TUNING_TARGET: i64 = 100;
/// Decisive labels before a learned model is worth re-considering.
pub const ML_REVIEW_TARGET: i64 = 300;

/// `GET /stats/labels` — label collection progress (analysts+).
pub async fn stats(
    State(st): State<AppState>,
    Auth(claims): Auth,
) -> Result<Json<Value>, AppError> {
    claims.role.require(Role::Analyst)?;

    let verdicts = sqlx::query(
        "SELECT verdict::text AS k, count(*)::bigint AS n FROM cases
         WHERE verdict IS NOT NULL GROUP BY verdict",
    )
    .fetch_all(&st.pool)
    .await?;
    let mut by_verdict = Map::new();
    for v in ["TRUE_POSITIVE", "FALSE_POSITIVE", "UNDETERMINED"] {
        by_verdict.insert(v.into(), json!(0));
    }
    let mut decisive = 0;
    for r in &verdicts {
        let k: String = r.try_get("k")?;
        let n: i64 = r.try_get("n")?;
        if k != "UNDETERMINED" {
            decisive += n;
        }
        by_verdict.insert(k, json!(n));
    }

    // Per latest risk level: how many cases, how many labelled, and what the random review
    // sample says. For LOW/MEDIUM the sampled attack rate estimates what the rules miss.
    let levels = sqlx::query(
        "SELECT l.level::text AS level,
                count(*)::bigint AS cases,
                count(*) FILTER (WHERE c.verdict IS NOT NULL)::bigint AS labelled,
                count(*) FILTER (WHERE c.review_sampled_at IS NOT NULL)::bigint AS sampled,
                count(*) FILTER (WHERE c.review_sampled_at IS NOT NULL
                                   AND c.verdict IN ('TRUE_POSITIVE', 'FALSE_POSITIVE'))::bigint
                  AS sampled_decided,
                count(*) FILTER (WHERE c.review_sampled_at IS NOT NULL
                                   AND c.verdict = 'TRUE_POSITIVE')::bigint AS sampled_attacks
         FROM cases c
         LEFT JOIN LATERAL (
             SELECT level FROM assessments x
             WHERE x.report_id = c.report_id ORDER BY x.created_at DESC LIMIT 1
         ) l ON TRUE
         GROUP BY l.level
         ORDER BY l.level NULLS FIRST",
    )
    .fetch_all(&st.pool)
    .await?;
    let mut by_level = Map::new();
    for r in &levels {
        let level: Option<String> = r.try_get("level")?;
        let sampled_decided: i64 = r.try_get("sampled_decided")?;
        let sampled_attacks: i64 = r.try_get("sampled_attacks")?;
        by_level.insert(
            level.unwrap_or_else(|| "NOT_ASSESSED".into()),
            json!({
                "cases": r.try_get::<i64, _>("cases")?,
                "labelled": r.try_get::<i64, _>("labelled")?,
                "review_sampled": r.try_get::<i64, _>("sampled")?,
                "sampled_decided": sampled_decided,
                "sampled_attacks": sampled_attacks,
                // null until the sample has a decided label; small samples are only indicative
                "sampled_attack_rate": (sampled_decided > 0)
                    .then(|| sampled_attacks as f64 / sampled_decided as f64),
            }),
        );
    }

    let feedback = sqlx::query(
        "SELECT judgement AS k, count(*)::bigint AS n FROM signal_feedback GROUP BY judgement",
    )
    .fetch_all(&st.pool)
    .await?;
    let mut signal_feedback = Map::new();
    for j in ["CORRECT", "WRONG"] {
        signal_feedback.insert(j.into(), json!(0));
    }
    for r in &feedback {
        signal_feedback.insert(r.try_get("k")?, json!(r.try_get::<i64, _>("n")?));
    }

    let median_hours: Option<f64> = sqlx::query_scalar(
        "SELECT percentile_cont(0.5) WITHIN GROUP (
                    ORDER BY extract(epoch FROM closed_at - opened_at) / 3600.0)::float8
         FROM cases WHERE verdict IS NOT NULL AND closed_at IS NOT NULL",
    )
    .fetch_one(&st.pool)
    .await?;

    let quorum = quorum_stats(&st.pool).await?;
    let signal_agreement = signal_agreement(&st.pool).await?;

    Ok(Json(json!({
        "by_verdict": by_verdict,
        "by_level": by_level,
        "signal_feedback": signal_feedback,
        "median_hours_to_verdict": median_hours,
        "quorum": quorum,
        "signal_agreement": signal_agreement,
        "progress": {
            "decisive_labels": decisive,
            "weight_tuning_target": WEIGHT_TUNING_TARGET,
            "ml_review_target": ML_REVIEW_TARGET,
            "ready_for_weight_tuning": decisive >= WEIGHT_TUNING_TARGET,
            "ready_for_ml_review": decisive >= ML_REVIEW_TARGET,
        },
    })))
}

/// `a / b`, or null when there is nothing to divide by (no data yet is not "0 %").
fn rate(a: i64, b: i64) -> Option<f64> {
    (b > 0).then(|| a as f64 / b as f64)
}

/// How verdict rounds went: reopening, re-review outcomes, agreement between analysts.
/// Counts cover the rounds recorded in `case_rounds` (every round closed since migration 0013 and
/// the cases that were closed at that point).
async fn quorum_stats(pool: &sqlx::PgPool) -> Result<Value, AppError> {
    let r = sqlx::query(
        "SELECT count(*)::bigint AS rounds,
                count(DISTINCT case_id)::bigint AS cases,
                count(*) FILTER (WHERE reopened_at IS NOT NULL)::bigint AS reopened_rounds,
                count(DISTINCT case_id) FILTER (WHERE reopened_at IS NOT NULL)::bigint
                  AS reopened_cases,
                count(*) FILTER (WHERE verdict_basis IS NOT NULL)::bigint AS voted_rounds,
                count(*) FILTER (WHERE verdict_basis = 'NO_MAJORITY')::bigint AS no_majority
         FROM case_rounds",
    )
    .fetch_one(pool)
    .await?;
    let rounds: i64 = r.try_get("rounds")?;
    let cases: i64 = r.try_get("cases")?;
    let reopened_rounds: i64 = r.try_get("reopened_rounds")?;
    let reopened_cases: i64 = r.try_get("reopened_cases")?;
    let voted_rounds: i64 = r.try_get("voted_rounds")?;
    let no_majority: i64 = r.try_get("no_majority")?;

    // A re-review is a round whose previous round is on record; it either kept or changed it.
    let rr = sqlx::query(
        "SELECT count(*)::bigint AS re_reviews,
                count(*) FILTER (WHERE r.verdict <> p.verdict)::bigint AS changed
         FROM case_rounds r
         JOIN case_rounds p ON p.case_id = r.case_id AND p.round = r.round - 1",
    )
    .fetch_one(pool)
    .await?;
    let re_reviews: i64 = rr.try_get("re_reviews")?;
    let changed: i64 = rr.try_get("changed")?;

    // Agreement among the analysts of a round (rounds with at least two votes). Pairwise
    // agreement of one round = agreeing pairs / all pairs: 3:0 is 1.0, 2:1 is 1/3, 1:1:1 is 0.
    let ag = sqlx::query(
        "WITH t AS (
             SELECT count(*)::float8 AS n,
                    count(*) FILTER (WHERE v.verdict = 'TRUE_POSITIVE')::float8 AS tp,
                    count(*) FILTER (WHERE v.verdict = 'FALSE_POSITIVE')::float8 AS fp,
                    count(*) FILTER (WHERE v.verdict = 'UNDETERMINED')::float8 AS un
             FROM case_votes v
             JOIN case_rounds r ON r.case_id = v.case_id AND r.round = v.round
             GROUP BY v.case_id, v.round
             HAVING count(*) >= 2)
         SELECT count(*)::bigint AS rounds,
                count(*) FILTER (WHERE greatest(tp, fp, un) = n)::bigint AS unanimous,
                avg((tp * (tp - 1) + fp * (fp - 1) + un * (un - 1)) / (n * (n - 1)))::float8
                  AS pairwise
         FROM t",
    )
    .fetch_one(pool)
    .await?;
    let multi_rounds: i64 = ag.try_get("rounds")?;
    let unanimous: i64 = ag.try_get("unanimous")?;
    let pairwise: Option<f64> = ag.try_get("pairwise")?;

    Ok(json!({
        "rounds_closed": rounds,
        "cases": cases,
        "reopen": {
            "reopened_rounds": reopened_rounds,
            "reopened_cases": reopened_cases,
            // share of closed cases that were reopened at least once
            "reopen_rate": rate(reopened_cases, cases),
            "re_reviews_closed": re_reviews,
            "verdict_changed": changed,
            // share of finished re-reviews that overturned the earlier verdict
            "verdict_change_rate": rate(changed, re_reviews),
        },
        "no_majority": {
            "rounds": no_majority,
            // over rounds decided by vote (rounds from before quorum voting have no basis)
            "rate": rate(no_majority, voted_rounds),
        },
        "agreement": {
            "rounds_with_several_votes": multi_rounds,
            "unanimous_rounds": unanimous,
            "split_rounds": multi_rounds - unanimous,
            "unanimous_rate": rate(unanimous, multi_rounds),
            "mean_pairwise_agreement": pairwise,
        },
    }))
}

/// Per rule: how analysts who judged the same signal in the same round compared. A rule whose
/// signal one analyst calls CORRECT and another WRONG is contested; the list starts with those.
async fn signal_agreement(pool: &sqlx::PgPool) -> Result<Vec<Value>, AppError> {
    let rows = sqlx::query(
        "WITH j AS (
             SELECT v.case_id, v.round, f.key AS rule,
                    count(*) FILTER (WHERE f.value = 'CORRECT')::bigint AS c,
                    count(*) FILTER (WHERE f.value = 'WRONG')::bigint AS w
             FROM case_votes v
             JOIN case_rounds r ON r.case_id = v.case_id AND r.round = v.round
             CROSS JOIN LATERAL jsonb_each_text(v.signal_feedback) f
             GROUP BY v.case_id, v.round, f.key)
         SELECT rule,
                count(*)::bigint AS judged_rounds,
                count(*) FILTER (WHERE c + w >= 2)::bigint AS compared_rounds,
                count(*) FILTER (WHERE c > 0 AND w > 0)::bigint AS contested_rounds,
                sum(c)::bigint AS correct_votes,
                sum(w)::bigint AS wrong_votes
         FROM j
         GROUP BY rule
         ORDER BY contested_rounds DESC, judged_rounds DESC, rule",
    )
    .fetch_all(pool)
    .await?;
    rows.iter()
        .map(|r| -> Result<Value, AppError> {
            let compared: i64 = r.try_get("compared_rounds")?;
            let contested: i64 = r.try_get("contested_rounds")?;
            Ok(json!({
                "rule": r.try_get::<String, _>("rule")?,
                "judged_rounds": r.try_get::<i64, _>("judged_rounds")?,
                // rounds where at least two analysts judged this rule, so they can be compared
                "compared_rounds": compared,
                "contested_rounds": contested,
                "contested_rate": rate(contested, compared),
                "correct_votes": r.try_get::<i64, _>("correct_votes")?,
                "wrong_votes": r.try_get::<i64, _>("wrong_votes")?,
            }))
        })
        .collect()
}

#[derive(Deserialize)]
pub struct ExportParams {
    /// Page cursor: the `next_after` of the previous page.
    after: Option<Uuid>,
    limit: Option<i64>,
}

/// `GET /labels/export` — labelled cases as a de-identified dataset (admins only).
///
/// Each row pairs the verdict with the assessment the analyst was looking at (the latest one
/// created before the case was closed), its rule codes, level, score and engine version, plus
/// the per-signal feedback and whether the case came from the random review sample.
/// It contains no handle, message, domain, evidence or verdict note (free text): only what the
/// retention policy keeps anyway for rule tuning.
///
/// `label_confidence` says how the label was reached, so a consumer can weight it:
/// `UNANIMOUS` (every vote agreed), `MAJORITY` (decided against dissent), `NO_MAJORITY` (the
/// analysts split; the UNDETERMINED verdict is not a finding) and `SINGLE` (one vote or a label
/// from before quorum voting). `re_reviewed` marks labels that replaced an earlier verdict.
pub async fn export(
    State(st): State<AppState>,
    Auth(claims): Auth,
    Query(p): Query<ExportParams>,
) -> Result<Json<Value>, AppError> {
    claims.role.require(Role::Admin)?;
    let limit = p.limit.unwrap_or(500);
    if !(1..=1000).contains(&limit) {
        return Err(AppError::bad_request("limit must be between 1 and 1000"));
    }
    let rows = sqlx::query(
        "SELECT c.id, c.verdict::text AS verdict, c.closed_at::date::text AS closed_on,
                c.review_sampled_at IS NOT NULL AS review_sampled,
                c.verdict_basis, c.review_round,
                COALESCE(vt.n, 0) AS votes, COALESCE(vt.agree, 0) AS votes_agreeing,
                j.level::text AS level, j.score::float8 AS score, j.engine_version,
                COALESCE((SELECT array_agg(d.code ORDER BY d.code)
                          FROM signals s JOIN detection_rules d ON d.id = s.rule_id
                          WHERE s.assessment_id = j.id), '{}') AS rules,
                COALESCE((SELECT jsonb_object_agg(f.rule_code, f.judgement)
                          FROM signal_feedback f WHERE f.case_id = c.id), '{}'::jsonb) AS feedback,
                (SELECT count(*) FROM assessments x WHERE x.report_id = c.report_id)::bigint
                  AS assessments
         FROM cases c
         LEFT JOIN LATERAL (
             SELECT id, level, score, engine_version FROM assessments x
             WHERE x.report_id = c.report_id AND x.created_at <= c.closed_at
             ORDER BY x.created_at DESC LIMIT 1
         ) j ON TRUE
         LEFT JOIN LATERAL (
             SELECT count(*)::int AS n,
                    count(*) FILTER (WHERE v.verdict = c.verdict)::int AS agree
             FROM case_votes v WHERE v.case_id = c.id AND v.round = c.review_round
         ) vt ON TRUE
         WHERE c.verdict IS NOT NULL AND ($1::uuid IS NULL OR c.id > $1)
         ORDER BY c.id
         LIMIT $2",
    )
    .bind(p.after)
    .bind(limit)
    .fetch_all(&st.pool)
    .await?;
    let items: Vec<Value> = rows
        .iter()
        .map(|r| -> Result<Value, sqlx::Error> {
            let basis: Option<String> = r.try_get("verdict_basis")?;
            let votes: i32 = r.try_get("votes")?;
            let agreeing: i32 = r.try_get("votes_agreeing")?;
            let round: i32 = r.try_get("review_round")?;
            let confidence = match basis.as_deref() {
                Some("NO_MAJORITY") => "NO_MAJORITY",
                _ if votes <= 1 => "SINGLE",
                _ if agreeing == votes => "UNANIMOUS",
                _ => "MAJORITY",
            };
            Ok(json!({
                "case_id": r.try_get::<Uuid, _>("id")?,
                "verdict": r.try_get::<String, _>("verdict")?,
                "verdict_basis": basis,
                "label_confidence": confidence,
                "votes": votes,
                "votes_agreeing": agreeing,
                "review_round": round,
                "re_reviewed": round > 1,
                "closed_on": r.try_get::<Option<String>, _>("closed_on")?,
                "review_sampled": r.try_get::<bool, _>("review_sampled")?,
                "level": r.try_get::<Option<String>, _>("level")?,
                "score": r.try_get::<Option<f64>, _>("score")?,
                "engine_version": r.try_get::<Option<String>, _>("engine_version")?,
                "rules": r.try_get::<Vec<String>, _>("rules")?,
                "signal_feedback": r.try_get::<Value, _>("feedback")?,
                "assessments": r.try_get::<i64, _>("assessments")?,
            }))
        })
        .collect::<Result<_, _>>()?;
    let next_after = (items.len() as i64 == limit)
        .then(|| {
            items
                .last()
                .and_then(|i| i["case_id"].as_str().map(String::from))
        })
        .flatten();
    db::audit(
        &st.pool,
        claims.sub,
        "EXPORT_LABELS",
        "case",
        None,
        json!({ "rows": items.len(), "after": p.after }),
    )
    .await;
    Ok(Json(json!({ "items": items, "next_after": next_after })))
}
