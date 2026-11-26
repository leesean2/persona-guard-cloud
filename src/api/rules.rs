use std::collections::{BTreeMap, HashMap};

use axum::{
    extract::{Path, State},
    Json,
};
use serde::Deserialize;
use serde_json::{json, Value};
use sqlx::Row;
use uuid::Uuid;

use crate::{
    auth::Auth,
    db,
    detection::{spec_for, validate_params, Engine},
    domain::Role,
    error::AppError,
    replay, AppState,
};

/// `GET /rules` — current rule configuration (analysts+).
pub async fn list(State(st): State<AppState>, Auth(claims): Auth) -> Result<Json<Value>, AppError> {
    claims.role.require(Role::Analyst)?;
    let rules = db::load_rules(&st.pool).await?;
    let items: Vec<Value> = rules
        .iter()
        .map(|r| {
            let spec = spec_for(&r.code);
            json!({
                "code": r.code,
                "category": spec.map(|s| s.category),
                "description": spec.map(|s| s.description),
                "weight": r.config.weight,
                "is_critical": r.config.is_critical,
                "params": r.config.params,
                "is_active": r.config.is_active,
                "version": r.version,
            })
        })
        .collect();
    Ok(Json(json!({ "items": items })))
}

#[derive(Deserialize)]
pub struct RuleOverride {
    weight: Option<f64>,
    is_critical: Option<bool>,
    params: Option<Value>,
    is_active: Option<bool>,
}

#[derive(Deserialize)]
pub struct SimulateBody {
    overrides: HashMap<String, RuleOverride>,
    /// How many most-recent reports to replay (default 100, max 500).
    limit: Option<i64>,
    /// Replay only reports an analyst already labelled TRUE_/FALSE_POSITIVE.
    #[serde(default)]
    labeled_only: bool,
}

const MAX_CHANGED_LISTED: usize = 50;

/// `POST /rules/simulate` — replay stored reports under proposed rule settings (analysts+).
/// Nothing is written. "before" is the *current* rule set recomputed now (not the stored, possibly
/// older assessment) so the two sides differ only by the proposed overrides.
pub async fn simulate(
    State(st): State<AppState>,
    Auth(claims): Auth,
    Json(body): Json<SimulateBody>,
) -> Result<Json<Value>, AppError> {
    claims.role.require(Role::Analyst)?;
    if body.overrides.is_empty() || body.overrides.len() > 20 {
        return Err(AppError::bad_request("overrides must contain 1-20 rules"));
    }
    for (code, o) in &body.overrides {
        if spec_for(code).is_none() {
            return Err(AppError::bad_request(format!("unknown rule {code}")));
        }
        if o.weight
            .is_some_and(|w| !w.is_finite() || !(0.0..=100.0).contains(&w))
        {
            return Err(AppError::bad_request("weight must be between 0 and 100"));
        }
        if o.params.as_ref().is_some_and(|p| !p.is_object()) {
            return Err(AppError::bad_request("params must be a JSON object"));
        }
        if let Some(p) = &o.params {
            validate_params(p).map_err(|e| AppError::bad_request(format!("{code}: {e}")))?;
        }
    }

    let rules = db::load_rules(&st.pool).await?;
    let iocs = db::load_iocs(&st.pool).await?;
    let current = db::rule_configs(&rules);
    let mut proposed = current.clone();
    for (code, o) in &body.overrides {
        let cfg = proposed
            .entry(code.clone())
            .or_insert_with(|| spec_for(code).expect("checked above").default_config());
        if let Some(w) = o.weight {
            cfg.weight = w;
        }
        if let Some(c) = o.is_critical {
            cfg.is_critical = c;
        }
        if let Some(p) = &o.params {
            cfg.params = p.clone();
        }
        if let Some(a) = o.is_active {
            cfg.is_active = a;
        }
    }
    let (before_engine, after_engine) = (Engine::new(&current), Engine::new(&proposed));
    let (dist_before, dist_after) = (
        replay::template_distance(&current),
        replay::template_distance(&proposed),
    );

    let rows = sqlx::query(
        "SELECT r.id, c.verdict::text AS verdict
         FROM reports r JOIN cases c ON c.report_id = r.id
         WHERE (NOT $1::bool OR c.verdict::text IN ('TRUE_POSITIVE','FALSE_POSITIVE'))
         ORDER BY r.created_at DESC LIMIT $2",
    )
    .bind(body.labeled_only)
    .bind(body.limit.unwrap_or(100).clamp(1, 500))
    .fetch_all(&st.pool)
    .await?;

    let (mut evaluated, mut snapshot_missing, mut changed) = (0u32, 0u32, 0u32);
    let mut transitions: BTreeMap<String, u32> = BTreeMap::new();
    let mut listed: Vec<Value> = Vec::new();
    let (mut conf_before, mut conf_after) =
        (replay::Confusion::default(), replay::Confusion::default());

    for row in &rows {
        let id: Uuid = row.try_get("id")?;
        let verdict: Option<String> = row.try_get("verdict")?;
        let Some(inputs) = replay::load_inputs(&st.pool, id).await? else {
            continue;
        };
        let reuse_before = replay::template_reuse_accounts(&st.pool, &inputs, dist_before).await?;
        let reuse_after = if dist_after == dist_before {
            reuse_before
        } else {
            replay::template_reuse_accounts(&st.pool, &inputs, dist_after).await?
        };
        let before = replay::evaluate(&before_engine, &inputs, &iocs, reuse_before);
        let after = replay::evaluate(&after_engine, &inputs, &iocs, reuse_after);

        evaluated += 1;
        snapshot_missing += u32::from(inputs.snapshot_missing);
        if let Some(is_threat) = match verdict.as_deref() {
            Some("TRUE_POSITIVE") => Some(true),
            Some("FALSE_POSITIVE") => Some(false),
            _ => None,
        } {
            conf_before.add(before.level, is_threat);
            conf_after.add(after.level, is_threat);
        }
        if before.level != after.level {
            changed += 1;
            *transitions
                .entry(format!(
                    "{}->{}",
                    before.level.as_str(),
                    after.level.as_str()
                ))
                .or_default() += 1;
            if listed.len() < MAX_CHANGED_LISTED {
                listed.push(json!({
                    "report_id": id,
                    "before": { "level": before.level.as_str(), "score": before.score },
                    "after": { "level": after.level.as_str(), "score": after.score },
                    "verdict": verdict,
                }));
            }
        }
    }

    let metrics = |c: &replay::Confusion| json!({ "confusion": c, "precision": c.precision(), "recall": c.recall() });
    db::audit(
        &st.pool,
        claims.sub,
        "SIMULATE_RULES",
        "rule",
        None,
        json!({ "rules": body.overrides.keys().collect::<Vec<_>>(), "evaluated": evaluated, "changed": changed }),
    )
    .await;

    Ok(Json(json!({
        "engine_version": { "before": before_engine.version(), "after": after_engine.version() },
        "evaluated": evaluated,
        "snapshot_missing": snapshot_missing,
        "level_changed": changed,
        "transitions": transitions,
        "changed_reports": listed,
        "flag_level": replay::FLAG_LEVEL.as_str(),
        "labeled": { "before": metrics(&conf_before), "after": metrics(&conf_after) },
    })))
}

#[derive(Deserialize)]
pub struct UpdateRule {
    weight: Option<f64>,
    is_critical: Option<bool>,
    params: Option<Value>,
    is_active: Option<bool>,
}

/// `PUT /rules/:code` — tune weights/thresholds. Admin only; bumps the rule version so past
/// assessments stay attributable to the configuration that produced them.
pub async fn update(
    State(st): State<AppState>,
    Auth(claims): Auth,
    Path(code): Path<String>,
    Json(body): Json<UpdateRule>,
) -> Result<Json<Value>, AppError> {
    claims.role.require(Role::Admin)?;
    if let Some(w) = body.weight {
        if !w.is_finite() || !(0.0..=100.0).contains(&w) {
            return Err(AppError::bad_request("weight must be between 0 and 100"));
        }
    }
    if body.params.as_ref().is_some_and(|p| !p.is_object()) {
        return Err(AppError::bad_request("params must be a JSON object"));
    }
    if let Some(p) = &body.params {
        validate_params(p).map_err(AppError::bad_request)?;
    }

    let version: Option<i32> = sqlx::query_scalar(
        "UPDATE detection_rules
         SET weight = COALESCE($2::float8::numeric, weight),
             is_critical = COALESCE($3, is_critical),
             params = COALESCE($4, params),
             is_active = COALESCE($5, is_active),
             version = version + 1,
             updated_at = now()
         WHERE code = $1
         RETURNING version",
    )
    .bind(&code)
    .bind(body.weight)
    .bind(body.is_critical)
    .bind(&body.params)
    .bind(body.is_active)
    .fetch_optional(&st.pool)
    .await?;
    let version = version.ok_or(AppError::NotFound)?;

    db::audit(
        &st.pool,
        claims.sub,
        "UPDATE_RULE",
        "rule",
        None,
        json!({
            "code": code, "version": version, "weight": body.weight,
            "is_critical": body.is_critical, "is_active": body.is_active,
        }),
    )
    .await;

    Ok(Json(json!({ "code": code, "version": version })))
}
