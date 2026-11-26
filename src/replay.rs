//! Re-evaluating stored reports: used by `POST /reports/:id/reassess` and by rule simulation.
//!
//! Inputs are rebuilt from what is still stored. Once retention purges a snapshot or the messages,
//! the rules that depend on them see nothing, so [`Inputs::snapshot_missing`] lets callers say how
//! much of a replay is based on partial data.

use std::collections::HashMap;

use serde::Serialize;
use sqlx::PgPool;
use uuid::Uuid;

use crate::{
    db::{self, StoredReport},
    detection::{
        lookup_domains, ContextMessage, DomainChecks, Engine, Evaluation, IocSet, RuleConfig,
        RuleContext,
    },
    domain::{extract_urls, RiskLevel, SnapshotInput},
    domaincheck, text,
};

pub struct Inputs {
    pub stored: StoredReport,
    pub snapshot: SnapshotInput,
    pub snapshot_missing: bool,
    pub urls: Vec<String>,
    pub messages: Vec<ContextMessage>,
    pub image_seen: bool,
    pub hashes: Vec<i64>,
    /// Stored registry answers for the identity and link domains. `load_inputs` only reads the
    /// cache; [`refresh_domain_checks`] asks the registry first.
    pub domain_checks: DomainChecks,
}

/// Registered domains a registry lookup is worth: the identity claims in `snapshot`, then the
/// domains of `urls` (see [`crate::detection::link_domains`]).
pub fn domain_names(snapshot: &SnapshotInput, urls: &[String]) -> Vec<String> {
    lookup_domains(snapshot, urls)
}

/// Looks up identity and link domains without a fresh stored answer (when lookups are enabled) and puts
/// the answers into `inputs`. Used where a new assessment is stored; rule simulation does not
/// call it and works from the cache only.
pub async fn refresh_domain_checks(
    pool: &PgPool,
    checker: Option<&domaincheck::Checker>,
    inputs: &mut Inputs,
) -> Result<(), sqlx::Error> {
    let names = domain_names(&inputs.snapshot, &inputs.urls);
    inputs.domain_checks = domaincheck::checks_for(pool, checker, &names).await?;
    Ok(())
}

pub async fn load_inputs(pool: &PgPool, report_id: Uuid) -> Result<Option<Inputs>, sqlx::Error> {
    let Some(stored) = db::load_stored_report(pool, report_id).await? else {
        return Ok(None);
    };
    let loaded = match stored.snapshot_id {
        Some(sid) => db::load_snapshot(pool, sid).await?,
        None => None,
    };
    let snapshot_missing = loaded.is_none();
    let snapshot = loaded.unwrap_or_default();

    let mut urls = extract_urls(&stored.summary);
    urls.extend(stored.urls.iter().cloned());
    urls.extend(db::message_urls(pool, report_id).await?);
    urls.sort();
    urls.dedup();

    let image_seen = match &snapshot.profile_image_hash {
        Some(h) => db::image_hash_seen_elsewhere(pool, h, stored.account_id).await?,
        None => false,
    };
    let domain_checks = db::load_domain_checks(pool, &domain_names(&snapshot, &urls)).await?;
    Ok(Some(Inputs {
        messages: db::load_messages(pool, report_id).await?,
        hashes: db::inbound_hashes(pool, report_id).await?,
        domain_checks,
        stored,
        snapshot,
        snapshot_missing,
        urls,
        image_seen,
    }))
}

/// The `max_distance` the template rule would use under `configs`.
pub fn template_distance(configs: &HashMap<String, RuleConfig>) -> i32 {
    let default = i64::from(text::DEFAULT_MAX_DISTANCE);
    configs
        .get("TEXT_TEMPLATE_REUSE")
        .map_or(default, |c| c.param_i64("max_distance", default))
        .clamp(0, 32) as i32
}

pub async fn template_reuse_accounts(
    pool: &PgPool,
    inputs: &Inputs,
    max_distance: i32,
) -> Result<u32, sqlx::Error> {
    Ok(
        db::similar_template_accounts(pool, inputs.stored.account_id, &inputs.hashes, max_distance)
            .await?
            .len() as u32,
    )
}

pub fn evaluate(
    engine: &Engine,
    inputs: &Inputs,
    iocs: &IocSet,
    template_reuse_accounts: u32,
) -> Evaluation {
    engine.evaluate(&RuleContext {
        now: chrono::Utc::now(),
        contact_at: inputs.stored.first_contact_at,
        handle: &inputs.stored.handle,
        snapshot: &inputs.snapshot,
        request_types: &inputs.stored.request_types,
        attachments_received: inputs.stored.attachments_received,
        urls: &inputs.urls,
        iocs,
        image_hash_seen_elsewhere: inputs.image_seen,
        messages: &inputs.messages,
        template_reuse_accounts,
        domain_checks: &inputs.domain_checks,
    })
}

/// Level at or above which a report counts as "flagged" when comparing with analyst verdicts.
pub const FLAG_LEVEL: RiskLevel = RiskLevel::High;

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct Confusion {
    pub true_positive: u32,
    pub false_positive: u32,
    pub false_negative: u32,
    pub true_negative: u32,
}

impl Confusion {
    /// `verdict_is_threat`: analyst said TRUE_POSITIVE (true) or FALSE_POSITIVE (false).
    pub fn add(&mut self, level: RiskLevel, verdict_is_threat: bool) {
        match (level >= FLAG_LEVEL, verdict_is_threat) {
            (true, true) => self.true_positive += 1,
            (true, false) => self.false_positive += 1,
            (false, true) => self.false_negative += 1,
            (false, false) => self.true_negative += 1,
        }
    }

    pub fn precision(&self) -> Option<f64> {
        let flagged = self.true_positive + self.false_positive;
        (flagged > 0).then(|| f64::from(self.true_positive) / f64::from(flagged))
    }

    pub fn recall(&self) -> Option<f64> {
        let threats = self.true_positive + self.false_negative;
        (threats > 0).then(|| f64::from(self.true_positive) / f64::from(threats))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn confusion_counts_and_ratios() {
        let mut c = Confusion::default();
        c.add(RiskLevel::Critical, true); // TP
        c.add(RiskLevel::High, false); // FP
        c.add(RiskLevel::Medium, true); // FN
        c.add(RiskLevel::Low, false); // TN
        c.add(RiskLevel::High, true); // TP
        assert_eq!(
            c,
            Confusion {
                true_positive: 2,
                false_positive: 1,
                false_negative: 1,
                true_negative: 1
            }
        );
        assert!((c.precision().unwrap() - 2.0 / 3.0).abs() < 1e-9);
        assert!((c.recall().unwrap() - 2.0 / 3.0).abs() < 1e-9);
    }

    #[test]
    fn ratios_are_none_when_undefined() {
        let mut c = Confusion::default();
        c.add(RiskLevel::Low, false);
        assert_eq!(c.precision(), None);
        assert_eq!(c.recall(), None);
    }

    #[test]
    fn template_distance_reads_and_clamps_the_param() {
        let mut cfg = crate::detection::spec_for("TEXT_TEMPLATE_REUSE")
            .unwrap()
            .default_config();
        let mut m = HashMap::from([("TEXT_TEMPLATE_REUSE".to_string(), cfg.clone())]);
        assert_eq!(template_distance(&m), 8);
        cfg.params = serde_json::json!({ "max_distance": 500 });
        m.insert("TEXT_TEMPLATE_REUSE".into(), cfg);
        assert_eq!(template_distance(&m), 32);
        assert_eq!(template_distance(&HashMap::new()), 8);
    }
}
