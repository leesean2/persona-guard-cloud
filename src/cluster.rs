//! Account clustering (F-14): groups reported accounts that look like one campaign.
//!
//! Two accounts are linked when they share a profile-image hash, received near-identical message
//! templates, or claim the same company while being created within 24 hours of each other.
//! Links are transitive: when a new account connects to members of several clusters, those
//! clusters merge. Only accounts that were themselves reported can ever appear here.

use std::collections::{BTreeMap, BTreeSet};

use chrono::{DateTime, Utc};
use serde_json::{json, Value};
use sqlx::{PgPool, Row};
use uuid::Uuid;

use crate::{db, text};

pub const IMAGE_HASH: &str = "IMAGE_HASH";
pub const TEXT_TEMPLATE: &str = "TEXT_TEMPLATE";
pub const COMPANY_BURST: &str = "COMPANY_BURST";

/// Serialises cluster updates so two concurrent reports cannot create duplicate clusters.
const LOCK_KEY: i64 = 7_001;

fn label(kind: &str) -> &'static str {
    match kind {
        IMAGE_HASH => "동일 프로필 이미지",
        TEXT_TEMPLATE => "동일 메시지 템플릿",
        COMPANY_BURST => "같은 회사를 주장하며 24시간 내 생성",
        _ => "기타",
    }
}

pub fn reason_for(kinds: &BTreeSet<String>, members: usize) -> String {
    let parts: Vec<&str> = kinds.iter().map(|k| label(k)).collect();
    format!("계정 {members}개가 연결됨 — 근거: {}", parts.join(", "))
}

/// Recomputes the links of one account and folds it into the cluster graph.
/// Returns the cluster id when the account is (now) linked to at least one other account.
pub async fn refresh(pool: &PgPool, account_id: Uuid) -> Result<Option<Uuid>, sqlx::Error> {
    let mut tx = pool.begin().await?;
    sqlx::query("SELECT pg_advisory_xact_lock($1)")
        .bind(LOCK_KEY)
        .execute(&mut *tx)
        .await?;

    let snap = sqlx::query(
        "SELECT profile_image_hash, claimed_company, account_created_at
         FROM account_snapshots WHERE account_id = $1 ORDER BY captured_at DESC LIMIT 1",
    )
    .bind(account_id)
    .fetch_optional(&mut *tx)
    .await?;
    let (image, company, created): (Option<String>, Option<String>, Option<DateTime<Utc>>) =
        match &snap {
            Some(r) => (
                r.try_get("profile_image_hash")?,
                r.try_get("claimed_company")?,
                r.try_get("account_created_at")?,
            ),
            None => (None, None, None),
        };

    // other account -> set of link kinds
    let mut links: BTreeMap<Uuid, BTreeSet<&'static str>> = BTreeMap::new();

    if let Some(h) = image.as_deref().filter(|h| !h.is_empty()) {
        let ids: Vec<Uuid> = sqlx::query_scalar(
            "SELECT DISTINCT account_id FROM account_snapshots
             WHERE profile_image_hash = $1 AND account_id <> $2",
        )
        .bind(h)
        .bind(account_id)
        .fetch_all(&mut *tx)
        .await?;
        for id in ids {
            links.entry(id).or_default().insert(IMAGE_HASH);
        }
    }

    let hashes: Vec<i64> = sqlx::query_scalar(
        "SELECT m.simhash FROM report_messages m JOIN reports r ON r.id = m.report_id
         WHERE r.account_id = $1 AND m.direction = 'INBOUND' AND m.simhash IS NOT NULL",
    )
    .bind(account_id)
    .fetch_all(&mut *tx)
    .await?;
    for id in db::similar_template_accounts(
        &mut *tx,
        account_id,
        &hashes,
        text::DEFAULT_MAX_DISTANCE as i32,
    )
    .await?
    {
        links.entry(id).or_default().insert(TEXT_TEMPLATE);
    }

    if let (Some(c), Some(at)) = (
        company
            .as_deref()
            .map(str::trim)
            .filter(|c| c.chars().count() >= 3),
        created,
    ) {
        let ids: Vec<Uuid> = sqlx::query_scalar(
            "SELECT DISTINCT account_id FROM account_snapshots
             WHERE lower(claimed_company) = lower($1) AND account_id <> $2
               AND account_created_at BETWEEN $3 - interval '24 hours' AND $3 + interval '24 hours'",
        )
        .bind(c)
        .bind(account_id)
        .bind(at)
        .fetch_all(&mut *tx)
        .await?;
        for id in ids {
            links.entry(id).or_default().insert(COMPANY_BURST);
        }
    }

    if links.is_empty() {
        tx.commit().await?;
        return Ok(None);
    }

    let mut involved: Vec<Uuid> = links.keys().copied().collect();
    involved.push(account_id);
    let existing: Vec<Uuid> = sqlx::query_scalar(
        "SELECT c.id FROM clusters c
         WHERE c.id IN (SELECT cluster_id FROM cluster_members WHERE account_id = ANY($1))
         ORDER BY c.created_at, c.id",
    )
    .bind(&involved)
    .fetch_all(&mut *tx)
    .await?;

    let target = match existing.first() {
        Some(id) => *id,
        None => {
            sqlx::query_scalar("INSERT INTO clusters (reason) VALUES ('') RETURNING id")
                .fetch_one(&mut *tx)
                .await?
        }
    };
    let others: Vec<Uuid> = existing.iter().skip(1).copied().collect();
    if !others.is_empty() {
        sqlx::query(
            "INSERT INTO cluster_members (cluster_id, account_id, link_evidence)
             SELECT $1, account_id, link_evidence FROM cluster_members WHERE cluster_id = ANY($2)
             ON CONFLICT (cluster_id, account_id)
             DO UPDATE SET link_evidence = cluster_members.link_evidence || EXCLUDED.link_evidence",
        )
        .bind(target)
        .bind(&others)
        .execute(&mut *tx)
        .await?;
        sqlx::query("DELETE FROM clusters WHERE id = ANY($1)")
            .bind(&others)
            .execute(&mut *tx)
            .await?;
    }

    // Evidence is a flat {KIND: true} object so repeated upserts merge with jsonb `||`.
    let mut own_kinds: BTreeSet<&str> = BTreeSet::new();
    for (other, kinds) in &links {
        own_kinds.extend(kinds.iter().copied());
        upsert_member(&mut tx, target, *other, kinds.iter().copied().collect()).await?;
    }
    upsert_member(&mut tx, target, account_id, own_kinds).await?;

    let kinds: Vec<String> = sqlx::query_scalar(
        "SELECT DISTINCT jsonb_object_keys(link_evidence) FROM cluster_members WHERE cluster_id = $1",
    )
    .bind(target)
    .fetch_all(&mut *tx)
    .await?;
    let members: i64 =
        sqlx::query_scalar("SELECT count(*) FROM cluster_members WHERE cluster_id = $1")
            .bind(target)
            .fetch_one(&mut *tx)
            .await?;
    sqlx::query("UPDATE clusters SET reason = $2 WHERE id = $1")
        .bind(target)
        .bind(reason_for(&kinds.into_iter().collect(), members as usize))
        .execute(&mut *tx)
        .await?;

    tx.commit().await?;
    Ok(Some(target))
}

async fn upsert_member(
    tx: &mut sqlx::PgConnection,
    cluster: Uuid,
    account: Uuid,
    kinds: BTreeSet<&str>,
) -> Result<(), sqlx::Error> {
    let evidence: Value = kinds
        .into_iter()
        .map(|k| (k.to_string(), json!(true)))
        .collect();
    sqlx::query(
        "INSERT INTO cluster_members (cluster_id, account_id, link_evidence) VALUES ($1, $2, $3)
         ON CONFLICT (cluster_id, account_id)
         DO UPDATE SET link_evidence = cluster_members.link_evidence || EXCLUDED.link_evidence",
    )
    .bind(cluster)
    .bind(account)
    .bind(evidence)
    .execute(tx)
    .await?;
    Ok(())
}

/// Best-effort wrapper for request handlers: clustering must never fail the user's request.
pub async fn refresh_logged(pool: &PgPool, account_id: Uuid) {
    if let Err(e) = refresh(pool, account_id).await {
        tracing::error!(error = ?e, %account_id, "cluster refresh failed");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reason_lists_every_link_kind() {
        let kinds: BTreeSet<String> = [IMAGE_HASH, TEXT_TEMPLATE]
            .iter()
            .map(|s| s.to_string())
            .collect();
        let r = reason_for(&kinds, 3);
        assert!(
            r.contains("3개")
                && r.contains("동일 프로필 이미지")
                && r.contains("동일 메시지 템플릿")
        );
    }
}
