//! All SQL lives here. Queries are runtime-checked (`sqlx::query`) so the crate builds without a
//! live database. Enum columns are always bound/read as text and cast in SQL.

use std::collections::HashMap;

use chrono::{DateTime, Utc};
use serde_json::Value;
use sqlx::{postgres::PgRow, PgExecutor, Row};
use uuid::Uuid;

use crate::{
    detection::{
        ContextMessage, DomainCheck, DomainChecks, DomainStatus, IocSet, RuleConfig, RULE_SPECS,
    },
    domain::{DomainSource, Platform, RequestType, SnapshotInput},
    scoring::Signal,
};

pub struct RuleRow {
    pub id: Uuid,
    pub code: String,
    pub version: i32,
    pub config: RuleConfig,
}

fn rule_row(r: &PgRow) -> Result<RuleRow, sqlx::Error> {
    Ok(RuleRow {
        id: r.try_get("id")?,
        code: r.try_get("code")?,
        version: r.try_get("version")?,
        config: RuleConfig {
            weight: r.try_get("weight")?,
            is_critical: r.try_get("is_critical")?,
            params: r.try_get("params")?,
            is_active: r.try_get("is_active")?,
        },
    })
}

pub async fn seed_rules(e: impl PgExecutor<'_> + Copy) -> Result<(), sqlx::Error> {
    for s in RULE_SPECS {
        sqlx::query(
            "INSERT INTO detection_rules
               (code, category, description, explanation_template, weight, is_critical, params)
             VALUES ($1, $2::text::rule_category, $3, $4, $5::float8, $6, $7)
             ON CONFLICT (code) DO NOTHING",
        )
        .bind(s.code)
        .bind(s.category)
        .bind(s.description)
        .bind(s.explanation_template)
        .bind(s.weight)
        .bind(s.is_critical)
        .bind(s.default_config().params)
        .execute(e)
        .await?;
    }
    Ok(())
}

pub async fn load_rules(e: impl PgExecutor<'_>) -> Result<Vec<RuleRow>, sqlx::Error> {
    // A literal on purpose: sqlx 0.9 only takes `&'static str` SQL (see `SqlSafeStr`), and the
    // only dynamic SQL this crate had was this column list spliced in with `format!`.
    let rows = sqlx::query(
        "SELECT id, code, version, weight::float8 AS weight, is_critical, params, is_active
         FROM detection_rules ORDER BY code",
    )
    .fetch_all(e)
    .await?;
    rows.iter().map(rule_row).collect()
}

pub fn rule_configs(rows: &[RuleRow]) -> HashMap<String, RuleConfig> {
    rows.iter()
        .map(|r| (r.code.clone(), r.config.clone()))
        .collect()
}

pub async fn load_iocs(e: impl PgExecutor<'_>) -> Result<IocSet, sqlx::Error> {
    let rows = sqlx::query(
        "SELECT type::text AS kind, lower(value) AS value FROM ioc_indicators
         WHERE type IN ('DOMAIN','HANDLE') AND (expires_at IS NULL OR expires_at > now())",
    )
    .fetch_all(e)
    .await?;
    let mut set = IocSet::default();
    for r in rows {
        let kind: String = r.try_get("kind")?;
        let value: String = r.try_get("value")?;
        match kind.as_str() {
            "DOMAIN" => {
                set.domains.insert(value);
            }
            "HANDLE" => {
                set.handles.insert(value);
            }
            _ => {}
        }
    }
    Ok(set)
}

pub async fn upsert_account(
    e: impl PgExecutor<'_>,
    platform: Platform,
    handle: &str,
    profile_url: Option<&str>,
) -> Result<Uuid, sqlx::Error> {
    sqlx::query_scalar(
        "INSERT INTO external_accounts (platform, handle, profile_url)
         VALUES ($1::text::platform_type, $2, $3)
         ON CONFLICT (platform, handle)
         DO UPDATE SET profile_url = COALESCE(EXCLUDED.profile_url, external_accounts.profile_url)
         RETURNING id",
    )
    .bind(platform.as_str())
    .bind(handle)
    .bind(profile_url)
    .fetch_one(e)
    .await
}

/// True if another *account* already carries the same profile-image hash.
pub async fn image_hash_seen_elsewhere(
    e: impl PgExecutor<'_>,
    hash: &str,
    account_id: Uuid,
) -> Result<bool, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM account_snapshots
                        WHERE profile_image_hash = $1 AND account_id <> $2)",
    )
    .bind(hash)
    .bind(account_id)
    .fetch_one(e)
    .await
}

pub async fn insert_snapshot(
    e: impl PgExecutor<'_>,
    account_id: Uuid,
    s: &SnapshotInput,
    retention_until: DateTime<Utc>,
) -> Result<Uuid, sqlx::Error> {
    sqlx::query_scalar(
        "INSERT INTO account_snapshots
           (account_id, account_created_at, followers_count, following_count, post_count,
            bio_text, claimed_company, claimed_title, claimed_location, profile_image_hash,
            retention_until, sender_email_domain, claimed_company_domain,
            claimed_company_domain_source)
         VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14)
         RETURNING id",
    )
    .bind(account_id)
    .bind(s.account_created_at)
    .bind(s.followers_count)
    .bind(s.following_count)
    .bind(s.post_count)
    .bind(&s.bio_text)
    .bind(&s.claimed_company)
    .bind(&s.claimed_title)
    .bind(&s.claimed_location)
    .bind(&s.profile_image_hash)
    .bind(retention_until)
    .bind(&s.sender_email_domain)
    .bind(&s.claimed_company_domain)
    .bind(s.claimed_company_domain_source.map(|x| x.as_str()))
    .fetch_one(e)
    .await
}

pub struct NewReport<'a> {
    pub reporter_id: Uuid,
    pub account_id: Uuid,
    pub channel: Platform,
    pub first_contact_at: Option<DateTime<Utc>>,
    pub summary: &'a str,
    pub request_types: &'a [RequestType],
    pub attachments_received: bool,
    pub action_taken: Option<&'a str>,
    pub urls: &'a [String],
    pub snapshot_id: Uuid,
    pub retention_until: DateTime<Utc>,
}

pub async fn insert_report(e: impl PgExecutor<'_>, r: &NewReport<'_>) -> Result<Uuid, sqlx::Error> {
    let types: Vec<&str> = r.request_types.iter().map(|t| t.as_str()).collect();
    sqlx::query_scalar(
        "INSERT INTO reports
           (reporter_id, account_id, channel, first_contact_at, summary, request_types,
            attachments_received, action_taken, retention_until, urls, snapshot_id)
         VALUES ($1, $2, $3::text::platform_type, $4, $5, $6::text[]::request_type[], $7, $8, $9,
                 $10, $11)
         RETURNING id",
    )
    .bind(r.reporter_id)
    .bind(r.account_id)
    .bind(r.channel.as_str())
    .bind(r.first_contact_at)
    .bind(r.summary)
    .bind(types)
    .bind(r.attachments_received)
    .bind(r.action_taken)
    .bind(r.retention_until)
    .bind(r.urls)
    .bind(r.snapshot_id)
    .fetch_one(e)
    .await
}

pub async fn insert_case(e: impl PgExecutor<'_>, report_id: Uuid) -> Result<Uuid, sqlx::Error> {
    sqlx::query_scalar("INSERT INTO cases (report_id) VALUES ($1) RETURNING id")
        .bind(report_id)
        .fetch_one(e)
        .await
}

pub async fn insert_assessment(
    e: impl PgExecutor<'_>,
    report_id: Uuid,
    account_id: Uuid,
    snapshot_id: Option<Uuid>,
    score: f64,
    level: &str,
    engine_version: &str,
) -> Result<Uuid, sqlx::Error> {
    sqlx::query_scalar(
        "INSERT INTO assessments (report_id, account_id, snapshot_id, score, level, engine_version)
         VALUES ($1, $2, $3, $4::float8, $5::text::risk_level, $6)
         RETURNING id",
    )
    .bind(report_id)
    .bind(account_id)
    .bind(snapshot_id)
    .bind(score)
    .bind(level)
    .bind(engine_version)
    .fetch_one(e)
    .await
}

/// Stores an assessment and its signals. Shared by the evaluation worker and reassessment, so both
/// fail the same way when a fired rule is missing from `detection_rules`.
pub async fn persist_assessment(
    conn: &mut sqlx::PgConnection,
    rules: &[RuleRow],
    report_id: Uuid,
    account_id: Uuid,
    snapshot_id: Option<Uuid>,
    eval: &crate::detection::Evaluation,
) -> anyhow::Result<Uuid> {
    let assessment_id = insert_assessment(
        &mut *conn,
        report_id,
        account_id,
        snapshot_id,
        eval.score,
        eval.level.as_str(),
        &eval.engine_version,
    )
    .await?;
    for signal in &eval.signals {
        let rule = rules
            .iter()
            .find(|r| r.code == signal.rule)
            .ok_or_else(|| {
                anyhow::anyhow!("rule {} is not present in detection_rules", signal.rule)
            })?;
        insert_signal(&mut *conn, assessment_id, rule, signal).await?;
    }
    Ok(assessment_id)
}

pub async fn insert_signal(
    e: impl PgExecutor<'_>,
    assessment_id: Uuid,
    rule: &RuleRow,
    s: &Signal,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "INSERT INTO signals (assessment_id, rule_id, rule_version, contribution, explanation, evidence)
         VALUES ($1, $2, $3, $4::float8, $5, $6)",
    )
    .bind(assessment_id)
    .bind(rule.id)
    .bind(rule.version)
    .bind(s.contribution)
    .bind(&s.explanation)
    .bind(&s.evidence)
    .execute(e)
    .await?;
    Ok(())
}

/// What a re-assessment needs from an already filed report.
pub struct StoredReport {
    pub account_id: Uuid,
    pub handle: String,
    pub summary: String,
    pub request_types: Vec<RequestType>,
    pub attachments_received: bool,
    /// Explicit urls the reporter listed (urls inside the summary are re-extracted on demand).
    pub urls: Vec<String>,
    /// Snapshot the report was filed with; `None` once retention purged it.
    pub snapshot_id: Option<Uuid>,
    /// When the reporter says the account first contacted them (account age is measured here).
    pub first_contact_at: Option<DateTime<Utc>>,
}

pub async fn load_stored_report(
    e: impl PgExecutor<'_>,
    report_id: Uuid,
) -> Result<Option<StoredReport>, sqlx::Error> {
    let row = sqlx::query(
        "SELECT r.account_id, a.handle, r.summary, r.request_types::text[] AS request_types,
                r.attachments_received, r.urls, r.first_contact_at,
                -- reports filed before migration 0003 have no snapshot_id of their own
                COALESCE(r.snapshot_id,
                         (SELECT x.snapshot_id FROM assessments x
                          WHERE x.report_id = r.id ORDER BY x.created_at DESC LIMIT 1)) AS snapshot_id
         FROM reports r JOIN external_accounts a ON a.id = r.account_id
         WHERE r.id = $1",
    )
    .bind(report_id)
    .fetch_optional(e)
    .await?;
    let Some(r) = row else { return Ok(None) };
    let types: Vec<String> = r.try_get("request_types")?;
    Ok(Some(StoredReport {
        account_id: r.try_get("account_id")?,
        handle: r.try_get("handle")?,
        summary: r.try_get("summary")?,
        request_types: types.iter().filter_map(|t| RequestType::parse(t)).collect(),
        attachments_received: r.try_get("attachments_received")?,
        urls: r.try_get("urls")?,
        snapshot_id: r.try_get("snapshot_id")?,
        first_contact_at: r.try_get("first_contact_at")?,
    }))
}

pub async fn load_snapshot(
    e: impl PgExecutor<'_>,
    snapshot_id: Uuid,
) -> Result<Option<SnapshotInput>, sqlx::Error> {
    let row = sqlx::query(
        "SELECT account_created_at, followers_count, following_count, post_count, bio_text,
                claimed_company, claimed_title, claimed_location, profile_image_hash,
                sender_email_domain, claimed_company_domain, claimed_company_domain_source
         FROM account_snapshots WHERE id = $1",
    )
    .bind(snapshot_id)
    .fetch_optional(e)
    .await?;
    let Some(r) = row else { return Ok(None) };
    let source: Option<String> = r.try_get("claimed_company_domain_source")?;
    Ok(Some(SnapshotInput {
        account_created_at: r.try_get("account_created_at")?,
        followers_count: r.try_get("followers_count")?,
        following_count: r.try_get("following_count")?,
        post_count: r.try_get("post_count")?,
        bio_text: r.try_get("bio_text")?,
        claimed_company: r.try_get("claimed_company")?,
        claimed_title: r.try_get("claimed_title")?,
        claimed_location: r.try_get("claimed_location")?,
        profile_image_hash: r.try_get("profile_image_hash")?,
        sender_email_domain: r.try_get("sender_email_domain")?,
        claimed_company_domain: r.try_get("claimed_company_domain")?,
        claimed_company_domain_source: source.as_deref().and_then(DomainSource::parse),
    }))
}

/// Urls extracted from the report's stored messages (empty once messages are purged).
pub async fn message_urls(
    e: impl PgExecutor<'_>,
    report_id: Uuid,
) -> Result<Vec<String>, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT COALESCE(array_agg(u), '{}'::text[])
         FROM report_messages m, unnest(m.extracted_urls) AS u
         WHERE m.report_id = $1",
    )
    .bind(report_id)
    .fetch_one(e)
    .await
}

/// Stored conversation in order: by `sent_at` when known, otherwise by insertion order.
pub async fn load_messages(
    e: impl PgExecutor<'_>,
    report_id: Uuid,
) -> Result<Vec<ContextMessage>, sqlx::Error> {
    let rows = sqlx::query(
        "SELECT direction, COALESCE(body, '') AS body FROM report_messages
         WHERE report_id = $1 ORDER BY sent_at NULLS LAST, seq",
    )
    .bind(report_id)
    .fetch_all(e)
    .await?;
    rows.iter()
        .map(|r| {
            let dir: Option<String> = r.try_get("direction")?;
            Ok(ContextMessage {
                inbound: dir.as_deref() == Some("INBOUND"),
                body: r.try_get("body")?,
            })
        })
        .collect()
}

pub async fn inbound_hashes(
    e: impl PgExecutor<'_>,
    report_id: Uuid,
) -> Result<Vec<i64>, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT simhash FROM report_messages
         WHERE report_id = $1 AND direction = 'INBOUND' AND simhash IS NOT NULL",
    )
    .bind(report_id)
    .fetch_all(e)
    .await
}

/// Other *accounts* that received an inbound message within `max_distance` bits of any of `hashes`.
pub async fn similar_template_accounts(
    e: impl PgExecutor<'_>,
    account_id: Uuid,
    hashes: &[i64],
    max_distance: i32,
) -> Result<Vec<Uuid>, sqlx::Error> {
    if hashes.is_empty() {
        return Ok(vec![]);
    }
    sqlx::query_scalar(
        "SELECT DISTINCT r.account_id
         FROM report_messages m
         JOIN reports r ON r.id = m.report_id
         CROSS JOIN unnest($2::bigint[]) AS h
         WHERE m.direction = 'INBOUND' AND m.simhash IS NOT NULL AND r.account_id <> $1
           AND bit_count((m.simhash # h)::bit(64)) <= $3",
    )
    .bind(account_id)
    .bind(hashes)
    .bind(max_distance)
    .fetch_all(e)
    .await
}

pub async fn audit(
    e: impl PgExecutor<'_>,
    actor: Uuid,
    action: &str,
    target_type: &str,
    target_id: Option<Uuid>,
    detail: Value,
) {
    audit_as(e, Some(actor), action, target_type, target_id, detail).await
}

/// Like [`audit`], but `actor = None` records an action taken by the system (e.g. the worker).
pub async fn audit_as(
    e: impl PgExecutor<'_>,
    actor: Option<Uuid>,
    action: &str,
    target_type: &str,
    target_id: Option<Uuid>,
    detail: Value,
) {
    let res = sqlx::query(
        "INSERT INTO audit_logs (actor_id, action, target_type, target_id, detail)
         VALUES ($1, $2, $3, $4, $5)",
    )
    .bind(actor)
    .bind(action)
    .bind(target_type)
    .bind(target_id)
    .bind(detail)
    .execute(e)
    .await;
    // An audit failure must be loud, but must not turn a completed read into an error page.
    if let Err(err) = res {
        tracing::error!(error = ?err, action, "failed to write audit log");
    }
}

/// Stored registry answers for `domains` (see `domaincheck`), `UNKNOWN` included: rules ignore
/// it, but the lookup cache needs it to avoid asking again too soon.
pub async fn load_domain_checks(
    e: impl PgExecutor<'_>,
    domains: &[String],
) -> Result<DomainChecks, sqlx::Error> {
    if domains.is_empty() {
        return Ok(DomainChecks::new());
    }
    let rows = sqlx::query(
        "SELECT domain, status, registered_at, checked_at FROM domain_checks
         WHERE domain = ANY($1)",
    )
    .bind(domains)
    .fetch_all(e)
    .await?;
    let mut out = DomainChecks::new();
    for r in rows {
        let status: String = r.try_get("status")?;
        let Some(status) = DomainStatus::parse(&status) else {
            continue;
        };
        out.insert(
            r.try_get("domain")?,
            DomainCheck {
                status,
                registered_at: r.try_get("registered_at")?,
                checked_at: r.try_get("checked_at")?,
            },
        );
    }
    Ok(out)
}

pub async fn upsert_domain_check(
    e: impl PgExecutor<'_>,
    domain: &str,
    status: DomainStatus,
    registered_at: Option<DateTime<Utc>>,
    error: Option<&str>,
) -> Result<(), sqlx::Error> {
    // An undecided answer is also a failure: record it in last_failure too. A decided answer
    // leaves the failure history alone.
    sqlx::query(
        "INSERT INTO domain_checks
           (domain, status, registered_at, checked_at, error, last_failure, last_failure_at)
         VALUES ($1, $2, $3, now(), $4, $4, CASE WHEN $4::text IS NULL THEN NULL ELSE now() END)
         ON CONFLICT (domain) DO UPDATE
           SET status = EXCLUDED.status, registered_at = EXCLUDED.registered_at,
               checked_at = now(), error = EXCLUDED.error,
               last_failure = COALESCE(EXCLUDED.last_failure, domain_checks.last_failure),
               last_failure_at = COALESCE(EXCLUDED.last_failure_at, domain_checks.last_failure_at)",
    )
    .bind(domain)
    .bind(status.as_str())
    .bind(registered_at)
    .bind(error)
    .execute(e)
    .await?;
    Ok(())
}

/// A refresh failed but the known answer is kept: record only the failure.
pub async fn record_domain_check_failure(
    e: impl PgExecutor<'_>,
    domain: &str,
    error: &str,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "UPDATE domain_checks SET last_failure = $2, last_failure_at = now() WHERE domain = $1",
    )
    .bind(domain)
    .bind(error)
    .execute(e)
    .await?;
    Ok(())
}

/// Claims up to `limit` undecided domains whose answer is older than `older_than_secs`, by moving
/// their `checked_at` to now: another instance running the same sweep will not pick them for the
/// same period, and no lock is held during the (slow) lookups.
pub async fn claim_undecided_domains(
    e: impl PgExecutor<'_>,
    older_than_secs: i64,
    limit: i64,
) -> Result<Vec<String>, sqlx::Error> {
    sqlx::query_scalar(
        "UPDATE domain_checks SET checked_at = now()
         WHERE domain IN (
             SELECT domain FROM domain_checks
             WHERE status = 'UNKNOWN' AND checked_at < now() - make_interval(secs => $1::float8)
             ORDER BY checked_at
             LIMIT $2
             FOR UPDATE SKIP LOCKED)
         RETURNING domain",
    )
    .bind(older_than_secs)
    .bind(limit)
    .fetch_all(e)
    .await
}

/// Reports with a link whose text contains `domain` (summary, explicit urls, message urls):
/// `(report_id, candidate urls)`. A substring match over-selects (`acme.com` is inside
/// `notacme.com`); the caller confirms the registered domain of each url.
pub async fn reports_linking_domain(
    e: impl PgExecutor<'_>,
    domain: &str,
) -> Result<Vec<(Uuid, Vec<String>)>, sqlx::Error> {
    let rows = sqlx::query(
        "SELECT r.id,
                array_cat(
                    array_cat(r.urls, ARRAY[r.summary]),
                    COALESCE((SELECT array_agg(u) FROM report_messages m, unnest(m.extracted_urls) u
                              WHERE m.report_id = r.id), '{}'::text[])) AS urls
         FROM reports r
         WHERE strpos(lower(r.summary), $1) > 0
            OR EXISTS (SELECT 1 FROM unnest(r.urls) u WHERE strpos(lower(u), $1) > 0)
            OR EXISTS (SELECT 1 FROM report_messages m, unnest(m.extracted_urls) u
                       WHERE m.report_id = r.id AND strpos(lower(u), $1) > 0)",
    )
    .bind(domain)
    .fetch_all(e)
    .await?;
    rows.iter()
        .map(|r| Ok((r.try_get("id")?, r.try_get("urls")?)))
        .collect()
}

/// Reports whose stored snapshot (still within retention) names `domain` or one of its
/// subdomains as sender or claimed company domain: `(report_id, sender, claimed)`. The caller
/// confirms the registered domain, since SQL cannot split public suffixes.
pub async fn reports_naming_domain(
    e: impl PgExecutor<'_>,
    domain: &str,
) -> Result<Vec<(Uuid, Option<String>, Option<String>)>, sqlx::Error> {
    let rows = sqlx::query(
        "SELECT r.id, s.sender_email_domain, s.claimed_company_domain
         FROM reports r JOIN account_snapshots s ON s.id = r.snapshot_id
         WHERE s.sender_email_domain = $1 OR s.sender_email_domain LIKE '%.' || $1
            OR s.claimed_company_domain = $1 OR s.claimed_company_domain LIKE '%.' || $1",
    )
    .bind(domain)
    .fetch_all(e)
    .await?;
    rows.iter()
        .map(|r| {
            Ok((
                r.try_get("id")?,
                r.try_get("sender_email_domain")?,
                r.try_get("claimed_company_domain")?,
            ))
        })
        .collect()
}
