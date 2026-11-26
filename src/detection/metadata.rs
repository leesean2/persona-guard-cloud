use serde_json::json;

use super::normalize::fold;
use super::{Hit, Rule, RuleConfig, RuleContext};

/// Titles that imply authority a weeks-old account is unlikely to have earned.
const SENIORITY_TOKENS: &[&str] = &[
    "senior",
    "sr",
    "lead",
    "principal",
    "staff",
    "head",
    "director",
    "chief",
    "founder",
    "cofounder",
    "partner",
    "executive",
    "president",
    "vice",
    "vp",
    "svp",
    "evp",
    "gm",
    "ceo",
    "cto",
    "cfo",
    "coo",
    "cio",
    "ciso",
    "cpo",
];
/// Weaker marker: "Hiring Manager" is a favourite of fake recruiters, but "Assistant Manager" or
/// "Junior ... Manager" is not a senior claim, so it only counts without a junior marker.
const WEAK_SENIORITY_TOKENS: &[&str] = &["manager"];
const JUNIOR_TOKENS: &[&str] = &[
    "assistant",
    "associate",
    "junior",
    "jr",
    "intern",
    "trainee",
    "deputy",
];

/// Longer titles come first: the first hit is reported, and `본부장` contains `부장`.
const SENIORITY_KOREAN: &[&str] = &[
    "본부장",
    "부사장",
    "센터장",
    "그룹장",
    "파트장",
    "시니어",
    "리드",
    "책임",
    "수석",
    "이사",
    "대표",
    "팀장",
    "실장",
    "부장",
    "차장",
    "사장",
    "상무",
    "전무",
    "임원",
];
const WEAK_SENIORITY_KOREAN: &[&str] = &["매니저"];
const JUNIOR_KOREAN: &[&str] = &["주니어", "인턴", "사원", "어시스턴트", "보조"];

/// Returns the first seniority marker found in a job title. The title is folded first, so
/// `Sеnior` (Cyrillic е), `C T O` and zero-width padding do not hide a claim.
fn seniority_claim(title: &str) -> Option<String> {
    let lower = fold(title);
    let tokens: Vec<&str> = lower
        .split(|c: char| !c.is_alphanumeric())
        .filter(|t| !t.is_empty())
        .collect();
    if let Some(tok) = tokens.iter().find(|t| SENIORITY_TOKENS.contains(t)) {
        return Some(tok.to_string());
    }
    if let Some(k) = SENIORITY_KOREAN.iter().find(|k| lower.contains(**k)) {
        return Some(k.to_string());
    }
    let junior = tokens.iter().any(|t| JUNIOR_TOKENS.contains(t))
        || JUNIOR_KOREAN.iter().any(|k| lower.contains(k));
    if junior {
        return None;
    }
    tokens
        .iter()
        .find(|t| WEAK_SENIORITY_TOKENS.contains(t))
        .map(|t| t.to_string())
        .or_else(|| {
            WEAK_SENIORITY_KOREAN
                .iter()
                .find(|k| lower.contains(**k))
                .map(|k| k.to_string())
        })
}

/// Account age in days, measured at the first contact (see [`RuleContext::reference_time`]).
fn age_days(ctx: &RuleContext<'_>) -> Option<i64> {
    ctx.snapshot
        .account_created_at
        .map(|created| (ctx.reference_time() - created).num_days())
}

/// Which clock `age_days` used, recorded in evidence so an analyst can see why.
fn age_basis(ctx: &RuleContext<'_>) -> &'static str {
    if ctx.reference_time() == ctx.now {
        "evaluation"
    } else {
        "first_contact"
    }
}

fn non_empty(s: &Option<String>) -> Option<&str> {
    s.as_deref().map(str::trim).filter(|s| !s.is_empty())
}

pub struct NewAccount;

impl Rule for NewAccount {
    fn code(&self) -> &'static str {
        "META_NEW_ACCOUNT"
    }

    fn evaluate(&self, ctx: &RuleContext<'_>, cfg: &RuleConfig) -> Option<Hit> {
        let limit = cfg.param_i64("days", 90);
        let days = age_days(ctx)?;
        (0..limit).contains(&days).then(|| Hit {
            explanation: format!("계정 생성 후 {days}일 경과 (기준 {limit}일 미만)"),
            evidence: json!({ "account_age_days": days, "limit_days": limit, "age_basis": age_basis(ctx) }),
        })
    }
}

pub struct ClaimMismatch;

impl Rule for ClaimMismatch {
    fn code(&self) -> &'static str {
        "META_CLAIM_MISMATCH"
    }

    fn evaluate(&self, ctx: &RuleContext<'_>, cfg: &RuleConfig) -> Option<Hit> {
        let limit = cfg.param_i64("days", 180);
        let days = age_days(ctx)?;
        if !(0..limit).contains(&days) {
            return None;
        }
        let title = non_empty(&ctx.snapshot.claimed_title)?;
        let marker = seniority_claim(title)?;
        Some(Hit {
            explanation: format!("생성 {days}일 된 계정이 고위 직함('{title}')을 주장"),
            evidence: json!({
                "account_age_days": days, "claimed_title": title, "marker": marker,
                "age_basis": age_basis(ctx),
            }),
        })
    }
}

pub struct LowActivityHighClaim;

impl Rule for LowActivityHighClaim {
    fn code(&self) -> &'static str {
        "META_LOW_ACTIVITY_HIGH_CLAIM"
    }

    fn evaluate(&self, ctx: &RuleContext<'_>, cfg: &RuleConfig) -> Option<Hit> {
        let max_posts = cfg.param_i64("max_posts", 3);
        let max_followers = cfg.param_i64("max_followers", 100);
        let posts = i64::from(ctx.snapshot.post_count?);
        let followers = i64::from(ctx.snapshot.followers_count?);
        let makes_claims = non_empty(&ctx.snapshot.claimed_title).is_some()
            || non_empty(&ctx.snapshot.claimed_company).is_some();
        (makes_claims && posts <= max_posts && followers <= max_followers).then(|| Hit {
            explanation: format!("게시물 {posts}개·팔로워 {followers}명뿐인데 경력 정보를 내세움"),
            evidence: json!({ "posts": posts, "followers": followers }),
        })
    }
}

/// A very large following list next to almost no followers: the shape of a mass-follow account
/// used to look established or to seed contact requests. Established accounts are skipped, since
/// plenty of long-time users follow far more people than follow them back.
pub struct FollowImbalance;

impl Rule for FollowImbalance {
    fn code(&self) -> &'static str {
        "META_FOLLOW_IMBALANCE"
    }

    fn evaluate(&self, ctx: &RuleContext<'_>, cfg: &RuleConfig) -> Option<Hit> {
        let min_following = cfg.param_i64("min_following", 500);
        let ratio = cfg.param_i64("ratio", 10).max(2);
        let max_age = cfg.param_i64("max_age_days", 730);
        let following = i64::from(ctx.snapshot.following_count?);
        let followers = i64::from(ctx.snapshot.followers_count?);
        if age_days(ctx).is_some_and(|d| d >= max_age) {
            return None;
        }
        // `max(1)` so zero followers still needs `ratio` times one, not a free pass; saturating
        // multiplication avoids overflow panics or wrap-around on extreme rule parameters.
        (following >= min_following && following >= followers.max(1).saturating_mul(ratio)).then(
            || Hit {
                explanation: format!(
                    "{following}명을 팔로우하지만 팔로워는 {followers}명뿐 (대량 팔로우 패턴)"
                ),
                evidence: json!({ "following": following, "followers": followers, "ratio": ratio }),
            },
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn seniority_matches_tokens_not_substrings() {
        assert_eq!(seniority_claim("Sr. Engineer").as_deref(), Some("sr"));
        assert_eq!(seniority_claim("Head of Platform").as_deref(), Some("head"));
        assert_eq!(seniority_claim("Staffing Coordinator"), None);
        assert_eq!(seniority_claim("수석 연구원").as_deref(), Some("수석"));
        assert_eq!(seniority_claim("Developer"), None);
    }

    #[test]
    fn executive_and_management_titles_are_recognised() {
        assert_eq!(
            seniority_claim("Vice President, Engineering").as_deref(),
            Some("vice")
        );
        assert_eq!(
            seniority_claim("Co-Founder & CTO").as_deref(),
            Some("founder")
        );
        assert_eq!(
            seniority_claim("Hiring Manager").as_deref(),
            Some("manager")
        );
        assert_eq!(
            seniority_claim("Managing Partner").as_deref(),
            Some("partner")
        );
        assert_eq!(seniority_claim("본부장").as_deref(), Some("본부장"));
        assert_eq!(
            seniority_claim("프로덕트 매니저").as_deref(),
            Some("매니저")
        );
    }

    #[test]
    fn junior_markers_cancel_the_weak_manager_signal_only() {
        assert_eq!(seniority_claim("Assistant Manager"), None);
        assert_eq!(seniority_claim("Junior Project Manager"), None);
        assert_eq!(seniority_claim("주니어 매니저"), None);
        // A strong marker still wins even next to a junior word.
        assert_eq!(
            seniority_claim("Associate Director").as_deref(),
            Some("director")
        );
    }

    #[test]
    fn disguised_titles_are_still_read() {
        assert_eq!(
            seniority_claim("S\u{0435}nior Engineer").as_deref(),
            Some("senior")
        ); // Cyrillic е
        assert_eq!(seniority_claim("C T O").as_deref(), Some("cto"));
        assert_eq!(
            seniority_claim("Dir\u{200b}ector of Talent").as_deref(),
            Some("director")
        );
    }
}
