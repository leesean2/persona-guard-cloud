use serde_json::json;

use super::{Hit, Rule, RuleConfig, RuleContext};

pub struct HashReuse;

impl Rule for HashReuse {
    fn code(&self) -> &'static str {
        "IMG_HASH_REUSE"
    }

    fn evaluate(&self, ctx: &RuleContext<'_>, _cfg: &RuleConfig) -> Option<Hit> {
        ctx.image_hash_seen_elsewhere.then(|| Hit {
            explanation: "동일한 프로필 이미지가 다른 신고 계정에서도 발견됨".to_string(),
            evidence: json!({ "profile_image_hash": ctx.snapshot.profile_image_hash }),
        })
    }
}
