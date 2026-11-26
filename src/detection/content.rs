use serde_json::json;

use super::{Hit, Rule, RuleConfig, RuleContext};

/// The same inbound message template (by simhash) was also received via other reported accounts.
/// The caller computes `template_reuse_accounts` with the rule's `max_distance` parameter.
pub struct TemplateReuse;

impl Rule for TemplateReuse {
    fn code(&self) -> &'static str {
        "TEXT_TEMPLATE_REUSE"
    }

    fn evaluate(&self, ctx: &RuleContext<'_>, _cfg: &RuleConfig) -> Option<Hit> {
        (ctx.template_reuse_accounts > 0).then(|| Hit {
            explanation: format!(
                "동일한 메시지 템플릿이 다른 신고 계정 {}곳에서도 발견됨",
                ctx.template_reuse_accounts
            ),
            evidence: json!({ "other_accounts": ctx.template_reuse_accounts }),
        })
    }
}
