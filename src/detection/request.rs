use serde_json::json;

use super::{host_of, Hit, Rule, RuleConfig, RuleContext};
use crate::domain::RequestType;

const CODE_HOSTS: &[&str] = &["github.com", "gitlab.com", "bitbucket.org", "codeberg.org"];

fn asked(ctx: &RuleContext<'_>, t: RequestType) -> bool {
    ctx.request_types.contains(&t)
}

pub struct FileInstall;

impl Rule for FileInstall {
    fn code(&self) -> &'static str {
        "REQ_FILE_INSTALL"
    }

    fn evaluate(&self, ctx: &RuleContext<'_>, _cfg: &RuleConfig) -> Option<Hit> {
        let asked_to_install = asked(ctx, RequestType::FileInstall);
        (asked_to_install || ctx.attachments_received).then(|| Hit {
            explanation: "설치/실행 파일 요청 또는 첨부 파일 수신".to_string(),
            evidence: json!({
                "asked_to_install": asked_to_install,
                "attachments_received": ctx.attachments_received,
            }),
        })
    }
}

pub struct CodingTestExternal;

impl Rule for CodingTestExternal {
    fn code(&self) -> &'static str {
        "REQ_CODING_TEST_EXTERNAL"
    }

    fn evaluate(&self, ctx: &RuleContext<'_>, _cfg: &RuleConfig) -> Option<Hit> {
        if !asked(ctx, RequestType::CodingTest) {
            return None;
        }
        let repos: Vec<&String> = ctx
            .urls
            .iter()
            .filter(|u| {
                host_of(u).is_some_and(|h| {
                    CODE_HOSTS
                        .iter()
                        .any(|c| h == *c || h.ends_with(&format!(".{c}")))
                })
            })
            .collect();
        Some(Hit {
            explanation: "외부 저장소를 받아 실행하는 코딩 테스트 요청 포함".to_string(),
            evidence: json!({ "code_host_urls": repos }),
        })
    }
}

pub struct ChannelMove;

impl Rule for ChannelMove {
    fn code(&self) -> &'static str {
        "REQ_CHANNEL_MOVE"
    }

    fn evaluate(&self, ctx: &RuleContext<'_>, _cfg: &RuleConfig) -> Option<Hit> {
        asked(ctx, RequestType::ChannelMove).then(|| Hit {
            explanation: "비공식 메신저로 대화 이동을 유도".to_string(),
            evidence: json!({}),
        })
    }
}

pub struct VideoAvoid;

impl Rule for VideoAvoid {
    fn code(&self) -> &'static str {
        "REQ_VIDEO_AVOID"
    }

    fn evaluate(&self, ctx: &RuleContext<'_>, _cfg: &RuleConfig) -> Option<Hit> {
        asked(ctx, RequestType::VideoCallAvoid).then(|| Hit {
            explanation: "영상 통화를 반복적으로 회피".to_string(),
            evidence: json!({}),
        })
    }
}

/// Remote control hands the contact the keyboard: as bad as running their code, and no file ever
/// reaches the reporter's disk for anyone to inspect.
pub struct RemoteControl;

impl Rule for RemoteControl {
    fn code(&self) -> &'static str {
        "REQ_REMOTE_CONTROL"
    }

    fn evaluate(&self, ctx: &RuleContext<'_>, _cfg: &RuleConfig) -> Option<Hit> {
        asked(ctx, RequestType::RemoteControl).then(|| Hit {
            explanation: "원격 제어 허용 또는 원격 접속 도구 설치를 요청".to_string(),
            evidence: json!({}),
        })
    }
}

/// Requests that act on the reporter's machine. Screen sharing is not one: live-coding interviews
/// share screens every day, so it is only recorded in the evidence.
const CALL_ACTIONS: &[RequestType] = &[
    RequestType::FileInstall,
    RequestType::RemoteControl,
    RequestType::LinkClick,
];

/// Something was asked *on a video call*. The face on a real Zoom/Teams call can be generated in
/// real time, so the call itself proves nothing about who asked; what is asked on it must be
/// checked through a channel the reporter already trusts. Adds to the request's own rule (an
/// install on a call scores both `REQ_FILE_INSTALL` and this).
pub struct ActionDuringCall;

impl Rule for ActionDuringCall {
    fn code(&self) -> &'static str {
        "REQ_ACTION_DURING_CALL"
    }

    fn evaluate(&self, ctx: &RuleContext<'_>, _cfg: &RuleConfig) -> Option<Hit> {
        if !asked(ctx, RequestType::DuringCall) {
            return None;
        }
        let requests: Vec<&str> = CALL_ACTIONS
            .iter()
            .filter(|t| asked(ctx, **t))
            .map(|t| t.as_str())
            .collect();
        (!requests.is_empty()).then(|| Hit {
            explanation: format!(
                "화상 통화 중(또는 직후)에 기기 조작을 요구: {}",
                requests.join(", ")
            ),
            evidence: json!({
                "requests": requests,
                "screen_shared": asked(ctx, RequestType::ScreenShare),
            }),
        })
    }
}

/// Urgency is the oldest pressure tactic: a call "right now" leaves no time to verify anyone.
pub struct UnscheduledCall;

impl Rule for UnscheduledCall {
    fn code(&self) -> &'static str {
        "REQ_UNSCHEDULED_CALL"
    }

    fn evaluate(&self, ctx: &RuleContext<'_>, _cfg: &RuleConfig) -> Option<Hit> {
        asked(ctx, RequestType::UnscheduledCall).then(|| Hit {
            explanation: "예고 없이 또는 급하게 통화를 요구".to_string(),
            evidence: json!({}),
        })
    }
}
