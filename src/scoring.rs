use serde::Serialize;
use serde_json::Value;

use crate::domain::RiskLevel;

#[derive(Debug, Clone, Serialize)]
pub struct Signal {
    pub rule: String,
    pub category: &'static str,
    pub contribution: f64,
    pub explanation: String,
    pub evidence: Value,
    #[serde(skip)]
    pub critical: bool,
}

pub fn level_for_score(score: f64) -> RiskLevel {
    match score {
        s if s < 30.0 => RiskLevel::Low,
        s if s < 55.0 => RiskLevel::Medium,
        s if s < 80.0 => RiskLevel::High,
        _ => RiskLevel::Critical,
    }
}

/// `score = min(100, sum(contributions))`. A critical signal forces `Critical` regardless of score.
pub fn combine(signals: &[Signal]) -> (f64, RiskLevel) {
    let score = signals
        .iter()
        .map(|s| s.contribution)
        .sum::<f64>()
        .clamp(0.0, 100.0);
    let level = if signals.iter().any(|s| s.critical) {
        RiskLevel::Critical
    } else {
        level_for_score(score)
    };
    (score, level)
}

/// Plain-language next steps for the reporter. Deliberately conservative: never "block", only
/// "stop and verify" — the final judgement belongs to a human analyst.
pub fn recommended_actions<'a>(
    level: RiskLevel,
    rule_codes: impl IntoIterator<Item = &'a str>,
) -> Vec<String> {
    let codes: Vec<&str> = rule_codes.into_iter().collect();
    let has = |c: &str| codes.contains(&c);
    let mut out = Vec::new();

    if has("REQ_FILE_INSTALL") || has("REQ_CODING_TEST_EXTERNAL") {
        out.push("받은 파일·저장소를 업무 기기에서 실행하거나 설치하지 마세요.".to_string());
    }
    if has("IOC_DOMAIN_MATCH") || has("IOC_HANDLE_MATCH") {
        out.push(
            "알려진 위협 지표와 일치합니다. 링크를 열지 말고 즉시 보안팀에 알리세요.".to_string(),
        );
    }
    // Calls: a real Zoom/Teams meeting can carry an AI-generated face, so nothing asked on a call
    // is approved on that call. The face check is offered as friction, not as proof.
    if has("REQ_ACTION_DURING_CALL") || has("REQ_UNSCHEDULED_CALL") {
        out.push(
            "통화에서 받은 설치·원격 제어·링크 요구는 통화 안에서 승인하지 마세요. 통화를 끝낸 뒤 회사 공식 사이트에 나온 연락처로 따로 확인하세요."
                .to_string(),
        );
    }
    if has("REQ_ACTION_DURING_CALL") {
        out.push(
            "상대 얼굴이 의심되면 손으로 얼굴을 가리거나 옆얼굴을 보여 달라고 요청해 볼 수 있습니다. 다만 화면이 자연스러워도 진짜라는 증거가 아닙니다."
                .to_string(),
        );
    }
    if has("REQ_REMOTE_CONTROL") {
        out.push(
            "원격 제어·원격 접속을 이미 허용했다면 즉시 연결을 끊고 기기를 네트워크에서 분리한 뒤 보안팀에 알리세요."
                .to_string(),
        );
    }
    if has("NET_MEETING_LOOKALIKE") {
        out.push(
            "회의 링크가 진짜 플랫폼 주소가 아닙니다. 그 페이지에서 설치·붙여넣기를 하지 말고, 회의는 공식 앱에서 회의 ID로 직접 들어가세요."
                .to_string(),
        );
    }
    if has("NET_LINK_DOMAIN_NEW") {
        out.push(
            "링크가 최근에 만들어진 사이트로 연결됩니다. 그 페이지에서 로그인·설치·다운로드를 하지 마세요."
                .to_string(),
        );
    }
    if has("REQ_CHANNEL_MOVE") || has("REQ_VIDEO_AVOID") {
        out.push(
            "처음 대화한 채널이 아닌 별도 경로(공식 회사 메일·전화)로 상대 신원을 재확인하세요."
                .to_string(),
        );
    }
    if level >= RiskLevel::High {
        out.push("대화 기록과 링크를 보존한 채 보안팀 검토를 기다리세요.".to_string());
    } else if level == RiskLevel::Medium {
        out.push("파일·링크 요청이 있으면 응하기 전에 보안팀에 문의하세요.".to_string());
    }
    if out.is_empty() {
        out.push(
            "현재 뚜렷한 위험 신호는 없습니다. 이상한 요청이 이어지면 다시 신고하세요.".to_string(),
        );
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn sig(c: f64, critical: bool) -> Signal {
        Signal {
            rule: "T".into(),
            category: "METADATA",
            contribution: c,
            explanation: String::new(),
            evidence: json!({}),
            critical,
        }
    }

    #[test]
    fn thresholds() {
        assert_eq!(level_for_score(0.0), RiskLevel::Low);
        assert_eq!(level_for_score(29.99), RiskLevel::Low);
        assert_eq!(level_for_score(30.0), RiskLevel::Medium);
        assert_eq!(level_for_score(55.0), RiskLevel::High);
        assert_eq!(level_for_score(80.0), RiskLevel::Critical);
    }

    #[test]
    fn score_is_capped() {
        let (score, level) = combine(&[sig(70.0, false), sig(70.0, false)]);
        assert_eq!(score, 100.0);
        assert_eq!(level, RiskLevel::Critical);
    }

    #[test]
    fn critical_signal_overrides_low_score() {
        let (score, level) = combine(&[sig(5.0, true)]);
        assert_eq!(score, 5.0);
        assert_eq!(level, RiskLevel::Critical);
    }

    #[test]
    fn actions_are_never_empty() {
        assert!(!recommended_actions(RiskLevel::Low, []).is_empty());
        let a = recommended_actions(RiskLevel::High, ["REQ_FILE_INSTALL"]);
        assert!(a.iter().any(|s| s.contains("실행하거나 설치하지")));
    }

    #[test]
    fn call_requests_are_verified_outside_the_call() {
        let has = |codes: &[&str], needle: &str| {
            recommended_actions(RiskLevel::Medium, codes.iter().copied())
                .iter()
                .any(|s| s.contains(needle))
        };
        // what was asked on a call is never approved on that call
        assert!(has(&["REQ_ACTION_DURING_CALL"], "통화 안에서 승인하지"));
        assert!(has(&["REQ_UNSCHEDULED_CALL"], "통화 안에서 승인하지"));
        // the face check is offered as friction, never as proof
        assert!(has(&["REQ_ACTION_DURING_CALL"], "증거가 아닙니다"));
        // remote control already granted: disconnect first
        assert!(has(&["REQ_REMOTE_CONTROL"], "연결을 끊고"));
        // a fake meeting page: rejoin from the official app
        assert!(has(&["NET_MEETING_LOOKALIKE"], "공식 앱"));
        // a link to a freshly registered site
        assert!(has(&["NET_LINK_DOMAIN_NEW"], "최근에 만들어진 사이트"));
        // nothing call-related, no call advice
        assert!(!has(&["REQ_FILE_INSTALL"], "통화"));
        // the same line is not repeated when several call rules fire
        let a = recommended_actions(
            RiskLevel::High,
            [
                "REQ_ACTION_DURING_CALL",
                "REQ_UNSCHEDULED_CALL",
                "REQ_REMOTE_CONTROL",
            ],
        );
        let n = a
            .iter()
            .filter(|s| s.contains("통화 안에서 승인하지"))
            .count();
        assert_eq!(n, 1, "{a:?}");
    }
}
