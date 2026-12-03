# persona-guard (Rust)

조직 구성원이 **신고한** 외부 접촉 계정(채용 사칭·스피어피싱·딥페이크 통화 유도·악성 과제 설치 유도 등)을 **설명 가능한 25개 탐지 규칙**으로 평가하고, 분석가 쿼럼(다수결) 투표와 실시간 알림(Slack 웹훅)으로 대응하는 방어용 서비스입니다.
최종 판단은 분석가가 하며, 신고와 연결되지 않은 임의의 계정을 조회하는 API는 의도적으로 두지 않습니다.

---

## 스택 및 아키텍처
- **백엔드**: Rust · Axum 0.7 · sqlx 0.8 (PostgreSQL, 런타임 쿼리) · tokio · jsonwebtoken / ring (HS256 및 OIDC RS256·ES256)
- **분석가 콘솔 (`/analyst`)**: 외부 의존성 없는 정적 웹 UI (`textContent` 전용 렌더링, 엄격한 CSP 적용, 3초 주기 실시간 자동 새로고침 지원)
- **비동기 처리**: PostgreSQL 기반 평가 큐(`evaluation_jobs`) 및 알림 아웃박스(`alert_deliveries`, `FOR UPDATE SKIP LOCKED` + 지수 백오프)

## 디렉터리 구조
```text
migrations/0001..0013.sql  스키마 (신고·케이스·쿼럼 투표·라운드 기록·평가 큐·알림 아웃박스·도메인 캐시·군집·보관기간)
src/detection/             Rule trait + 탐지 규칙 25개 (metadata / sender / registration / request / ioc / brand / meeting / image / content / sequence), Engine
src/domaincheck.rs         발신·회사·링크 도메인의 등록 여부·등록일을 RDAP로 조회하고 domain_checks에 캐시
src/scoring.rs             점수 합산·위험 등급(LOW/MEDIUM/HIGH/CRITICAL)·권장 조치
src/quorum.rs              분석가 판정 쿼럼(홀수 3~9, 과반 일치 시 확정, 1인 1표) 과반 집계·3방향 불일치 처리·신호 피드백 과반 병합
src/notify.rs              Slack/Mattermost 호환 웹훅 알림 구성(자동 판별 소견·공격 유형 요약·최종 판정 알림) 및 전송 워커
src/cluster.rs             프로필 이미지 해시·메시지 SimHash·동일 회사 주장 계정 군집화
src/queue.rs               비동기 평가 워커 및 만료 리스 회수
src/oidc.rs                사내 SSO(OIDC/JWKS) RS256·ES256 토큰 검증 및 키 캐시
src/provision.rs           SSO 사용자 자동 생성 및 역할 동기화
src/retention.rs           보관기간 만료 원문·스냅샷·전송 완료 알림 자동 파기(1시간 주기)
src/api/                   REST API (reports · cases · rules · iocs · clusters · jobs · alerts · stats · labels · audit · ui)
static/report/             구성원 신고 양식 (/report)
static/analyst/            분석가 웹 화면 (/analyst — 실시간 자동 갱신, 쿼럼 투표, 신호별 정오 피드백)
deploy/                    클라우드 DMZ 중계 이미지(relay.Dockerfile, rdap-relay.py, alert-relay.py)
infra/                     VM 안의 설치 cloud-init(HAProxy, DB 복제·백업, Prometheus·Grafana), 콘솔 배포용 userdata, 로컬 리허설
terraform/                 Solid Cloud 자원(3계층 네트워크·VM·방화벽), cloud-init 연결, OPA(Conftest) 정책 검사, 드리프트 점검, 사설 CA
scripts/                   개발·테스트 스크립트(dev.sh) 및 과제 제출 패키징(package-submission.sh)
tests/                     단위·스모크(api_smoke)·시퀀스 말뭉치(sequence_corpus)·DB 통합(db_integration, alert_delivery, oidc_flow)
```

---

## 실행 및 환경 변수
```bash
export DATABASE_URL=postgres://user:pass@localhost:5432/persona_guard
export JWT_SECRET=<32자 이상>          # HS256 공유 비밀. 사내 SSO(OIDC_ISSUER)만 쓰면 생략 가능
export BIND_ADDR=127.0.0.1:8080         # 기본 0.0.0.0:8080
export RETENTION_DAYS=90                # 원문·스냅샷 보관 일수 (기본 90)
export EVAL_WORKERS=2                   # 평가 워커 수 (기본 2, 0이면 큐 적재만 수행)
export VERDICT_QUORUM=3                 # 케이스 판정 쿼럼 (3~9 홀수, 기본 3. 3 미만·짝수는 기동 거부)
export REPORTS_PER_HOUR=30              # 한 사용자가 1시간에 접수할 수 있는 신고 수 (기본 30, 0=제한 없음, 초과 시 429)
export ALERT_WEBHOOK_URL=https://...    # Slack/Mattermost Incoming Webhook URL (선택)
export ALERT_MIN_LEVEL=HIGH             # 초기 평가 알림 최소 등급 (LOW|MEDIUM|HIGH|CRITICAL, 기본 HIGH)
export ALERT_DETAIL=reasons             # 알림 상세도 (minimal|reasons|full, 기본 reasons)
export ALERT_VERDICT=alerted            # 최종 판정 알림 대상 (alerted|all|off, 기본 alerted)
export AUTO_PROVISION_USERS=true        # 검증된 토큰으로 users 행 자동 생성 (기본 true)
export USER_SYNC_TTL_SECS=60            # 역할·활성 상태 캐시 TTL (기본 60초)
export DOMAIN_CHECKS=true               # 발신·회사·링크 도메인 RDAP 등록일 조회 (기본 true)
export RDAP_BOOTSTRAP_URL=https://data.iana.org/rdap/dns.json   # 기본값 (https만 허용)
# export RDAP_RELAY_URL=http://172.16.2.10:8081  # DMZ 중계(edge-01) 경유 시 설정
cargo run --release
```
시작 시 마이그레이션을 적용하고 `RULE_SPECS`의 기본 규칙 25개를 `detection_rules`에 시드합니다(이미 있으면 기존 설정을 보존).

---

## 인증 및 사내 SSO 연동 (JWT / OIDC)
인증 토큰은 헤더의 `alg`에 따라 두 경로로 검증하며, 그 밖의 알고리즘과 `none`은 거부합니다.
- **HS256 공유 비밀 (`JWT_SECRET`)**: `{ "sub": <uuid>, "role": "MEMBER|ANALYST|ADMIN", "exp": <unix>, "email"?: …, "name"?: … }`.
- **사내 SSO (`OIDC_ISSUER`)**: Keycloak·AD FS 등 IdP가 서명한 RS256/ES256 토큰을 공개 키(JWKS)로 검증합니다(비밀 공유 불필요).
- `JWT_SECRET`과 `OIDC_ISSUER` 중 하나는 반드시 있어야 하며, 전환 기간에는 둘 다 설정해 양쪽 토큰을 허용할 수 있습니다. 이 상태로 기동하면 경고 로그가 남습니다. 공유 비밀을 아는 사람은 SSO·MFA를 거치지 않고 관리자 토큰을 만들 수 있으므로(투표만 SSO 토큰 전용), **SSO 전환이 끝나면 `JWT_SECRET`을 비우세요.**
- **지금 운영(Solid Cloud)은 SSO 없이 `JWT_SECRET`만 씁니다.** 따라서 쿼럼 투표도 공유 비밀 토큰으로 받습니다. 이 비밀값은 Terraform state(`random_password.jwt`)와 앱 VM의 user_data에 들어 있습니다. user_data는 CloudStack API 키만 있으면 읽을 수 있으므로, **API 키나 state를 가진 사람은 분석가 여러 명의 토큰을 만들어 혼자 케이스를 판정할 수 있습니다.** API 키와 state는 판정 권한과 같은 수준으로 관리하세요.

### 사용자 자동 생성 (`AUTO_PROVISION_USERS=true`)
검증된 토큰으로 첫 요청이 오면 `sub`를 기준으로 `users` 행을 자동 생성(감사 로그 `PROVISION_USER`)하고, 이후 요청에서 역할 변경 시 즉시 동기화(`SYNC_ROLE`)합니다.
- **계정 차단**: `users.is_active=false`로 설정하면 유효한 토큰이어도 최대 `USER_SYNC_TTL_SECS`(기본 60초) 이내에 `403 FORBIDDEN`으로 차단됩니다(`users` 행을 직접 `DELETE`하지 마세요).

### OIDC 환경 변수
| 환경 변수 | 설명 |
|---|---|
| `OIDC_ISSUER` | 토큰의 `iss`와 정확히 일치해야 하는 발급자 URL (`https` 필수) |
| `OIDC_AUDIENCE` | 토큰의 `aud`에 포함되어야 하는 클라이언트 ID (**필수**) |
| `OIDC_JWKS_URL` | 공개 키 목록 주소 (비우면 `<issuer>/.well-known/openid-configuration`의 `jwks_uri` 사용) |
| `OIDC_ROLE_CLAIM` | 역할/그룹 클레임 경로 (기본 `roles`, 예: `realm_access.roles`) |
| `OIDC_ADMIN_ROLES`, `OIDC_ANALYST_ROLES` | 쉼표로 구분한 그룹 이름. 일치하면 `ADMIN`/`ANALYST`(`ADMIN` 우선), 그 외는 `MEMBER` |
| `OIDC_LEEWAY_SECS` | `exp`/`nbf` 시계 오차 허용 초 (기본 60, 최대 300) |
| `OIDC_CA_FILE` | 사내 사설 CA 인증서 PEM 파일 경로 (공인 CA면 불필요) |

---

## API 요약 (`/api/v1`)
| Method | Path | 권한 | 설명 |
|---|---|---|---|
| POST | `/reports` | MEMBER+ | 신고 접수 (`?wait_ms=N`, 최대 10000ms 대기 가능. 기본은 비동기 `PENDING`. 동시에 대기하는 요청이 16개를 넘으면 기다리지 않고 바로 `PENDING`. 사용자별 시간당 `REPORTS_PER_HOUR`건 초과 시 `429 TOO_MANY_REQUESTS`). 대화 원문을 `messages`(`[{"direction":"INBOUND"|"OUTBOUND","body":…,"sent_at"?:…}]`, 최대 200개)로 함께 보내면 첫 평가부터 대화 순서 규칙에 반영. 요청 본문은 2MB까지(다른 API는 512KB) |
| GET | `/reports`, `/reports/:id` | 본인 / ANALYST+ | 신고 상세, 첨부된 대화 원문(`messages`, 순서대로) 및 최신 평가·신호 조회 (비소유 일반 사용자는 404) |
| POST | `/reports/:id/messages` | 신고 소유자만 | 대화 원문 메시지 추가 (신고와 동일한 보관기간 적용) |
| POST | `/reports/:id/reassess` | ANALYST+ | 최신 메시지·규칙·IOC 기준으로 재평가 수행 |
| POST | `/assessments/preview` | ANALYST+ | 저장 없이 규칙 엔진 드라이런 평가 |
| GET | `/cases`, `/cases/:id` | ANALYST+ | 케이스 목록(심각도순, 투표 현황 `votes` 포함) 및 타임라인 조회 |
| PATCH | `/cases/:id` | ANALYST+ | 상태(`NEW`/`IN_REVIEW`)·담당자 변경 (**닫힌 케이스 재오픈은 사유와 함께 `ANALYST`만**, 관리자는 불가) |
| POST | `/cases/:id/comments` | ANALYST+ | 케이스 코멘트 작성 |
| POST | `/cases/:id/verdict` | ANALYST만 | 판정 투표 (`TRUE_POSITIVE`/`FALSE_POSITIVE`/`UNDETERMINED` + `signal_feedback`). 같은 판정이 과반에 이르면 케이스 종료. 투표는 1인 1회이며 재투표·닫힌 케이스·지난 라운드(`round` 불일치)는 `409 CONFLICT` |
| POST | `/cases/review-sample` | ANALYST+ | 미탐률 추정용 `LOW`/`MEDIUM` 무작위 검토 표본 추출 |
| GET, PUT | `/rules`, `/rules/:code` | ANALYST+ / ADMIN | 탐지 규칙 조회 및 가중치·활성 여부·파라미터 수정(버전 증가) |
| POST | `/rules/simulate` | ANALYST+ | 규칙 변경안을 과거 신고에 가상 적용해 등급 전이 및 정밀도·재현율 비교 |
| GET, POST | `/iocs`, `/iocs/import` | ANALYST+ / ADMIN | 위협 지표(IOC) 단건 등록·조회 및 일괄 등록(최대 1000건) |
| GET | `/clusters`, `/clusters/:id` | ANALYST+ | 동일 이미지·유사 메시지·동일 회사 주장 계정 군집 조회 |
| GET | `/stats/queue`, `/stats/summary`, `/stats/top-signals`, `/stats/labels` | ANALYST+ | 큐·도메인 조회 상태, 요약 통계, 상위 발동 신호 및 정오 피드백, 라벨(재오픈 비율·분석가 일치도·과반 없음 비율 포함) 수집 진행률 |
| GET | `/labels/export` | ADMIN | 개인정보를 제외한 학습·분석용 라벨 데이터셋 내보내기 |
| GET, POST | `/jobs`, `/jobs/:id/retry` | ANALYST+ / ADMIN | 평가 작업 목록 조회 및 실패 작업 재시도 |
| GET, POST | `/alerts`, `/alerts/:id/retry` | ADMIN | 웹훅 알림 전달 내역(`ASSESSMENT`/`VERDICT`) 조회 및 재전송 |
| GET | `/audit-logs` | ADMIN | 감사 로그 조회 |
| GET | `/analyst` | 없음 | 분석가 정적 웹 콘솔 (데이터는 Bearer 토큰으로 API 호출 시에만 로드) |
| GET | `/report` | 없음 | 구성원용 신고 양식 (신고자 토큰으로 `POST /reports`를 호출. 내 신고의 처리 상태만 보여 주고 점수·근거는 보여 주지 않음) |

---

## 신고 양식 (`/report`)
구성원이 의심 접촉을 직접 신고하는 화면입니다. 분석가 화면과 같은 방식(외부 의존성 없는 정적 페이지, `textContent` 전용 렌더링, 엄격한 CSP, 토큰은 탭 메모리에만)으로 앱이 직접 제공합니다.
- **입력:** 상대 계정·플랫폼·프로필 주소, 요청 유형(체크), 파일 수신 여부, 대화를 옮겨 간 곳, 처음 연락 받은 날, 받은 메시지, 링크, 상대가 밝힌 회사·직함·이메일·회사 도메인, 상황 설명(필수), 이미 한 조치.
- **받은 메시지:** 받은 순서대로 한 줄에 하나씩 붙여 넣습니다. `나:`로 시작하는 줄은 내가 보낸 메시지(`OUTBOUND`)로 저장합니다. 메시지는 신고와 같은 요청(`messages`)으로 함께 저장되므로, 분석가가 재평가하지 않아도 첫 평가부터 "친밀감 형성 → 채널 이동 → 파일/링크 요청" 같은 순서 규칙이 대화를 봅니다.
- **결과 화면:** 접수 번호와 행동 안내(링크·파일을 열지 말 것)만 보여 주고, 위험 점수와 탐지 근거는 보여 주지 않습니다. 판단은 분석가 쿼럼이 하고, 높은 등급은 알림 채널로 바로 전달됩니다. `내 신고`에는 처리 상태(접수됨·검토 중·검토 완료)만 나옵니다.
- **로그인:** 시연·로컬 검증에서는 발급한 신고자 토큰(infra/manual/mint-tokens.ps1)을 입력합니다. 운영에서는 회사 SSO(OIDC)로 받은 토큰을 쓰는 것을 전제로 하며, 이 화면 자체에 SSO 로그인 흐름은 아직 없습니다.

## 분석가 웹 콘솔 (`/analyst`) 및 쿼럼 투표 (`VERDICT_QUORUM`)

### 1. 실시간 분석가 화면 (`/analyst`)
브라우저에서 `http://<서버>/analyst`를 열고 분석가 Bearer 토큰을 연결하면 사용할 수 있습니다.
- **실시간 자동 새로고침 (3초 주기 + 탭 활성화 즉시 갱신)**: 새로고침 버튼을 누르지 않아도 3초마다 백그라운드에서 대기/완료 케이스 목록과 카운트, 각 케이스의 투표 현황(`현재 1/3`)을 자동 갱신합니다. 새 신고가 유입되면 상단 토스트 알림(`새 신고 N건이 접수되었습니다`)으로 즉시 알려줍니다.
- **받은 대화**: 신고자가 첨부한 대화를 케이스 상세에 순서대로 보여 줍니다(상대는 왼쪽, 신고자는 오른쪽). 링크는 누를 수 없는 글자로만 표시하고, 보관기간이 지나 원문이 파기되면 그렇다고 알려 줍니다.
- **안전한 렌더링**: 신고 요약·핸들·메시지 등 공격자가 입력할 수 있는 모든 텍스트는 `textContent`로만 렌더링하며, 인라인 스크립트와 외부 통신을 차단한 CSP를 적용합니다. 토큰은 탭 메모리에만 유지됩니다.

### 2. 다수결 쿼럼 투표 및 확정 규칙 (`src/quorum.rs`)
한 사람의 실수로 판정이 확정되는 것을 막기 위해 케이스는 `VERDICT_QUORUM`(3~9 홀수, 기본 `3`)명의 분석가 쿼럼에서 **과반이 같은 판정**을 내야 확정됩니다. 3 미만이나 짝수를 지정하면 서버가 기동하지 않으므로, 분석가 한 명의 판정만으로는 어떤 케이스도 닫히지 않습니다.
- **투표 저장**: 분석가별 투표는 `case_votes` 테이블에 `(case_id, round, analyst_id)` 단위로 저장됩니다. 케이스가 열려 있는 동안 같은 분석가가 다시 투표하면 본인의 투표가 갱신됩니다.
- **과반 확정 (`MAJORITY`)**: 같은 판정이 과반(`quorum ÷ 2 + 1`, 예: 3명 중 2명)에 이르는 즉시 케이스가 `CLOSED`로 닫히고 그 판정으로 확정됩니다. 2명이 일치하면 3번째 분석가를 기다리지 않습니다.
- **한 사람 = 한 표**: 투표는 사용자 ID당 1표인데, 그 ID가 실제 한 사람을 뜻하도록 두 가지를 더 막습니다. ① 회사 SSO(`OIDC_ISSUER`)가 설정된 서버에서는 **SSO 토큰만 투표**할 수 있습니다. 공유 시크릿(`JWT_SECRET`, HS256) 토큰은 시크릿을 아는 사람이 임의의 사용자 ID로 만들 수 있어 한 사람이 여러 분석가로 투표할 수 있기 때문에, 역할이 ADMIN이어도 투표는 `403`입니다(조회 등 다른 API는 그대로). SSO가 없는 로컬·실습 구성에서는 공유 시크릿 토큰으로 투표합니다. ② **신고를 올린 본인은 그 케이스에 투표할 수 없습니다**(`403`). 거부된 투표는 기록되지 않습니다.
- **1인 1표, 변경 불가**: 한 라운드에서 분석가는 한 번만 투표할 수 있습니다. 이미 투표한 분석가가 다시 보내면(같은 판정이든 다른 판정이든) `409 CONFLICT`입니다. 화면은 저장 전에 한 번 더 확인합니다. 투표가 시작된 케이스의 신고는 닫힐 때까지 재평가(`POST /reports/:id/reassess`)도 `409`로 막아, 한 라운드의 분석가들이 같은 평가를 보고 판정하게 합니다.
- **비공개 투표**: 케이스가 열려 있는 동안에는 투표 수(`cast`)와 본인의 판정만 보입니다. 득표 현황(`votes.tally`)은 `null`이고 타임라인의 `VOTE` 이벤트에도 판정 내용이 없어, 뒤에 투표하는 분석가가 앞선 판정을 따라갈 수 없습니다. 확정 후에 득표 현황이 공개됩니다.
- **3방향 불일치 처리 (`NO_MAJORITY`)**: 쿼럼 인원이 **모두 투표했는데도** 세 판정(`정탐` 1 · `오탐` 1 · `판단 불가` 1)이 갈려 과반이 없으면 자동으로 **`UNDETERMINED` (`판단 불가`, `verdict_basis = 'NO_MAJORITY'`)** 로 확정됩니다.
- **신호별 피드백 병합**: 개별 신호에 대한 `CORRECT`/`WRONG` 피드백도 확정 시점에 규칙별 다수결로 합산하여 저장합니다(동률은 제외).
- **닫힌 케이스 잠금과 사유가 있는 분석가 재오픈**: 이미 `CLOSED`된 케이스에 추가 투표를 보내면 `409 CONFLICT`로 거부됩니다. 재검토가 필요하면 **분석가(`ANALYST`)** 가 **재검토 사유(5~1000자, 필수)** 를 적어 화면의 **재검토를 위해 다시 열기** 버튼(또는 `PATCH /api/v1/cases/:id` `{"status":"IN_REVIEW","reason":"..."}`)을 호출합니다. 사유가 없으면 `400`입니다. 다시 열면 `review_round`가 1 증가하며 `0/quorum`부터 새 투표 라운드가 시작되고, 사유는 타임라인(`REOPEN` 이벤트)·감사 로그·`case_rounds`(라운드별 판정·재오픈 기록, 마이그레이션 0013)에 남습니다. 이전 라운드 투표는 감사 이력으로 보존됩니다. 화면이 보낸 `round`가 현재 라운드와 다르면(다시 열리기 전 화면에서 보낸 투표) `409 CONFLICT`로 거부합니다.
- **확정 후 판정 비교**: 닫힌 케이스의 `GET /cases/:id`는 `votes.ballots`로 분석가별 판정·메모·신호 판단을 나란히 보여 줍니다(열려 있는 동안에는 `null`). 판정이 갈린 케이스에서 근거가 어디서 달랐는지 비교하는 용도입니다.

---

### 3. 쿼럼 측정값과 활용 (`GET /stats/labels`, `GET /labels/export`)
쿼럼 판정은 "누가 맞았나"가 아니라 **라벨을 얼마나 믿을 수 있나**를 알려 줍니다. `/stats/labels`의 `quorum`·`signal_agreement`가 이를 집계합니다(마이그레이션 0013 이후 닫힌 라운드 기준, 표본이 없으면 비율은 `null`).

| 값 | 의미 | 이렇게 씁니다 |
|---|---|---|
| `quorum.reopen.reopen_rate` | 닫힌 케이스 중 한 번이라도 다시 열린 비율 | 높으면 첫 판정이 성급합니다. 확인 절차(가이드)나 쿼럼 크기를 점검 |
| `quorum.reopen.verdict_change_rate` | 재검토가 끝난 라운드 중 판정이 바뀐 비율 | 재검토가 실제로 오류를 잡는지. 바뀐 케이스는 규칙이 헷갈리게 만든 사례이므로 말뭉치 테스트에 추가할 후보 |
| `quorum.no_majority.rate` | 투표로 닫힌 라운드 중 과반 없이 끝난 비율 | 분석가들도 갈리는 유형. 이 라벨(`UNDETERMINED`)은 "모른다"가 아니라 "의견 불일치"이므로 튜닝·학습에서 제외 |
| `quorum.agreement.unanimous_rate`, `mean_pairwise_agreement` | 만장일치 라운드 비율, 라운드별 분석가 쌍의 평균 일치도(3:0=1, 2:1=1/3, 1:1:1=0) | 라벨 품질의 상한. 낮으면 가중치보다 판정 기준(가이드)을 먼저 맞춰야 함 |
| `signal_agreement[].contested_rate` | 같은 라운드에서 같은 신호를 두 명 이상 판단했을 때 `맞음`/`틀림`이 갈린 비율(규칙별) | 갈리는 규칙은 의미가 모호한 규칙입니다. 설명문·가이드 표를 고치거나 규칙을 나눌 후보 |

`GET /labels/export`의 각 행에는 `label_confidence`가 붙습니다: `UNANIMOUS`(전원 일치) · `MAJORITY`(반대표가 있었음) · `NO_MAJORITY`(과반 없음) · `SINGLE`(1표 또는 쿼럼 도입 전 라벨), 그리고 `votes`/`votes_agreeing`, `re_reviewed`. 가중치 검토(`POST /rules/simulate`)와 이후의 학습 모델 검토는 `UNANIMOUS`를 기준 데이터로, `MAJORITY`를 낮은 가중으로 쓰고 `NO_MAJORITY`는 빼는 것을 권합니다. 가중치 조정은 `/stats/labels`의 `progress.ready_for_weight_tuning`(결정 라벨 100건)이 참이 된 뒤에 하세요. 그 전의 조정은 몇 건의 사례에 규칙을 맞추는 일이 됩니다.

---

## 알림 (`ALERT_WEBHOOK_URL`)

### 1. 초기 자동 평가 알림 (`kind = 'ASSESSMENT'`)
신고의 초기 평가(또는 재평가로 처음 기준 도달 시)가 `ALERT_MIN_LEVEL`(기본 `HIGH`) 이상이면 Slack/Mattermost 호환 JSON을 아웃박스(`alert_deliveries`)에 적재해 전송합니다.

| `ALERT_DETAIL` | 포함 내용 |
|---|---|
| `minimal` | 케이스·신고 ID, 위험 등급, 점수, 발동 규칙 코드 목록 |
| `reasons` (기본) | `minimal` + **자동 판별 소견**("분석가 최종 판정 대기"), **의심 공격 유형 요약**, 가중치 상위 5개 신호의 **고정 한국어 설명문**(`notify::rule_label`), 화상통화 관련 신호 시 **확인 절차(`checks`)** |
| `full` | `reasons` + 신호별 상세 설명문(계정 핸들·도메인 등 신고 원문 인용 포함 — 사내 전용 수신기에만 권장) |

### 2. 최종 판정 알림 (`kind = 'VERDICT'`)
투표 중에는 알림을 보내지 않으며, **과반이 모여(또는 전원 투표 후 과반 없음으로) 케이스가 확정되는 순간 딱 1건**의 최종 판정 알림(🔴 실제 공격 / 🟢 정상 접촉·오탐 / ⚪ 판단 불가)을 전송합니다.
- 알림에는 **득표 수**(`분석가 투표 2명: 정탐 2 · 오탐 0 · 판단 불가 0`, JSON `votes`)와 확정 근거(`verdict_basis`: `MAJORITY`/`NO_MAJORITY`)가 들어갑니다. 누가 어떻게 투표했는지는 넣지 않습니다.
- 분석가가 사유를 남기고 다시 열어 **재검토한 판정**은 제목이 `재검토(2차) 최종 판정`으로 바뀌고, `이전 판정 오탐 → 이번 판정 정탐 (변경)`처럼 이전 판정과의 차이를 함께 알립니다(JSON `round`, `previous_verdict`). 수신 측은 같은 케이스의 이전 알림을 이 알림으로 대체해 읽으면 됩니다.
- `ALERT_VERDICT=alerted`(기본): 초기 평가 알림이 나갔던 케이스만 최종 판정 알림 전송 (`all`: 모든 케이스, `off`: 비활성화).
- 최소 한 번(at-least-once) 전달을 보장하며, 동일한 `Idempotency-Key` 헤더와 `delivery_id`로 중복을 방지합니다.

---

## 탐지 규칙 (25개) 핵심 요약

상세한 규칙별 가중치와 분석가 확인 기준은 [분석가 확인 절차 (`docs/analyst-guide.md`)](docs/analyst-guide.md)를 참고하세요.

1. **계정 메타데이터 (`META_*`)**
   - `META_NEW_ACCOUNT`, `META_CLAIM_MISMATCH`(신생 계정의 임원·고위직 주장), `META_LOW_ACTIVITY_HIGH_CLAIM`, `META_FOLLOW_IMBALANCE`(팔로잉 편중). 계정 나이는 평가 시점이 아닌 **최초 접촉 시점(`first_contact_at`)** 기준으로 계산합니다.
2. **발신자 신원 및 도메인 사칭 (`META_SENDER_*`, `NET_BRAND_LOOKALIKE`, `NET_MEETING_LOOKALIKE`)**
   - `META_SENDER_DOMAIN_LOOKALIKE`(주장 회사 도메인을 흉내 낸 발신 메일), `META_SENDER_DOMAIN_MISMATCH`(무료 메일·무관 도메인).
   - `NET_BRAND_LOOKALIKE`: 보호 대상 사내 도메인(`protected_domains`) 모방 탐지.
   - `NET_MEETING_LOOKALIKE`: 별도 설정 없이 Zoom·Teams·Meet·Webex·Calendly 등 화상회의 플랫폼 위장 도메인 즉시 탐지.
3. **도메인 등록 기관(RDAP) 사실 확인 (`NET_DOMAIN_*`)**
   - `NET_DOMAIN_UNREGISTERED`(미등록 도메인), `NET_DOMAIN_NEW`(최초 접촉 180일 이내 등록된 발신·회사 도메인), `NET_LINK_DOMAIN_NEW`(최초 접촉 30일 이내 등록된 신규 링크 도메인).
   - SSRF 방지를 위해 공인 IP만 허용하며, 결과는 `domain_checks` 테이블에 캐시합니다.
4. **화상 통화 및 행동 요구 (`REQ_*`)**
   - `REQ_FILE_INSTALL`(파일 설치·실행 요구), `REQ_CODING_TEST_EXTERNAL`(외부 저장소 실행 과제), `REQ_CHANNEL_MOVE`(비공식 메신저 이동), `REQ_VIDEO_AVOID`(영상 통화 회피).
   - 딥페이크·실시간 통화 유도 대응: `REQ_REMOTE_CONTROL`(AnyDesk 등 원격 제어 요구), `REQ_ACTION_DURING_CALL`(화상통화 중 설치·원격 제어·링크 요구), `REQ_UNSCHEDULED_CALL`(예고 없는 급한 통화 요구).
5. **대화 흐름 시퀀스 및 캠페인 재사용 (`SEQ_*`, `IMG_HASH_REUSE`, `TEXT_TEMPLATE_REUSE`, `IOC_*`)**
   - `SEQ_GROOMING_TO_PAYLOAD`: 친밀감 형성 → 외부 채널 이동 → 악성 코드 실행/설치(`git clone`, `npm install`, VS Code `Workspace Trust` 등)로 이어지는 대화 체인 탐지.
   - `SEQ_DIRECT_PAYLOAD`: 채널 이동 없이 LinkedIn 등 채용 맥락 안에서 곧바로 과제 실행·설치를 유도하는 수법 탐지.
   - `IMG_HASH_REUSE` · `TEXT_TEMPLATE_REUSE`: 다른 신고 계정과 동일한 프로필 사진 해시 또는 유사한 섭외 메시지 템플릿(64비트 SimHash) 재사용 탐지 및 군집화(`/clusters`).
   - `IOC_DOMAIN_MATCH` · `IOC_HANDLE_MATCH`(일치 시 즉시 `CRITICAL` 100점) 및 `IOC_DOMAIN_LOOKALIKE`.

---

## 클라우드 배포 및 인프라 검증 (Solid Cloud / Terraform)

### 1. 클라우드 배포 및 정책 점검 (`infra/`, `terraform/`)
- **전체 서비스 배포 (`infra/`)**: 3계층 격리 네트워크(`pg-dmz` · `pg-app` · `pg-db`), 인스턴스 6대(`edge-01`, `app-01/02`, `db-01/02`, `ops-01`), HAProxy 헬스체크, PostgreSQL 스트리밍 복제, Prometheus·Grafana·Alertmanager 운영 경보까지 `cloud-init`으로 구성합니다. 상세 절차는 [`infra/README.md`](infra/README.md) 및 가용성 측정·장애 대응 문서 [`docs/availability.md`](docs/availability.md)를 참고하세요.
- **모듈형 골격·OPA 보안 정책·드리프트 점검 (`terraform/`)**: `tflint`, `conftest`(`policy/terraform.rego`), `egress_drift.py`, 사설 CA(`tls.tf`) 점검 절차를 제공합니다. 상세 내용은 [`terraform/README.md`](terraform/README.md) 및 [`docs/submission-checklist.md`](docs/submission-checklist.md)를 참고하세요.
```bash
# 정적 분석 및 OPA 정책 단위 테스트
cd terraform && ./scripts/check.sh --static

# 과제 제출용 zip 패키징 (시크릿·tfstate 혼입 자동 차단)
./scripts/package-submission.sh
```
### 2. 단위·통합 테스트 실행
로컬에 Rust 툴체인이 없거나 Windows 환경이어도 Docker를 통해 CI와 동일한 검사를 실행할 수 있습니다.
```bash
./scripts/dev.sh check     # cargo fmt --check + clippy + 단위/스모크 테스트 + PostgreSQL 통합 테스트
./scripts/dev.sh fmt-fix   # 코드 포맷 자동 정리
```
직접 `cargo`로 실행할 경우:
```bash
cargo test                 # 단위 테스트 + HTTP 스모크 + 말뭉치·무작위 생성 테스트 (DB·네트워크 불필요)
DATABASE_URL=postgres://user:pass@localhost:5432/postgres cargo test --features db-tests
PG_TEST_SEED=12345 cargo test   # 무작위 테스트를 같은 입력으로 재현 (실패 메시지에 시드가 출력됨)
                           # PostgreSQL 통합 테스트 (db_integration 19개 + alert_delivery 17개 + oidc_flow 8개)
```
