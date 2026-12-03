# persona-guard 인프라 (Terraform / Solid Cloud)

Solid Cloud(Apache CloudStack)에 만든 3계층 구성을 코드로 옮긴 것이다. VM 안의 설치(앱, DB 복제, HAProxy, 모니터링, 백업)는 `bootstrap.tf`가 콘솔 경로(`infra/manual`)와 같은
`infra/modules/bootstrap` cloud-init으로 넣는다. edge 인증서는 `tls.tf`의 사설 CA로 발급해 `scripts/deploy-edge-cert.sh`로 배치한다.

## 구성
```
공인 IP(dmz source NAT) ──443/22──▶ edge-01 ─┐
                                    pg-dmz 172.16.1.0/24
edge-01 ──(eth1)── pg-app 172.16.2.0/24 ── app-01, app-02, ops-01
app-01/02, ops-01 ──(eth1)── pg-db 172.16.3.0/24 ── db-01, db-02
```
격리 네트워크끼리는 라우팅되지 않아서, DB에는 app-01/02와 ops-01의 두 번째 NIC로만 닿는다.

| 모듈 | 하는 일 |
|---|---|
| `modules/network` | 격리 네트워크 3개, 네트워크별 egress 허용 목록(기본 정책은 콘솔에서 Deny) |
| `modules/vm` | 인스턴스 1대 + 추가 NIC. 루트에서 `for_each`로 6번 호출 |
| `modules/ingress` | dmz 공인 IP의 방화벽과 edge-01 포트 포워딩 |

## 인증 (파일에 쓰지 않는다)
콘솔의 프로필 메뉴에서 API 키를 생성한 뒤, **본인 셸에서** 환경변수로만 설정한다.
```bash
export CLOUDSTACK_API_URL="https://dku.kloud.zone/client/api"   # 콘솔 주소 기준 추정값. 다르면 콘솔의 API 주소로 바꾼다.
export CLOUDSTACK_API_KEY="..."
export CLOUDSTACK_SECRET_KEY="..."
```
`terraform.tfvars`, `*.tfstate*`, `.terraform/`은 `.gitignore`에 들어 있다. tfstate에는 시크릿이 평문으로 남을 수 있으니 제출 zip에서도 반드시 뺀다.

## 사용 순서
`.env.cloudstack`(git 제외)에 API 키를 넣은 뒤:
```bash
cd terraform
terraform init
set -a; . ./.env.cloudstack; set +a
terraform plan       # 평소에는 No changes
```
- apply한 뒤에는 `PG_STATE_PASSPHRASE=... scripts/backup-state.sh <USB 폴더> 10.0.13.62`로 state와 비밀값의 암호화 사본을 남긴다(암호는 이 PC가 아닌 곳에 보관).
- VM의 user_data는 `ignore_changes`라 tfvars·템플릿 변경이 운영 VM에 자동 반영되지 않는다. `scripts/check.sh`의 "user_data 드리프트" 단계가 코드와 다른 스크립트로 떠 있는 VM을 알려 준다.


## 이관 결과 (2026-11-24)
콘솔에서 만든 리소스를 모두 Terraform 상태로 옮겼다. 이관에 쓴 `imports.tf`·`import.sh`와 `adopt_existing`·`manage_extra_nics`·`legacy_egress` 변수는 2026-12-03 재구축 뒤 삭제했다(아래는 기록).

| 리소스 | 방법 | 결과 |
|---|---|---|
| 네트워크 3개, VM 6대, 포트 포워딩 | `imports.tf`의 import 블록 | 그대로 상태에 기록 |
| 공인 IP 방화벽 (22, 443) | 무중단 교체 | `/17` 두 개로 새 규칙 생성 → `managed = true`가 기존 `/16` 규칙 삭제 |
| egress 규칙 3세트 (80, 443/TCP, 123/UDP) | 무중단 교체 | `/25` 두 개로 새 규칙 생성 → 기존 `/24` 규칙은 API로 삭제 |
| 추가 NIC 4개 | 관리 제외 (`manage_extra_nics=false`) | 프로바이더가 import 미지원. 새로 구축할 때만 true |

> 2026-12-03 재구축 이후로는 추가 NIC도 Terraform이 만들고 관리한다(아래 "재구축 기록"). VM·NIC·디스크를 지우거나 교체하는 plan은 정책 검사(`check.sh`)에서 deny된다.

### 무중단 교체를 한 이유와 방식
- 방화벽·egress 규칙은 프로바이더가 import를 지원하지 않는다.
- CloudStack은 **완전히 같은 규칙의 중복 생성을 거부**한다(`The range specified ... conflicts with rule`). 그래서 같은 규칙을 먼저 만들 수 없다.
- 대신 **같은 범위를 다른 표현**(출발지 CIDR을 절반씩 둘로)으로 적으면 생성이 허용된다. 새 규칙을 먼저 만들고 기존 규칙을 지워서, 허용 규칙이 비는 순간 없이 이관했다. 허용 범위는 이관 전과 같다.

### 프로바이더 버그 (v0.7.0)
`cloudstack_egress_firewall`은 `managed = true`이고 코드 밖 규칙이 있으면 플러그인이 비정상 종료된다
(코드 밖 규칙을 담는 dummy rule에 `cidr_list`를 집합 대신 문자열로 넣음). 그래서 egress만 `managed = false`다.
이 때문에 **콘솔에서 egress 규칙을 추가하면 plan에 드리프트로 나오지 않는다.** 정기 점검(정적 분석 단계에서 추가 예정)으로 보완한다.
`cloudstack_firewall`(공인 IP)은 같은 부분이 올바르게 구현되어 있어 `managed = true`로 드리프트를 감지한다.

### 상태 파일
`terraform.tfstate`와 백업, `.env.cloudstack`은 로컬에만 있고 `.gitignore`로 제외된다. 지우면 다시 import해야 하므로 보관한다. 제출 zip은 `scripts/package-submission.sh`로 만든다(`docs/submission-checklist.md`).
- 상태 파일에는 사설 CA 키와 DB·JWT·Grafana 비밀번호가 평문으로 있다. OneDrive 같은 동기화 폴더 밖에 두고, git 제외 파일 `backend_override.tf`의 `backend "local" { path = "..." }`로 위치를 지정한다.
- **상태 파일은 한 곳에만 둔다.** 저장소 사본이 여럿이면 apply는 상태 파일이 있는 사본에서만 한다. 상태 파일이 없는 사본에서 plan을 돌리면 전부 "생성"으로 나오는데, 이는 리소스가 관리되지 않는다는 뜻이 아니다(2026-12-02 사고의 원인).

## 보안 강화 (2026-11-24)
| 항목 | 전 | 후 |
|---|---|---|
| egress 포트 | 전 계층 80·443/TCP, 123/UDP | dmz·app: 443/TCP, 123/UDP. db: 123/UDP만. **80(평문 HTTP)은 전 계층 금지** |
| egress 출발지 | 계층 대역 전체(/24) | 기본 NIC가 그 계층에 있는 VM 주소(/32)만 (`local.egress_hosts`) |
| TLS | edge의 자체 서명 인증서(2029년 만료) | Terraform 사설 CA + edge 서버 인증서(90일, 만료 30일 전 plan에 재발급) |

- egress 교체도 무중단: 새 규칙(/32)을 먼저 만들고(`legacy_egress=true`), 이전 규칙을 지움(`false`).
- 80을 닫았으므로 apt는 같은 미러를 HTTPS로 쓴다. 운영 중인 VM 6대는 2026-12-01에 `/etc/apt/sources.list.d/ubuntu.sources`를 `https://`로 바꿨고(원본은 `.http.bak`), cloud-init(`base.sh.tftpl`)도 같은 변경을 한다.
- db는 외부 통신이 없다. OS 업데이트(그리고 처음 구축) 때만 `-var db_egress_https=true`로 443을 열고, 끝나면 그 변수 없이 apply해 닫는다. 열려 있는 동안 정책 검사의 db TCP egress deny가 실패하는 것은 의도된 것이다.
- 인증서 파일은 `terraform/tls/`에 생긴다(git·제출 제외). `scripts/deploy-edge-cert.sh`가 키·인증서 짝과 CA 서명을 확인한 뒤 edge-01 HAProxy에 넣고 무중단 reload, 443에서 새 인증서가 보이는지까지 확인한다(2026-12-01 적용, 이전 자체 서명 인증서는 edge의 `/etc/haproxy/pg.pem.selfsigned.bak`). 재발급(만료 30일 전 plan에 나타남) 뒤에도 apply 후 같은 스크립트를 실행한다. 잊지 않도록 edge가 만료 시각을 지표로 내보내고, 만료 21일 전부터 `TlsCertExpiringSoon` 경보가 운영 채널에 온다.
- 브라우저 경고를 없애려면 `persona-guard-ca.crt`를 사용자 PC의 신뢰할 수 있는 루트 인증 기관에 등록한다(Windows: `certutil -user -addstore Root persona-guard-ca.crt`). 사용자별로 한 번.
- 개인키는 tfstate에도 평문으로 남는다. tfstate를 제출·공유하지 않는 이유 중 하나다.

## SSH 접속 (평소 닫힘, 필요할 때만 열기)
공인 IP의 22는 기본으로 닫혀 있다(`expose_ssh = false`). VM 작업이 필요할 때만 열고, 끝나면 닫는다.
```bash
set -a; . ./.env.cloudstack; set +a
terraform apply -var expose_ssh=true     # 22 열기 (edge-01로 포워딩)
# ... 작업 ...
terraform apply                         # 다시 닫기
```
- 출발지는 `ssh_allowed_cidrs`(기본: 캠퍼스 대역 10.0.0.0/16). 접속 대역이 바뀌어도 이 방식은 영향이 없다.
- **여는 권한은 API 키를 가진 사람에게만 있다.** 저장소를 받은 다른 사람은 키와 상태 파일이 없어 이 인프라에 apply할 수 없고, 22가 열려 있어도 VM 로그인 수단이 따로 필요하다.
- 443 포트 포워딩은 22를 여닫는 동안 그대로 유지된다(`vm_guest_ip = ""` 명시로 불필요한 재생성 방지).

## 다른 계정에서 처음부터 재현하기
같은 코드로 새 계정(Solid Cloud)에 전체 구성을 만든다.
```bash
cd terraform
cp terraform.tfvars.example terraform.tfvars   # 필요하면 값 수정 (커밋 금지)
# 본인 계정의 API 키로 .env.cloudstack 작성 (Accounts → Users → 본인 → Generate New API/Secret Keys)
set -a; . ./.env.cloudstack; set +a
terraform init
# terraform.tfvars에 image_tag(main 커밋 SHA)와 ssh_public_key를 넣어야 VM 안까지 설치된다
terraform plan  -var db_egress_https=true   # db가 apt·이미지를 받을 동안만 443을 연다
terraform apply -var db_egress_https=true -var expose_ssh=true
# 5~10분 뒤 VM마다 /var/log/pg-bootstrap.log 마지막 줄이 "... bootstrap done"
scripts/deploy-edge-cert.sh                 # edge의 임시 자체 서명 인증서를 사설 CA 인증서로 교체
terraform apply                             # db 443과 공인 22를 다시 닫는다
scripts/check.sh      # 정적 분석, 정책, 드리프트 점검
```
- 원래 계정에서 상태 파일 없이 `plan`을 돌려 26개 생성, 오류 없음을 확인했다(2026-11-24).
- `image_tag`를 비우면 예전처럼 OS만 설치된 VM이 만들어진다.
- 새 계정에서 만든 비밀값(DB·JWT·Grafana)은 `bootstrap.tf`의 `random_password`이며, 원래 계정에서 운영 중인 VM의 비밀값(콘솔 경로 `infra/manual` 상태 파일)과는 다르다. 원래 계정의 기존 VM에는 user_data가 적용되지 않으므로(`ignore_changes`) 서로 섞이지 않는다.
- 이 절차는 2026-12-03 원래 계정에서 실제로 처음부터 끝까지 거쳤다(아래 "재구축 기록").

## 재구축 기록 (2026-12-03)
- **경위:** 2026-12-02, 상태 파일이 없는 오래된 사본에서 plan을 보고 운영 VM을 관리되지 않는 잔여물로 잘못 판단해 삭제했다. 오래된 사본의 설정으로 다시 만들었으나 이 저장소의 보안 강화가 빠져 있었다. 삭제된 VM의 DB 데이터와 VM 안의 백업(`/srv/pgbackup`)은 복구하지 못했다.
- **복구:** 오래된 배포를 지우고, 이 저장소의 상태 파일(삭제된 리소스는 `state rm`)로 apply했다. 사설 CA와 비밀값은 상태 파일에서 그대로 이어져, 사용자 PC에 등록한 CA 인증서와 비밀번호가 바뀌지 않았다. 새 공인 IP는 **10.0.1.74**다. 최종 plan은 No changes, `scripts/check.sh` 정책 deny 0건.
- **VM에 직접 반영한 것 (이미지 재빌드 전까지):**
  - 이 저장소의 publish 워크플로는 GHCR `write_package` 권한 오류로 실패해 왔다. 그래서 이미지는 persona-guard의 `973728d`(2026-11-20)를 쓴다. 이 relay 이미지에는 `/relay/onprem-rdap-relay.py`만 있다.
  - edge-01의 `rdap-relay`는 `python -u /relay/onprem-rdap-relay.py`로 실행했다(로직 동일, 문자열만 다름).
  - `alert-relay`(8082)·`ops-alert-relay`(8083)는 같은 이미지에 `deploy/alert-relay.py`를 `/opt/persona-guard/relay/`에서 읽기 전용으로 마운트해 실행했다.
  - Slack 알림(`slack_webhook_url`, `ops_slack_webhook_url`)은 실행 중인 VM에 cloud-init과 같은 내용을 직접 넣었다(`user_data`는 `ignore_changes`): app `ALERT_WEBHOOK_URL`, ops-01 경보 규칙과 Alertmanager.
  - edge-01을 다시 만들기 전에 publish 권한을 고쳐 새 `image_tag`로 바꿔야 한다. 그러지 않으면 RDAP 조회와 Slack 알림이 끊긴다.
- **장애 전환 훈련:** `docs/availability.md` 4.3대로 db-01 → db-02 승격, 데이터 손실 없음. 현재 **db-02가 primary**이고 `db_primary = "db-02"`다(`terraform.tfvars`).

## 점검 (정적 분석 · 보안 정책 · 드리프트)
```bash
scripts/check.sh           # 전체: fmt, validate, tflint, 정책 단위 테스트, plan 정책 검사, egress 드리프트, No changes 확인
scripts/check.sh --static  # 인증 없이 가능한 것만 (GitHub Actions의 Terraform 워크플로와 같음)
```
| 도구 | 검사 내용 |
|---|---|
| `terraform fmt` / `validate` | 형식, 문법, 참조 |
| `tflint` (`.tflint.hcl`, terraform 규칙 전체) | 버전 제약, 미사용 선언, 명명·문서화 |
| `conftest` + `policy/terraform.rego` | CloudStack 전용 보안 규칙 (아래). 범용 스캐너(Checkov 등)는 CloudStack 리소스를 거의 검사하지 못해 직접 작성 |
| `policy/terraform_test.rego` | 정책이 실제로 위반을 잡는지 확인하는 단위 테스트 12개 |
| `scripts/egress_drift.py` | 콘솔에서 추가된 egress 규칙 탐지 (프로바이더 버그로 plan이 못 잡는 부분) |

정책 (deny = 실패): 공인 IP 포트를 `0.0.0.0/0`에 열기, 443·22 외 포트, tcp 외 프로토콜, edge 외 VM으로 포트 포워딩, static NAT,
egress `all` 프로토콜, egress 허용 목록(443·123) 밖 포트(80 포함), db 계층 TCP egress, 네트워크 밖 출발지, 계층 위반(예: db VM이 dmz에 연결).
경고(warn): 공인 SSH가 열린 동안, /32가 아닌 egress 출발지, 목적지 제한 없는 egress, app·db anti-affinity 없음.

CI에는 클라우드 인증 정보를 두지 않는다. plan이 필요한 검사는 로컬에서만 한다.

## 알려진 한계
- `user_data`, `keypair`는 `ignore_changes`라서 import한 VM에는 적용되지 않고, 새로 만들 때만 적용된다.
- 공인 IP 3개는 네트워크가 자동 할당한 source NAT IP다. 별도 IP가 필요하면 `cloudstack_ipaddress`를 추가한다.
- 데이터 볼륨, 스냅샷 정책(`cloudstack_snapshot_policy`)은 없다(디스크 할당량이 꽉 참). DB 백업은 cloud-init의 일일 `pg_dump`다(`docs/availability.md` 4.6).
