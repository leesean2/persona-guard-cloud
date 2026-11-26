# persona-guard 인프라 (Terraform / Solid Cloud)

Solid Cloud(Apache CloudStack)에 만든 3계층 구성을 코드로 옮긴 것이다. **1단계(골격과 plan)** 범위이며,
VM 안의 앱 배포(cloud-init), 모니터링, 백업, 인증서는 이후 단계에서 추가한다.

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
./import.sh          # 인증 정보를 불러와 plan 실행 (기존 리소스는 imports.tf의 import 블록이 가져옴)
```


## 이관 결과 (2026-11-24)
콘솔에서 만든 리소스를 모두 Terraform 상태로 옮겼고, 이후 `./import.sh`(plan)는 **No changes**다.

| 리소스 | 방법 | 결과 |
|---|---|---|
| 네트워크 3개, VM 6대, 포트 포워딩 | `imports.tf`의 import 블록 | 그대로 상태에 기록 |
| 공인 IP 방화벽 (22, 443) | 무중단 교체 | `/17` 두 개로 새 규칙 생성 → `managed = true`가 기존 `/16` 규칙 삭제 |
| egress 규칙 3세트 (80, 443/TCP, 123/UDP) | 무중단 교체 | `/25` 두 개로 새 규칙 생성 → 기존 `/24` 규칙은 API로 삭제 |
| 추가 NIC 4개 | 관리 제외 (`manage_extra_nics=false`) | 프로바이더가 import 미지원. 새로 구축할 때만 true |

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

## 보안 강화 (2026-11-24)
| 항목 | 전 | 후 |
|---|---|---|
| egress 포트 | 전 계층 80·443/TCP, 123/UDP | dmz·app: 443/TCP, 123/UDP. db: 123/UDP만. **80(평문 HTTP)은 전 계층 금지** |
| egress 출발지 | 계층 대역 전체(/24) | 기본 NIC가 그 계층에 있는 VM 주소(/32)만 (`local.egress_hosts`) |
| TLS | edge의 자체 서명 인증서(2029년 만료) | Terraform 사설 CA + edge 서버 인증서(90일, 만료 30일 전 plan에 재발급) |

- egress 교체도 무중단: 새 규칙(/32)을 먼저 만들고(`legacy_egress=true`), 이전 규칙을 지움(`false`).
- 80을 닫았으므로 apt는 HTTPS 미러를 써야 한다. db는 외부 통신이 없어서, 업데이트할 때만 `egress`의 db `tcp`에 `"443"`을 잠깐 넣고 apply한 뒤 되돌린다.
- 인증서 파일은 `terraform/tls/`에 생긴다(git·제출 제외). `persona-guard-ca.crt`를 브라우저(OS) 신뢰 저장소에 등록하고, `edge-fullchain.crt`와 `edge.key`를 edge의 리버스 프록시에 배치한다.
- 개인키는 tfstate에도 평문으로 남는다. tfstate를 제출·공유하지 않는 이유 중 하나다.

## SSH 접속 (평소 닫힘, 필요할 때만 열기)
공인 IP의 22는 기본으로 닫혀 있다(`expose_ssh = false`). VM 작업이 필요할 때만 열고, 끝나면 닫는다.
```bash
set -a; . ./.env.cloudstack; set +a
terraform apply -var manage_extra_nics=false -var expose_ssh=true     # 22 열기 (edge-01로 포워딩)
# ... 작업 ...
terraform apply -var manage_extra_nics=false                          # 다시 닫기
```
- 출발지는 `ssh_allowed_cidrs`(기본: 캠퍼스 대역 10.0.0.0/16). 접속 대역이 바뀌어도 이 방식은 영향이 없다.
- **여는 권한은 API 키를 가진 사람에게만 있다.** 저장소를 받은 다른 사람은 키와 상태 파일이 없어 이 인프라에 apply할 수 없고, 22가 열려 있어도 VM 로그인 수단이 따로 필요하다.
- 443 포트 포워딩은 22를 여닫는 동안 그대로 유지된다(`vm_guest_ip = ""` 명시로 불필요한 재생성 방지).

## 다른 계정에서 처음부터 재현하기
같은 코드로 새 계정(Solid Cloud)에 전체 구성을 만든다. `imports.tf`는 `adopt_existing = false`(기본)라 아무 일도 하지 않는다.
```bash
cd terraform
cp terraform.tfvars.example terraform.tfvars   # 필요하면 값 수정 (커밋 금지)
# 본인 계정의 API 키로 .env.cloudstack 작성 (Accounts → Users → 본인 → Generate New API/Secret Keys)
set -a; . ./.env.cloudstack; set +a
terraform init
terraform plan        # 26개 생성 예정이어야 한다 (네트워크 3, VM 6, 추가 NIC 4, 규칙, 인증서)
terraform apply
scripts/check.sh      # 정적 분석, 정책, 드리프트 점검
```
- 원래 계정에서 상태 파일 없이 `plan`을 돌려 26개 생성, 오류 없음을 확인했다(2026-11-24).
- **한계: 현재는 OS만 설치된 VM이 만들어진다.** 앱·DB·리버스 프록시 설치를 cloud-init으로 코드화하는 작업이 남아 있다.
- 원래 계정에서 콘솔로 만든 환경을 처음 가져올 때만 `-var adopt_existing=true -var manage_extra_nics=false`를 쓴다(이미 완료).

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
- 앱 설치와 설정은 아직 코드가 아니다(2단계 cloud-init). 지금 `destroy` 후 `apply`하면 빈 Ubuntu가 만들어진다.
- `user_data`, `keypair`는 `ignore_changes`라서 import한 VM에는 적용되지 않고, 새로 만들 때만 적용된다.
- 공인 IP 3개는 네트워크가 자동 할당한 source NAT IP다. 별도 IP가 필요하면 `cloudstack_ipaddress`를 추가한다.
- 데이터 볼륨, 스냅샷 정책(`cloudstack_snapshot_policy`), 모니터링, TLS 인증서는 후속 단계 범위다.
