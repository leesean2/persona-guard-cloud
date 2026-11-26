# infra: Solid Cloud(DKU, Apache CloudStack) 배포

`terraform apply` 한 번으로 망 3개, VM 6대, 방화벽·포트 포워딩까지 만들고, 각 VM은 cloud-init 스크립트로 서비스를 띄웁니다. `terraform destroy` 후 다시 `apply`해도 손으로 할 일이 없습니다.

## 구성

| VM | offering | 망 (기본 NIC / 두 번째 NIC) | 서비스 |
|---|---|---|---|
| edge-01 | Medium (2 vCPU / 4 GB) | pg-dmz .10 / pg-app .10 | HAProxy(443, `/ready` 헬스체크), rdap-relay(8081), alert-relay(8082, Slack) |
| app-01, app-02 | Small (1 / 2 GB) | pg-app .11·.12 / pg-db .21·.22 | persona-guard(8080) |
| db-01 | Medium (2 / 4 GB) | pg-db .10 | PostgreSQL 16 primary |
| db-02 | Small (1 / 2 GB) | pg-db .11 | PostgreSQL 16 standby (스트리밍 복제) |
| ops-01 | Small (1 / 2 GB) | pg-app .20 / pg-db .20 | Prometheus, Grafana |

- **망:** `pg-dmz` 172.16.1.0/24, `pg-app` 172.16.2.0/24, `pg-db` 172.16.3.0/24. 모두 Isolated 망이고 서로 라우팅되지 않습니다. 계층 사이 통신은 두 망에 NIC를 가진 VM(edge, app, ops)으로만 가능하고, 이 VM들은 패킷을 전달하지 않습니다(`ip_forward=0`, Docker `ip-forward: false`).
- **외부 접근:** `pg-dmz`의 Source NAT IP(공인 IP) 하나뿐입니다. `admin_cidr`(기본 10.0.0.0/16, VPN 대역)에서 443과 22만 edge-01로 포워딩합니다.
- **외부로 나가는 통신:** 망마다 egress 기본 정책이 Deny이고, 80·443/tcp와 123/udp만 엽니다.
- **VM 방화벽:** 같은 망 안의 VM끼리는 VR이 막지 않으므로, 각 VM의 nftables가 역할별 허용 포트와 출발지만 엽니다(`compute.tf`의 `local.nft`). Docker는 호스트 네트워크만 쓰도록 설정해(`bridge: none`, `iptables: false`) 이 규칙을 우회하지 못합니다.

### 할당량 (2026-11-18 콘솔에서 확인)

| 항목 | 사용 / 한도 |
|---|---|
| 인스턴스 | 6 / 8 |
| CPU | 8 / 8 |
| 메모리 | 16 / 16 GB |
| 볼륨 | 6 / 8 |
| Primary storage | 120 / 120 GiB |
| 네트워크 | 3 / 4 |
| 공인 IP | 3 / 8 (망마다 Source NAT 1개) |

- **볼륨:** `Ubuntu_24.04` 템플릿은 루트 디스크가 20 GB로 고정이라 데이터 볼륨을 따로 둘 공간이 없습니다. DB 데이터는 루트 디스크(`/srv/pgdata`)에 둡니다.
- **VR:** 망마다 생기는 VR은 계정 할당량에 포함되지 않습니다.
- **여유 없음:** CPU, 메모리, 스토리지가 한도와 같으므로, 테스트용 VM을 하나 더 만들면 `apply`가 실패합니다.

## 실행 준비 (VPN이 연결된 PC에서)

1. **이미지 준비:** `main`에 머지되어 CI가 통과하면 `.github/workflows/publish.yml`이 `ghcr.io/leesean2/persona-guard:<SHA>`와 `persona-guard-relay:<SHA>`를 올립니다. 패키지가 비공개면 `read:packages` 권한이 있는 토큰을 만들어 `ghcr_token`에 넣습니다.
2. **API 키 발급:** 콘솔 > Accounts > 내 계정 > Generate keys로 API 키를 발급합니다.
3. **변수 파일 작성:** `cp terraform.tfvars.example terraform.tfvars` 후 다음 값을 채웁니다.
   - `cs_api_key`, `cs_secret_key`
   - `ssh_public_key`
   - `image_tag` (커밋 SHA)
   - `slack_webhook_url`
4. **실행:**
   ```bash
   cd infra
   terraform init
   terraform apply
   ```
   VM이 모두 뜨고 서비스가 준비되기까지 5~10분 걸립니다(apt, Docker 이미지 pull, DB 초기화).

## 확인

```bash
terraform output                          # 공인 IP, 분석가 URL, SSH 명령
curl -k https://<public_ip>/ready         # ready
ssh ubuntu@<public_ip> 'sudo tail -n 20 /var/log/pg-bootstrap.log'
```

- **분석가 토큰 발급:** 저장소 루트에서 다음을 실행합니다.
  ```bash
  powershell -ExecutionPolicy Bypass -File .\infra\manual\mint-tokens.ps1 -State .\infra\terraform.tfstate
  ```
- **Grafana:** `terraform output ssh`의 `grafana_tunnel` 명령을 실행한 뒤 http://localhost:3000 에 접속합니다(admin / `terraform output -raw grafana_admin_password`).
- **인증서:** 자체 서명 인증서라 브라우저 경고가 뜹니다.

## 가용성 테스트

이중화 범위, 단일 장애점(edge-01, db-01, VR), 실제 측정값, 장애별 대응 절차는 [docs/availability.md](../docs/availability.md)에 정리되어 있습니다.


- **앱 페일오버:** `ssh -J ubuntu@<public_ip> ubuntu@172.16.2.11 'sudo docker stop persona-guard'`를 실행하면, HAProxy가 4초(2초 × 2회) 안에 app-02로만 보냅니다.
- **DB 장애 대응:** 승격은 수동입니다.
  1. db-02에서 `sudo docker exec -u postgres postgres pg_ctl promote -D /var/lib/postgresql/data`를 실행합니다.
  2. 앱의 `DATABASE_URL` 호스트를 172.16.3.11로 바꿉니다.

## 로컬 리허설 (Docker Desktop)

Solid Cloud에 올리기 전에 같은 구성을 Docker로 띄워 볼 수 있습니다. 망 3개, IP, NIC 배치가 클라우드와 같습니다. HAProxy 설정과 DB 복제 초기화 스크립트는 클라우드와 같은 템플릿(`haproxy.cfg.tftpl`, `pg-replication-init.sh.tftpl`)에서 만들어집니다.

```bash
cd infra/local
terraform init
terraform apply          # 앱 이미지를 저장소 Dockerfile로 빌드 (처음 한 번 5~10분)
curl -k https://localhost:8443/ready
```

- **Slack 알림:** `slack_webhook_url`을 비워 두면 가짜 수신기가 알림을 받습니다. `docker logs pgl-fake-slack`으로 확인합니다.
- **페일오버 시연:** `docker stop pgl-app1-persona-guard`
- **DB 승격:** `docker exec -u postgres pgl-db2-postgres pg_ctl promote -D /var/lib/postgresql/data`
- **정리:** `terraform destroy`

이 리허설로 확인되지 않는 것은 CloudStack 쪽 동작뿐입니다. VR egress, 포트 포워딩, NIC 핫플러그, cloud-init 실행은 Solid Cloud에서만 확인할 수 있습니다.

### 2026-11-18 로컬 검증 결과

| 항목 | 결과 |
|---|---|
| `terraform apply` | 26개 자원 생성 |
| `destroy` 후 다시 `apply` | 재현됨 |
| HTTPS → HAProxy → app → PostgreSQL | `/ready` 정상 |
| 신고 접수 → 평가 | CRITICAL, alert-relay를 거쳐 Slack(가짜 수신기)에 알림 도착 |
| primary → standby 스트리밍 복제 | 정상 |
| standby 승격 후 앱 재연결 | 정상 |
| app-01 정지 중 요청 60건 | 60건 모두 성공 (`retries` + `redispatch` 적용 전에는 2건 실패) |
| 렌더링한 nftables 규칙 13개 (허용·차단) | 13개 모두 통과 |
| 이중 NIC VM의 망 간 전달 | 차단됨 |
| 두 번째 NIC 스크립트 | 추가, 재실행, 교체(새 MAC) 모두 정상 |
| systemd 유닛, udev 규칙 문법 | 통과 |

## 한계 (리포트에 적을 것)

- **비밀 값 평문 저장:** DB 비밀번호, `JWT_SECRET`, Slack URL, GHCR 토큰이 Terraform state와 VM user data에 평문으로 남습니다. state는 git과 동기화 폴더 밖에 두세요.
- **edge-01 단일 장애점:** edge-01은 한 대뿐입니다.
- **DB 승격은 수동:** 자동 페일오버가 없습니다.
- **외부 통신 범위:** 이미지 pull과 apt를 위해 모든 망에서 외부 80·443이 열려 있습니다.
- **알림 외부 전송:** Slack으로는 `ALERT_DETAIL=reasons` 수준의 요약만 나갑니다. `full`은 변수 검증에서 막습니다.
- **템플릿 user data 대체:** 템플릿에 연결된 `init-password-with-mirror` user data를 이 설정의 user data가 대체하므로, VM 로그인은 SSH 키로만 가능합니다.
