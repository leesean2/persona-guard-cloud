# 콘솔 배포 경로 (API 키 없이)

처음 배포(2026-11-19) 때는 이 계정에 CloudStack API 키가 없어서 Terraform이 자원을 직접 만들 수 없었습니다. 지금은 API 키로 `terraform/`이 자원을 관리합니다(2026-11-24 이관).
이 폴더는 **VM 안에 들어갈 설정(cloud-init userdata)만** 만들고, 네트워크·방화벽·VM은 웹 콘솔에서 만듭니다.
템플릿은 `terraform/bootstrap.tf`와 같은 `modules/bootstrap`을 쓰므로 두 경로가 서로 다른 VM을 만들 수 없습니다.

> 이 폴더의 `terraform.tfstate`, `manual.tfvars`, `out/`에는 DB·JWT·Grafana 비밀값이 평문으로 들어갑니다.
> git(`.gitignore` 처리됨)과 OneDrive 같은 동기화 폴더 밖에 두세요.

## 1. 네트워크 (콘솔: Network → Guest Networks → Add Network → Isolated)

| 이름 | 게이트웨이 | 넷마스크 | 오퍼링 |
|---|---|---|---|
| pg-dmz | 172.16.1.1 | 255.255.255.0 | DefaultIsolatedNetworkOfferingWithSourceNatService |
| pg-app | 172.16.2.1 | 255.255.255.0 | 같음 |
| pg-db | 172.16.3.1 | 255.255.255.0 | 같음 |

- 각 네트워크 **Egress rules**: 출발지 = 그 네트워크 CIDR, TCP 80, TCP 443, UDP 123 (기본 정책은 Deny)
- pg-dmz **Public IP addresses → Acquire new IP** (Source NAT로 잡힘). 이 IP가 외부 진입점입니다.
- 그 IP의 **Firewall**: 출발지 `10.0.0.0/16`, TCP 443, TCP 22

## 2. userdata 만들기

```bash
cp manual.tfvars.example manual.tfvars   # public_ip, ssh_public_key, image_tag(main 커밋 SHA) 입력
terraform init
terraform apply -var-file=manual.tfvars   # -> out/<vm>.userdata.sh
```

## 3. VM (콘솔: Compute → Instances → Add Instance)

공통: 존 DKU, 템플릿 Ubuntu_24.04, Advanced → **Userdata override** → Manual Userdata entry에 `out/<vm>.userdata.sh` 내용,
이름은 VM 이름 그대로. DB부터 만듭니다(앱이 DB를 기다림).

| 순서 | VM | 오퍼링 | 기본 NIC (IP) | 두 번째 NIC (IP) |
|---|---|---|---|---|
| 1 | db-01 | Medium | pg-db 172.16.3.10 | - |
| 2 | db-02 | Small | pg-db 172.16.3.11 | - |
| 3 | app-01 | Small | pg-app 172.16.2.11 | pg-db 172.16.3.21 |
| 4 | app-02 | Small | pg-app 172.16.2.12 | pg-db 172.16.3.22 |
| 5 | edge-01 | Medium | pg-dmz 172.16.1.10 | pg-app 172.16.2.10 |
| 6 | ops-01 | Small | pg-app 172.16.2.20 | pg-db 172.16.3.20 |

Networks 단계에서 두 네트워크를 체크하고, 아래 표에서 **기본 NIC 라디오 버튼**과 IP를 지정합니다.
마지막으로 공인 IP의 **Port forwarding**: 443 → edge-01:443, 22 → edge-01:22.

## 4. 확인 (VPN 연결 상태, 부팅 후 5~10분)

```powershell
curl.exe -sk https://<공인IP>/ready                                    # ready
ssh ubuntu@<공인IP> "curl -s 172.16.2.11:8080/ready; curl -s 172.16.2.12:8080/ready"
ssh -J ubuntu@<공인IP>,ubuntu@172.16.2.20 ubuntu@172.16.3.10 `
  "sudo docker exec postgres psql -U persona -d persona_guard -tAc 'select client_addr,state from pg_stat_replication'"
```

각 VM의 부트스트랩 로그: `sudo tail /var/log/pg-bootstrap.log` (마지막 줄 `... bootstrap done`).

## 4.5 장애 경보 채널 (선택)

DB·VM 장애 경보를 탐지 알림과 다른 Slack 채널로 받으려면 그 채널의 Incoming Webhook을 `manual.tfvars`에 넣고 userdata를 다시 만듭니다.

```hcl
ops_slack_webhook_url = "https://hooks.slack.com/services/..."   # 운영 채널 (탐지 채널과 다른 Webhook)
```

edge-01에 운영 relay(8083)가, ops-01에 Alertmanager와 경보 규칙이 추가됩니다. 경보 목록과 한계는 [docs/availability.md 4.5](../../docs/availability.md)를 보세요.

## 5. 토큰 (재)발급

화면(`/report`, `/analyst`)과 API는 HS256 토큰으로 로그인합니다. 토큰에는 만료가 있어서(기본 구성원·분석가 7일, 관리자 24시간) 만료되면 401이 납니다. `mint-tokens.ps1`이 이 폴더의 `terraform.tfstate`에서 실행 중인 VM과 같은 JWT 비밀을 읽어 새 토큰을 만듭니다. 사용자 ID는 고정이라 재발급해도 같은 사람으로 남습니다.

```powershell
powershell -ExecutionPolicy Bypass -File .\mint-tokens.ps1                     # 화면에 출력
powershell -ExecutionPolicy Bypass -File .\mint-tokens.ps1 -Out C:\work\pg-ops\solid-cloud-access.txt   # 그 파일의 토큰 줄만 교체
powershell -ExecutionPolicy Bypass -File .\mint-tokens.ps1 -Days 14 -AdminHours 4
```

JWT 비밀을 가진 사람은 어떤 역할의 토큰이든 만들 수 있으므로 `terraform.tfstate`와 토큰 파일은 개인 폴더에만 두세요. 운영에서는 회사 SSO(OIDC)가 이 토큰을 대신합니다.

## 장애 대응

edge-01 재생성 후 포트포워딩 재연결, db-02 수동 승격 등은 [docs/availability.md](../../docs/availability.md)를 따릅니다.

## 나중에 API 키가 생기면

이미 이관했습니다: `terraform/`이 같은 이름·IP의 자원을 import로 가져왔습니다(`terraform/README.md` "이관 결과").
