# 가용성: 이중화 범위, 한계, 장애 대응

Solid Cloud 배포(VM 6대, 계정 할당량 CPU 8 / RAM 16 GB / 디스크 120 GiB를 모두 사용)의 가용성 설계와 그 한계,
장애별 대응 절차입니다. 측정값은 2026-11-19 실제 환경(공인 IP 10.0.1.104)에서 잰 것입니다.

## 1. 이중화 범위

| 구성요소 | 이중화 | 장애 시 | 복구 |
|---|---|---|---|
| 앱 (app-01, app-02) | **있음** (HAProxy 뒤 2대) | 무중단. 상태 확인이 4초(2초 × 2회) 안에 제외, 그 사이 요청은 1초 안에 다른 노드로 재전송 | 자동 |
| edge-01 (HAProxy, relay) | 없음 | **외부 접속 전체 중단** | 재부팅 시 약 50초 자동 복구. VM 손실 시 재생성 |
| DB primary (현재 db-02) | 대기 서버만 (현재 db-01이 스트리밍 복제) | **서비스 중단** (앱 `/ready` 실패) | db-02 **수동** 승격 + 앱 DB 주소 변경 |
| DB standby (현재 db-01) | - | 서비스 영향 없음 | 재부팅 후 복제 자동 재연결 |
| ops-01 (Prometheus, Grafana) | 없음 | 모니터링만 중단 | 재부팅 시 자동 복구 |
| VR (CloudStack 가상 라우터, 네트워크마다 1대) | 없음 (`Redundant router: false`) | 해당 네트워크 전체 중단 | CloudStack이 재시작. 우리가 제어할 수 없음 |

**한 줄 요약:** 앱 계층은 무중단이고, edge·DB·VR은 단일 장애점이며 각각 "빠른 자동 복구" 또는 "문서화된 수동 복구"로 대응합니다. 접속은 학교 VPN 사용자로 한정됩니다(6장).

## 2. 더 이중화하지 않은 이유

- **할당량:** CPU, RAM, 디스크를 정확히 다 쓰고 있습니다. 템플릿 루트 디스크가 20 GB로 고정이라 VM 6대가 120 GiB를 채웁니다. edge-02 같은 7번째 VM은 다른 VM을 빼야만 만들 수 있습니다.
- **VR 이중화:** CloudStack의 Redundant Virtual Router(VRRP 주·대기)는 관리자가 만든 전용 네트워크 오퍼링이 있어야 쓸 수 있습니다. 이 계정에서 고를 수 있는 오퍼링은 기본형(Source NAT) 하나입니다.
- **학교 공용 인프라:** VR을 이중화해도 그 앞의 공용 네트워크, 물리 서버, 스토리지는 학교 인프라라 이 프로젝트의 범위 밖입니다.
- **DB 자동 장애 전환:** Patroni 같은 자동 승격은 판정용 노드(etcd 등) 3대가 추가로 필요해 할당량을 넘습니다. 잘못된 자동 승격(split brain)보다 확인 후 수동 승격이 안전하다고 판단했습니다.

할당량 증설과 redundant router 오퍼링이 생기면 edge-02 + VR 부하분산 규칙 + VR 이중화로 확장할 수 있습니다.

## 3. 측정값 (2026-11-19, Solid Cloud)

| 시험 | 결과 |
|---|---|
| app-01 컨테이너 정지 중 요청 60개 | 60/60 성공 |
| app-02 VM 재부팅 중 요청 (0.5초 간격, 클라이언트 제한 3초) | `timeout connect 5s`: 81/83 → **`1s`: 86/86** |
| 재부팅 후 자동 복구 시간 (app-02 / ops-01 / db-02) | 51초 / 50초 / 49초. 두 번째 NIC, nftables, `ip_forward=0`, 컨테이너 모두 복구 |
| db-02 재부팅 후 복제 | 자동으로 `streaming` 재연결, 신고 건수 primary와 일치 |
| HAProxy 설정 재적용(reload) 중 요청 | 40/40 성공 |
| **DB 장애 전환 훈련** (db-01 정지 → db-02 승격 → 앱 전환) | 서비스 중단 34.7초(명령 실수로 약 20초 추가, 절차대로면 15초 안팎). 데이터 손실 없음(5건 → 승격 후 쓰기 포함 6건) |
| db-01을 새 primary(db-02)의 대기 서버로 재구성 | 무중단, 복제 `streaming` 복원 |
| 앱 이미지 무중단 교체(한 대씩) 중 요청 | 43/43 성공 |
| **DB 장애 전환 훈련 2차** (2026-12-03, 재구축한 환경 10.0.1.74) | 경보 확인을 위해 승격을 `DbNoPrimary`가 Slack에 올 때까지(42초) 미룸. 승격부터 앱 2대 전환까지 약 50초, 측정된 실패 구간 65.9초. 데이터 손실 없음(정지 직전·승격 직후 표시 신고 모두 새 primary에 존재). db-01 standby 재구성 후 `streaming`, 이후 쓰기도 복제 확인 |

## 4. 장애 대응 절차

아래 명령은 VPN 연결 상태의 bash 기준입니다(Git Bash, WSL 등. `ssh ubuntu@10.0.1.74` = edge-01, 나머지는 edge를 경유).
Windows PowerShell 5.1은 따옴표가 섞인 인자를 ssh에 넘길 때 깨뜨리므로 4.3의 여러 줄 명령은 bash에서 실행하세요.

### 4.1 앱 노드 한 대 다운

자동입니다. 확인과 수동 재시작만 하면 됩니다.

```bash
ssh ubuntu@10.0.1.74 "curl -s 172.16.2.11:8080/ready; echo; curl -s 172.16.2.12:8080/ready"
ssh -J ubuntu@10.0.1.74 ubuntu@172.16.2.11 "sudo docker start persona-guard"   # 필요 시
```

### 4.2 edge-01 다운

1. **먼저 재부팅:** 콘솔 → Instances → edge-01 → Reboot. 약 50초 뒤 `curl -k https://10.0.1.74/ready`가 `ready`면 끝입니다.
2. **VM이 망가졌으면 재생성:** `pg-deploy\infra\manual\out\edge-01.userdata.sh`로 같은 오퍼링(Medium), 같은 NIC(pg-dmz 172.16.1.10 기본, pg-app 172.16.2.10)로 다시 만듭니다. 절차는 `infra/manual/README.md`.
3. **포트포워딩 다시 연결:** 포트포워딩 규칙은 VM에 묶여 있어서, 재생성하면 공인 IP 10.0.1.74의 443·22 규칙을 새 edge-01로 다시 만들어야 합니다. 방화벽 규칙은 그대로입니다.
4. Slack이 켜진 userdata라 alert-relay도 함께 올라옵니다.

### 4.3 db-01 다운 (수동 승격)

> 승격은 되돌릴 수 없습니다. db-01이 정말 복구 불가인지 먼저 확인하세요(콘솔에서 재부팅 → 약 50초 대기).

1. **db-01이 다시 primary로 살아나지 않게 막기:** 접속이 되면 `sudo docker stop postgres`, 안 되면 콘솔에서 VM을 Stop합니다. 두 대가 동시에 primary면 데이터가 갈라집니다.
2. **db-02 승격:**
   ```bash
   ssh -J ubuntu@10.0.1.74,ubuntu@172.16.2.20 ubuntu@172.16.3.11 \
     "sudo docker exec -u postgres postgres pg_ctl promote -D /var/lib/postgresql/data && sleep 2 && \
      sudo docker exec postgres psql -U persona -d persona_guard -tAc 'select pg_is_in_recovery()'"   # f 가 나와야 함
   ```
3. **앱 두 대의 DB 주소를 한 대씩 바꾸고 재시작:**
   ```bash
   for ip in 172.16.2.11 172.16.2.12; do
     ssh -J ubuntu@10.0.1.74 ubuntu@$ip 'img=$(sudo docker inspect -f "{{.Config.Image}}" persona-guard) && \
       sudo sed -i "s/@172.16.3.10:/@172.16.3.11:/" /etc/persona-guard/app.env && \
       sudo docker stop -t 30 persona-guard && sudo docker rm persona-guard && \
       sudo docker run -d --name persona-guard --restart unless-stopped --stop-timeout 30 --network host \
         --env-file /etc/persona-guard/app.env "$img" && sleep 10 && curl -s 127.0.0.1:8080/ready'
   done
   ```
4. **대기 서버 다시 만들기 (무중단):** 옛 primary(db-01)의 데이터는 장애 시점에 멈춘 사본이라 지우고 새 primary에서 복제해 받습니다.
   ```bash
   # 새 primary(db-02): 옛 primary가 복제 접속할 수 있게 허용 (이 저장소로 만든 VM은 이미 두 IP 모두 허용)
   ssh -J ubuntu@10.0.1.74,ubuntu@172.16.2.20 ubuntu@172.16.3.11 \
     "sudo grep -q 172.16.3.10/32 /srv/pgdata/pg_hba.conf || echo 'host replication replicator 172.16.3.10/32 scram-sha-256' | sudo tee -a /srv/pgdata/pg_hba.conf; \
      sudo docker exec postgres psql -U persona -d persona_guard -tAc 'select pg_reload_conf()'"
   # 옛 primary(db-01): 데이터 삭제 -> pg_basebackup -> standby로 기동
   ssh -J ubuntu@10.0.1.74,ubuntu@172.16.2.20 ubuntu@172.16.3.10 'set -e
     RP=$(sudo grep -oP "PASSWORD '"'"'\K[^'"'"']+" /srv/pg-init/10-replication.sh)
     sudo docker rm -f postgres; sudo find /srv/pgdata -mindepth 1 -delete
     sudo docker run --rm --network host --user 70:70 -e PGPASSWORD="$RP" -v /srv/pgdata:/var/lib/postgresql/data \
       postgres:16-alpine pg_basebackup -h 172.16.3.11 -U replicator -D /var/lib/postgresql/data -R -X stream
     sudo docker run -d --name postgres --restart unless-stopped --network host --shm-size 256m \
       -v /srv/pgdata:/var/lib/postgresql/data postgres:16-alpine \
       -c shared_buffers=512MB -c effective_cache_size=1GB -c wal_keep_size=1GB -c max_wal_senders=5'
   ```
   새 primary에서 `select client_addr, state from pg_stat_replication`이 `172.16.3.10|streaming`이면 끝입니다.
5. **재배포 설정 맞추기:** `terraform/terraform.tfvars`에 `db_primary = "db-02"`를 넣습니다(콘솔 경로면 `manual.tfvars`에 넣고 다시 렌더링). 그래야 VM을 다시 만들 때 앱이 db-02를 쓰고, db-01은 db-02의 대기 서버로 만들어집니다. 실행 중인 VM은 바뀌지 않으므로 plan은 No changes입니다.

> **현재 역할 (2026-12-03 훈련 이후):** **db-02(172.16.3.11)가 primary, db-01(172.16.3.10)이 standby**이고, 일일 백업은 standby인 db-01에서 돕니다.
> 반대 방향 장애가 나면 같은 절차에서 두 IP와 노드 이름을 바꿔 적용합니다.

### 4.4 VR 다운

콘솔 → Network → 해당 네트워크 → **Restart network**(Clean up 체크 해제). VR이 다시 만들어지는 동안(수십 초~수 분) 그 네트워크는 끊깁니다. 방화벽·포트포워딩·egress 규칙은 CloudStack이 다시 적용합니다.

### 4.5 장애 경보 (Slack 운영 채널)

탐지 알림(신고·판정)과 섞이지 않도록 **운영 채널을 따로** 둡니다. `ops_slack_webhook_url`을 넣으면 켜집니다.

```
Prometheus(ops-01) ─ 규칙 평가 ─→ Alertmanager(ops-01) ─→ ops-alert-relay(edge-01:8083) ─→ 운영 채널
앱(app-01/02) ─ 탐지 알림 ─→ alert-relay(edge-01:8082) ─→ 탐지 채널
```

edge의 방화벽은 8082를 앱 서버에만, 8083을 ops-01에만 엽니다. 그래서 두 종류의 알림이 서로의 채널로 갈 수 없고, 운영 채널 Webhook 주소는 edge에만 있습니다.

| 경보 | 조건 | 등급 | 하는 일 |
|---|---|---|---|
| DbNoPrimary | 쓰기 가능한 DB(primary)가 30초 넘게 없음 | 긴급 (`@here`) | primary 재부팅, 1분 안에 안 돌아오면 4.3 승격 |
| DbTwoPrimaries | primary가 두 대 (승격 뒤 옛 primary가 살아남) | 긴급 (`@here`) | 앱이 가리키지 않는 쪽 postgres 즉시 정지 후 standby로 재구성 |
| DbDown | DB 한 대가 1분 넘게 응답 없음 | 경고 | 해당 VM 확인·재부팅 |
| DbReplicationMissing | primary는 있는데 복제 중인 standby가 2분 넘게 없음 | 경고 | standby 복구 (이 상태에서 primary가 죽으면 승격 대상이 없음) |
| DbReplicationLag | standby가 5분 넘게 64MB 이상 뒤처짐 | 경고 | standby 디스크·네트워크 확인 |
| VmDown | VM 한 대가 1분 넘게 응답 없음 | 경고 | 해당 VM 확인·재부팅 |
| ServiceDown | HAProxy 뒤의 앱 서버가 30초 넘게 하나도 없음 (사용자 503) | 긴급 (`@here`) | app-01/02 컨테이너·`/ready` 확인 |
| HaproxyDown | edge-01의 HAProxy가 1분 넘게 응답 없음 | 긴급 (`@here`) | `docker restart haproxy` |
| AppNodeDown | 앱 한 대가 1분 넘게 HAProxy에서 빠짐 (서비스는 계속) | 경고 | 해당 노드 컨테이너·로그 확인 |
| DiskSpaceLow / DiskSpaceCritical | 루트 디스크 남은 공간 15% 미만 10분 / 5% 미만 5분 | 경고 / 긴급 | 이미지·로그·WAL 정리 |
| DbDiskFillingUp | DB 디스크가 지금 추세로 24시간 안에 가득 참 | 경고 | 증가 원인 확인 |
| MemoryLow | 사용 가능 메모리 10% 미만 10분 | 경고 | `docker stats` 확인 |
| AlertDeliveryStuck / AlertDeliveryFailed | 탐지 알림이 10분 넘게 못 나감 / 최근 1시간에 재시도를 다 쓰고 실패 | 경고 | alert-relay·탐지 Webhook 확인, 그동안 분석가 화면 직접 확인 |
| EvaluationStuck / EvaluationFailed | 신고 평가가 10분 넘게 안 끝남 / 최근 1시간에 최종 실패 | 경고 | 앱 로그 확인, 실패 건 재평가 |
| DbBackupStale / DbBackupMissing | 마지막 성공 백업이 26시간 넘음 / 백업 기록이 하루 넘게 없음 | 경고 | standby의 `/var/log/pg-backup.log` 확인 후 `sudo /usr/local/sbin/pg-backup` |
| TlsCertExpiringSoon | edge 인증서 만료까지 21일 미만 | 경고 | `terraform/`에서 plan·apply로 재발급 후 `scripts/deploy-edge-cert.sh` |

- **대기열 경보는 "밀린 일"만 셉니다.** 탐지 알림·평가는 DB의 대기열(`alert_deliveries`, `evaluation_jobs`)에서 10분 넘게 처리되지 않았거나 최근 1시간에 최종 실패한 건만 셉니다. 신고가 없으면 대기열이 비어 있어 울리지 않으므로, 사용량이 적은 지금도 오탐이 없습니다. 반대로 신고가 하나도 없을 때 탐지 Webhook이 이미 망가져 있는지는 알 수 없습니다(첫 실패 때 알게 됨).
- **억제 규칙(원인 하나 = 메시지 하나):** `DbNoPrimary`가 울리면 그 결과인 `DbDown`·`DbReplicationMissing`·`ServiceDown`·`AppNodeDown`·대기열 지연은 보내지 않습니다. `VmDown`은 같은 VM의 DB·앱·디스크·메모리 경보를, `ServiceDown`·`HaproxyDown`은 `AppNodeDown`과 대기열 지연을, `DiskSpaceCritical`은 같은 VM의 `DiskSpaceLow`를 숨깁니다. 원인이 해결되면 숨겨졌던 경보 중 아직 남은 것만 이어서 옵니다.
- DB가 멈춘 동안에는 대기열 지표도 읽을 수 없어 대기열 경보가 [해결]로 바뀔 수 있습니다. DB가 돌아온 뒤에도 조건이 남아 있으면 다시 울립니다.
- 계획 작업(재부팅, 장애 전환 훈련) 중에는 무음(silence)을 걸어 둡니다: ops-01에서 `docker exec alertmanager amtool --alertmanager.url=http://127.0.0.1:9093 silence add --duration=30m --comment="계획 작업" vm=db-01` (끝나면 `silence expire <id>`).
- DB 역할은 exporter가 알려 주는 값(`pg_replication_is_replica`)으로 판단하므로, 승격 뒤에도 규칙을 고칠 필요가 없습니다.
- DB 개수는 수집 주소별로 한 번만 셉니다. 수집 이름표를 바꾸고 Prometheus를 재시작하면 옛 기록이 최대 5분간 함께 남아, 그냥 세면 같은 DB가 두 번 세어집니다(2026-11-19 반영 직후 `DbTwoPrimaries` 오탐 1회의 원인).
- 복구되면 같은 채널에 **[해결]** 알림이 옵니다. 긴급 경보는 해결될 때까지 15분마다, 경고는 2시간마다 다시 알립니다.
- 알림까지 걸리는 시간: 수집 간격 15초 + 조건 유지 시간 + 묶음 대기 10초. DbNoPrimary는 약 1분입니다.
- 로컬 검증(2026-11-20, 실제 앱 2대 + HAProxy 3.0 + 실제 relay + PostgreSQL 16): 앱 1대 정지 → AppNodeDown; 2대 정지 → ServiceDown(`@here`)만 전송되고 AppNodeDown은 억제; HAProxy 정지 → HaproxyDown; relay 정지 상태로 위험 신고 → 10분 경과 시 AlertDeliveryStuck, relay 복구 후 전송·[해결]; 최종 실패 알림·평가 → AlertDeliveryFailed·EvaluationFailed, 1시간 지나면 [해결]; 10분 밀린 평가 → EvaluationStuck; DB 정지 → DbNoPrimary 하나만 전송(나머지 억제); 실제 디스크 여유 8% → DiskSpaceLow; 메모리·디스크 위급·24시간 예측은 promtool 단위 시험으로 확인.
- 로컬 검증(2026-11-19, PostgreSQL 16 primary/standby + 실제 relay 이미지 + Slack 대역): standby 정지 → DbDown·DbReplicationMissing, 재시작 → 둘 다 [해결]; primary 정지 → DbNoPrimary(`@here`)·DbDown, 재시작 → [해결]; standby를 승격해 primary 두 대 → DbTwoPrimaries.

**한계**

- **edge-01이 죽으면 경보도 못 나갑니다.** 운영 relay가 edge에 있고 다른 VM은 밖으로 나갈 수 없기 때문입니다. Alertmanager가 재시도하므로 edge가 돌아오면 늦게 도착합니다. 이때는 사용자 접속도 끊겨 바로 드러납니다.
- **ops-01이 죽으면 경보가 멈춥니다.** 감시하는 쪽이 한 대라서 생기는 단일 장애점입니다. 외부 heartbeat 서비스(일정 시간 신호가 없으면 알려 주는 서비스)를 붙이면 보완할 수 있지만 아직 없습니다.
- 앱 자체의 오류율·응답 시간 경보는 없습니다(앱 지표를 수집하지 않음). 서비스 가용성은 HAProxy가 보는 앱 상태(`ServiceDown`, `AppNodeDown`)로 판단합니다.
- 대기열 지표는 postgres-exporter의 사용자 정의 쿼리(`--extend.query-path`)로 만듭니다. v0.15에서 "사용 중단 예정(deprecated)" 경고가 나오지만 동작합니다. exporter를 올릴 때 이 기능이 빠졌는지 확인하세요.

### 4.6 DB 백업과 복원

복제는 primary의 실수(잘못된 DELETE, 테이블 삭제)까지 그대로 따라가므로 따로 백업합니다.

- **방식:** 두 DB VM 모두 매일 03:30(KST, `/etc/cron.d/pg-backup`)에 `/usr/local/sbin/pg-backup`을 실행합니다. **standby인 노드만** `pg_dump -Fc`를 만들고 primary는 건너뜁니다. primary에 부하가 없고, 장애 전환으로 역할이 바뀌어도 설정을 고칠 필요가 없습니다.
- **보관:** standby의 `/srv/pgbackup/persona_guard-<UTC시각>.dump`, 최근 7개. 만든 직후 `pg_restore --list`로 읽히는지 확인합니다. 로그는 `/var/log/pg-backup.log`.
- **즉시 백업:** standby에서 `sudo /usr/local/sbin/pg-backup`

복원 (예: standby db-01의 최신 백업을 새 빈 DB에 복원):

```bash
ssh -J ubuntu@10.0.1.74,ubuntu@172.16.2.20 ubuntu@172.16.3.10
d=$(sudo sh -c 'ls -1t /srv/pgbackup/persona_guard-*.dump | head -1')
# 대상 DB가 비어 있어야 한다. 운영 DB에 되돌릴 때는 앱 두 대를 멈춘 뒤 primary에서
#   docker exec postgres dropdb -U persona persona_guard && docker exec postgres createdb -U persona persona_guard
sudo cat "$d" | sudo docker exec -i <postgres 컨테이너> pg_restore -U persona -d persona_guard --no-owner --exit-on-error
```

**계정 밖 사본 (2026-12-03, `terraform-backup/`):** 12-02 사고처럼 운영 VM이 한꺼번에 지워져도 백업이 남도록, `capstone` 프로젝트의 백업 VM `pg-backup`(10.0.13.62, Small, 데이터 디스크 20 GB)에 매일 사본을 둡니다.

- **경로:** ops-01이 04:30(KST, `/etc/cron.d/pg-offsite`)에 `/usr/local/sbin/pg-offsite`를 실행합니다. DB NIC로 두 DB 노드에서 가장 새 덤프를 받아(그 키는 `pg-backup-serve name|get`만 실행 가능) 443/TCP로 백업 VM에 올립니다(그 키는 `pg-backup-receive`만 실행 가능). 방화벽 정책은 바꾸지 않았습니다. app 계층에 이미 허용된 443 egress를 씁니다.
- **백업 VM:** sshd가 22(관리자, 10.0.0.0/16)와 443(업로드, app 계층 NAT 주소 10.0.1.93에서만)을 받습니다. 받은 파일을 `pg_restore --list`로 확인한 뒤 `/srv/backup/{daily,weekly,monthly}`에 **일 7 · 주 4 · 월 2개**를 하드 링크로 보관합니다. 월별을 2개로 둔 것은 앱이 원문을 90일 뒤 지우므로(`RETENTION_DAYS`) 백업도 약 90일을 넘기지 않기 위해서입니다. 데이터 디스크는 VM과 따로 있고, VM을 다시 만들어도 포맷하지 않습니다. 두 리소스 모두 `prevent_destroy`가 걸려 있습니다.
- **경보:** 26시간 넘게 복사가 안 되면 `DbOffsiteBackupStale`, 기록이 없으면 `DbOffsiteBackupMissing`. 로그는 ops-01의 `/var/log/pg-offsite.log`이고, 즉시 복사는 ops-01에서 `sudo /usr/local/sbin/pg-offsite`로 합니다.
- **사본에서 복원:** 파일은 `pgbackup` 사용자만 읽을 수 있으므로 `sudo`로 꺼냅니다. VPN에 연결한 PC에서 `ssh ubuntu@10.0.13.62 'sudo cat /srv/backup/daily/<파일>' > <파일>`로 가져온 뒤, 위의 `pg_restore` 절차를 따릅니다.
- **구축:** `terraform/`에서 `tls_private_key.offsite`를 만들고, `terraform-backup/`(별도 state)에서 VM과 디스크를 만든 뒤, 출력 `backup_ip`를 `terraform/`의 `offsite_host`에 넣습니다. 이미 떠 있는 ops-01·DB VM에는 user_data가 다시 적용되지 않으므로, 렌더링된 cloud-init의 해당 부분만 실행했습니다.

**복원 훈련 (2026-12-01, Solid Cloud db-01):** 최신 백업(59 KB)을 네트워크 없는 임시 PostgreSQL 16 컨테이너에 복원하고, 운영 중인 standby와 테이블별 행 수를 비교했습니다.

| 항목 | 결과 |
|---|---|
| 테이블 / 행 | 21개 / 149행, 운영 DB와 **모두 일치** |
| 빈 PostgreSQL 기동 | 2.6초 |
| `pg_restore` | 0.8초 |
| RPO (잃을 수 있는 데이터) | 복제가 살아 있으면 0. 논리 오류(잘못된 삭제 등)는 마지막 백업 이후 최대 24시간 |

**한계**

- 계정 밖 사본(아래)은 같은 학교 클라우드 안에 있습니다. 학교 클라우드 전체를 잃는 경우는 막지 못합니다.
- 두 노드가 모두 primary이거나 standby가 없으면 백업이 만들어지지 않습니다. 그런 상태는 `DbTwoPrimaries`·`DbReplicationMissing`이 먼저 알리고, 26시간이 지나면 `DbBackupStale`이 울립니다.
- 백업이 성공하면 `pg-backup`이 마지막 성공 시각을 node-exporter textfile 지표(`pg_backup_last_success_timestamp_seconds`)로 남기고, ops-01이 이를 감시합니다(2026-12-01 반영).

## 5. 아직 없는 것

- **인증서 신뢰 등록:** edge는 사설 CA 인증서를 씁니다(2026-12-01). 브라우저 경고를 없애려면 사용자 PC마다 `persona-guard-ca.crt`를 신뢰 저장소에 등록해야 합니다(`terraform/README.md`).
- **학교 클라우드 밖 백업:** 4.6의 계정 밖 사본도 같은 클라우드 안에 있습니다.
- **비밀값 교체 절차:** DB·JWT·Grafana 비밀번호와 Slack Webhook을 바꾸는 자동화가 없습니다(userdata 재렌더링 + VM별 수동 반영).

## 6. 접속 범위: 학교 VPN 사용자 전용

서비스(웹 443)와 관리 접속(SSH 22)은 **학교 OpenVPN에 연결한 사용자만** 쓸 수 있습니다. 의도한 구성입니다.

- **이유:** Solid Cloud의 "공인 IP" `10.0.1.74`는 사설 대역(`10.0.0.0/16`) 주소라 인터넷에서는 경로가 없습니다. VPN 클라이언트(예: `10.8.0.x`)는 VPN 서버가 `10.0.0.x`로 바꿔 내보내고, 공인 IP의 방화벽 규칙은 `10.0.0.0/16`에서 오는 TCP 22·443만 허용합니다.
- **장점:** 신고자·분석가가 공유 토큰(SSO 미연결)을 쓰는 단계에서 서비스가 인터넷에 노출되지 않습니다.
- **사용 조건:** 신고자와 분석가 모두 VPN 연결이 전제입니다. 사용 안내에 "접속이 안 되면 VPN 연결부터 확인"을 넣어 두세요.

### 6.1 "서비스가 죽은 것 같다"면 VPN부터 확인

SSH와 웹(`/ready`)이 **동시에** 시간 초과로 실패하면 서버 장애보다 VPN 연결 끊김을 먼저 의심합니다(VPN 세션은 시간이 지나면 끊길 수 있습니다).

```powershell
route print 10.0.*                          # 10.0.0.0 경로가 없으면 VPN 미연결
Test-NetConnection 10.0.1.74 -Port 443     # TcpTestSucceeded : True 면 경로 정상
```

VPN이 연결되어 있는데도 실패하면 4.2(edge-01)와 4.4(VR) 순서로 확인합니다. 콘솔(`dku.kloud.zone`)은 학교 공용 주소라 VPN 없이도 열립니다.

### 6.2 인터넷에 공개하려면 (현재 범위 밖)

방화벽 규칙만 바꿔서는 공개할 수 없고, 학교 네트워크 밖으로 나가는 입구가 따로 필요합니다.

| 방법 | 내용 | 필요한 것 |
|---|---|---|
| 학교 NAT (정석) | 학교 방화벽에서 실제 공인 IP의 443을 `10.0.1.74:443`으로 넘김. 우리 쪽은 443 허용 범위만 넓히고 22는 VPN 전용 유지 | 학교 관리자 승인과 작업 |
| 외부 터널 | edge-01이 Cloudflare Tunnel 같은 서비스로 나가는 연결을 만들고 사용자는 그 도메인으로 접속. DMZ egress 규칙 추가 | 학교 정책상 허용 여부 확인, 도메인, 터널 서비스 계정 |

어느 방법이든 공개 전에 함께 해야 할 것:

- **회사·학교 SSO(OIDC) 로그인:** 공유 MEMBER 토큰으로는 토큰만 알면 누구나 신고할 수 있습니다(서버에 OIDC 검증은 구현되어 있음).
- **경로 제한:** 외부에는 신고 경로(`/report`, `/api/v1/reports`, `/ready`)만 열고, 분석가·관리 기능(`/analyst`, `/api/v1/cases*`, `/rules*`, `/iocs*`, `/audit-logs` 등)은 VPN 대역에서만 허용(HAProxy 경로·출발지 조건).
- **정식 인증서와 도메인**, HAProxy의 IP별 요청 속도 제한.
- 입구가 edge-01 한 대라는 단일 장애점은 그대로이며, 터널 방식은 외부 서비스 의존이 하나 더 생깁니다.
