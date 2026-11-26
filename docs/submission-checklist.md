# 제출물 체크리스트 (인프라 설계 및 구축 최종 과제)

마감: 14주차 수업일 12:00 (목표 2026-12-13). LMS에 `학번_이름_최종과제.zip` 1개.

## 절대 넣지 않는 파일 (10점 감점 항목)
| 파일 | 위치 | 이유 |
|---|---|---|
| `.env`, `.env.*` (`terraform/.env.cloudstack` 포함) | 저장소 루트, `infra/`, `terraform/` | DB 비밀번호, JWT 시크릿, 웹훅 URL, CloudStack API 키 |
| `terraform.tfstate`, `terraform.tfstate.backup`, `terraform.tfstate.*.backup` | `infra/`, `terraform/` | 리소스 정보와 시크릿이 평문으로 남을 수 있음 |
| `*.tfvars` (예시 `*.tfvars.example`만 허용) | `infra/`, `terraform/` | 환경별 실제 값 |
| `.terraform/`, `*.tfplan`, `infra/manual/out/` | `infra/`, `terraform/` | 프로바이더 바이너리, 저장된 plan·렌더링된 cloud-init(시크릿 포함) |
| kubeconfig, SSH 개인키, `terraform/tls/` | - | 접속 자격 증명 및 배포용 개인키 |

모두 `.gitignore`에 들어 있어 커밋되지 않는다. **zip은 `.gitignore`를 따르지 않으므로** 폴더를 통째로 압축하지 않는다.

## 만드는 방법
```bash
git commit ...                                   # 먼저 커밋
scripts/package-submission.sh                    # 추적 파일만 담고, 위 파일과 시크릿 패턴이 있으면 실패
scripts/package-submission.sh out.zip report/    # 리포트·캡처 폴더를 함께 넣을 때 (같은 검사 적용)
```

## 보관
`terraform/terraform.tfstate`와 `terraform/.env.cloudstack`은 **지우지 않는다**. 상태 파일이 없으면 리소스를 다시 import해야 한다.
캡처에 키·토큰·웹훅 URL이 보이면 마스킹한다.