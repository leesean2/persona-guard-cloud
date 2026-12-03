#!/usr/bin/env bash
# 인프라 코드 점검 (정적 분석 + 정책 + 드리프트). terraform/ 에서 실행.
#   scripts/check.sh          # 전체 (plan과 드리프트는 .env.cloudstack 인증 필요)
#   scripts/check.sh --static # 인증 없이 가능한 것만 (CI와 같음)
set -euo pipefail
export PYTHONIOENCODING=utf-8   # Windows 콘솔에서도 한글 출력이 깨지지 않게
cd "$(dirname "$0")/.."
static_only=false; [ "${1:-}" = "--static" ] && static_only=true
step() { printf '\n== %s\n' "$*"; }

step "terraform fmt";      terraform fmt -check -recursive
step "terraform validate"; terraform init -backend=false -input=false >/dev/null; terraform validate
step "tflint";             tflint --init >/dev/null; tflint --recursive
step "정책 단위 테스트";   conftest verify --policy policy
step "백업 수신 테스트";   bash ../infra/test-backup-receive.sh
$static_only && { echo; echo "정적 점검 통과"; exit 0; }

set -a; . ./.env.cloudstack; set +a
tmp="$(mktemp -d)"; trap 'rm -rf "$tmp"' EXIT

step "plan (정책 검사용, 적용하지 않음)"
terraform plan -input=false -lock=false -out="$tmp/p" >/dev/null
terraform show -json "$tmp/p" > "$tmp/plan.json"
step "보안 정책 (deny = 실패, warn = 보고)"
conftest test --policy policy "$tmp/plan.json"

step "egress 드리프트"
terraform show -json > "$tmp/state.json"
# Windows의 python3는 스토어 연결용 빈 명령일 수 있다: 실제로 실행되는 쪽을 쓴다.
py=python3; "$py" -c "" 2>/dev/null || py=python
"$py" scripts/egress_drift.py "$tmp/state.json"

step "user_data 드리프트 (참고: 다름이어도 실패하지 않음)"
(cd scripts && "$py" userdata_drift.py "$tmp/plan.json") || true

step "기존 환경 plan (No changes 여야 함)"
terraform plan -input=false -lock=false -detailed-exitcode >/dev/null && echo "No changes"
