#!/usr/bin/env bash
# 상태 파일과 비밀값의 암호화 사본. state·CA 키·API 키가 PC 한 곳에만 있으면 그 디스크 하나만 잃어도
# 운영 VM을 Terraform으로 관리할 수 없게 된다. apply한 뒤마다 실행한다.
#   PG_STATE_PASSPHRASE=... scripts/backup-state.sh <USB 등 저장 폴더> [백업 VM 주소]
# 암호(PG_STATE_PASSPHRASE)는 이 PC가 아닌 곳(비밀번호 관리자 등)에 보관한다. 없으면 복원할 수 없다.
# 복원:
#   openssl enc -d -aes-256-cbc -pbkdf2 -iter 600000 -pass env:PG_STATE_PASSPHRASE -in <파일> -out s.tar && tar -xf s.tar
set -euo pipefail
dest=${1:?저장 폴더를 주세요}; host=${2:-}
: "${PG_STATE_PASSPHRASE:?PG_STATE_PASSPHRASE에 암호를 주세요}"
repo=$(cd "$(dirname "$0")/../.." && pwd)
# state 폴더: terraform/backend_override.tf의 path가 가리키는 곳
state=$(dirname "$(sed -n 's/^ *path *= *"\(.*\)"/\1/p' "$repo/terraform/backend_override.tf")")
[ -f "$state/terraform.tfstate" ] || { echo "state가 없습니다: $state" >&2; exit 1; }

out="$dest/persona-guard-state-$(date -u +%Y%m%dT%H%M%SZ).tar.enc"
enc() { openssl enc "$@" -aes-256-cbc -pbkdf2 -iter 600000 -pass env:PG_STATE_PASSPHRASE; }
# Windows의 openssl은 파이프 입력을 깨뜨리므로 임시 파일을 거친다(끝나면 지움).
tmp=$(umask 077; mktemp -d); trap 'rm -rf "$tmp"' EXIT
tar -cf "$tmp/s.tar" -C "$state" --exclude='*.log' . \
  -C "$repo" terraform/terraform.tfvars terraform/.env.cloudstack terraform/tls \
  terraform-backup/terraform.tfvars terraform-backup/.env.cloudstack
enc -e -in "$tmp/s.tar" -out "$out"
enc -d -in "$out" -out "$tmp/check.tar"   # 같은 암호로 풀리고 원본과 같은지 확인
cmp -s "$tmp/s.tar" "$tmp/check.tar" || { echo "암호화 확인 실패" >&2; rm -f "$out"; exit 1; }
echo "저장: $out ($(wc -c < "$out") bytes)"

if [ -n "$host" ]; then
  ssh -o BatchMode=yes "ubuntu@$host" "sudo install -d -m 700 /srv/backup/state && sudo tee /srv/backup/state/$(basename "$out") > /dev/null && sudo sh -c 'cd /srv/backup/state && ls -1t | tail -n +11 | xargs -r rm --'" < "$out"
  echo "백업 VM에도 저장: $host:/srv/backup/state/ (최근 10개)"
fi
