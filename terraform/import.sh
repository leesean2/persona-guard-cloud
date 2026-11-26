#!/usr/bin/env bash
# 인증 정보를 불러와 plan을 실행한다. 기존 리소스 가져오기는 imports.tf의 import 블록이 맡는다.
# 기존 VM의 추가 NIC는 import가 안 되므로 manage_extra_nics=false로 둔다.
set -euo pipefail
cd "$(dirname "$0")"
set -a; . ./.env.cloudstack; set +a
terraform plan -no-color -var manage_extra_nics=false "$@"
