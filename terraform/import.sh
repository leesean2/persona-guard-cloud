#!/usr/bin/env bash
# 인증 정보를 불러와 plan을 실행한다. 기존 리소스 가져오기는 imports.tf의 import 블록이 맡는다.
# 2026-12-03 재구축 이후 추가 NIC도 Terraform이 관리한다. manage_extra_nics=false를 주면 NIC 4개가 삭제된다.
set -euo pipefail
cd "$(dirname "$0")"
set -a; . ./.env.cloudstack; set +a
terraform plan -no-color "$@"
