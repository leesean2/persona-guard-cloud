# VM 안의 설치(cloud-init): 앱, DB 복제, HAProxy, relay, 모니터링, 백업.
# 콘솔 경로(infra/manual)와 같은 infra/modules/bootstrap을 써서 두 경로가 다른 VM을 만들 수 없다.
#
# - image_tag가 비어 있으면 user_data를 넣지 않는다(빈 Ubuntu). 새로 구축할 때는 main 커밋 SHA를 준다.
# - import한 기존 VM은 modules/vm의 ignore_changes 때문에 영향이 없다(새로 만들 때만 적용).
# - 비밀값(DB·복제·JWT·Grafana)은 상태 파일에 평문으로 남는다. 상태 파일을 공유·제출하지 않는 이유다.
# - edge 인증서: 공인 IP는 VM이 생긴 뒤에야 정해지므로 user_data에 넣을 수 없다(순환 참조).
#   edge는 임시 자체 서명 인증서로 뜨고, apply 뒤 scripts/deploy-edge-cert.sh가 tls.tf의 인증서로 바꾼다.

resource "random_password" "db" {
  length  = 32
  special = false
}

resource "random_password" "replication" {
  length  = 32
  special = false
}

resource "random_password" "jwt" {
  length  = 48
  special = false
}

resource "random_password" "grafana" {
  length  = 24
  special = false
}

module "bootstrap" {
  source = "../infra/modules/bootstrap"

  public_ip             = ""
  admin_cidr            = var.admin_cidr
  ssh_public_key        = var.ssh_public_key == null ? "" : var.ssh_public_key
  ghcr_user             = var.ghcr_user
  ghcr_token            = var.ghcr_token
  image                 = "ghcr.io/${var.ghcr_owner}/persona-guard:${var.image_tag}"
  relay_image           = "ghcr.io/${var.ghcr_owner}/persona-guard-relay:${var.image_tag}"
  slack_webhook_url     = var.slack_webhook_url
  ops_slack_webhook_url = var.ops_slack_webhook_url
  alert_detail          = var.alert_detail
  db_primary            = var.db_primary
  db_password           = random_password.db.result
  replication_password  = random_password.replication.result
  jwt_secret            = random_password.jwt.result
  grafana_password      = random_password.grafana.result
  offsite_host          = var.offsite_host
  offsite_private_key   = tls_private_key.offsite.private_key_openssh
  offsite_public_key    = tls_private_key.offsite.public_key_openssh
}

# ops-01's key for the off-account backup copy: reads the newest dump on the DB nodes and uploads it
# to the backup VM (terraform-backup/). Each side accepts this key for that one command only.
resource "tls_private_key" "offsite" {
  algorithm = "ED25519"
}
