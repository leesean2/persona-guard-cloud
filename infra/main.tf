# The address plan and the cloud-init scripts live in modules/bootstrap (shared with infra/manual).
# Every IP is fixed there, so no VM has to exist before another one's configuration can be rendered.
locals {
  cidr = module.bootstrap.cidr
  ip   = module.bootstrap.ip

  image       = "ghcr.io/${var.ghcr_owner}/persona-guard:${var.image_tag}"
  relay_image = "ghcr.io/${var.ghcr_owner}/persona-guard-relay:${var.image_tag}"
}


module "bootstrap" {
  source                = "./modules/bootstrap"
  public_ip             = cloudstack_network.tier["dmz"].source_nat_ip_address
  admin_cidr            = var.admin_cidr
  ssh_public_key        = var.ssh_public_key
  ghcr_user             = var.ghcr_user
  ghcr_token            = var.ghcr_token
  image                 = local.image
  relay_image           = local.relay_image
  slack_webhook_url     = var.slack_webhook_url
  ops_slack_webhook_url = var.ops_slack_webhook_url
  alert_detail          = var.alert_detail
  db_password           = random_password.db.result
  replication_password  = random_password.replication.result
  jwt_secret            = random_password.jwt.result
  grafana_password      = random_password.grafana.result
}
