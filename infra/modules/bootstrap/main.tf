# Address plan and per-VM bootstrap scripts (cloud-init user data), shared by
#   terraform/     Terraform creates the CloudStack resources and passes these as user data (bootstrap.tf);
#   infra/manual/  the resources are created in the console and these are pasted as user data.
# Keeping one copy means the two ways can never bootstrap different VMs.

locals {
  cidr = {
    dmz = "172.16.1.0/24"
    app = "172.16.2.0/24"
    db  = "172.16.3.0/24"
  }

  ip = {
    edge_dmz = cidrhost(local.cidr.dmz, 10)
    edge_app = cidrhost(local.cidr.app, 10)
    app_app  = [cidrhost(local.cidr.app, 11), cidrhost(local.cidr.app, 12)]
    app_db   = [cidrhost(local.cidr.db, 21), cidrhost(local.cidr.db, 22)]
    ops_app  = cidrhost(local.cidr.app, 20)
    ops_db   = cidrhost(local.cidr.db, 20)
    db1      = cidrhost(local.cidr.db, 10)
    db2      = cidrhost(local.cidr.db, 11)
  }

  common = {
    ssh_public_key = trimspace(var.ssh_public_key)
    ghcr_user      = var.ghcr_user
    ghcr_token     = var.ghcr_token
  }
  slack_enabled = var.slack_webhook_url != ""
  # Infrastructure alerts (Prometheus -> Alertmanager on ops-01 -> ops-alert-relay on edge -> the
  # operations channel). A relay of their own, so detection alerts and infrastructure alerts
  # cannot end up in each other's channel.
  ops_alerts_enabled = var.ops_slack_webhook_url != ""
  offsite_enabled    = var.offsite_host != ""

  # The DB roles: which node the apps write to and which one replicates from it.
  db_primary_ip = var.db_primary == "db-01" ? local.ip.db1 : local.ip.db2
  db_standby_ip = var.db_primary == "db-01" ? local.ip.db2 : local.ip.db1

  # Who may open which port on which role (nftables input rules).
  nft = {
    edge = <<-EOT
      ip saddr ${var.admin_cidr} tcp dport { 22, 443 } accept
      ip saddr { ${join(", ", local.ip.app_app)} } tcp dport { 8081, 8082 } accept
      ip saddr ${local.ip.ops_app} tcp dport { 8083, 8405, 9100 } accept
    EOT
    app  = <<-EOT
      ip saddr ${local.ip.edge_app} tcp dport { 22, 8080 } accept
      ip saddr ${local.ip.ops_app} tcp dport { 22, 9100 } accept
    EOT
    db   = <<-EOT
      ip saddr { ${join(", ", concat(local.ip.app_db, [local.ip.db1, local.ip.db2]))} } tcp dport 5432 accept
      ip saddr ${local.ip.ops_db} tcp dport { 22, 9100, 9187 } accept
    EOT
    ops  = <<-EOT
      ip saddr ${local.ip.edge_app} tcp dport { 22, 3000 } accept
    EOT
  }
}

locals {
  user_data_by_role = {
    edge = (join("\n", [
      templatefile("${path.module}/../../cloud-init/base.sh.tftpl", merge(local.common, {
        hostname  = "edge-01"
        second_ip = local.ip.edge_app
        nft_rules = local.nft.edge
      })),
      templatefile("${path.module}/../../cloud-init/edge.sh.tftpl", {
        public_ip             = var.public_ip
        haproxy_cfg           = trimsuffix(templatefile("${path.module}/../../haproxy.cfg.tftpl", { app_ips = local.ip.app_app }), "\n")
        relay_image           = var.relay_image
        slack_enabled         = local.slack_enabled
        slack_webhook_url     = var.slack_webhook_url
        ops_alerts_enabled    = local.ops_alerts_enabled
        ops_slack_webhook_url = var.ops_slack_webhook_url
      }),
    ]))
    app = [for i in range(2) : (join("\n", [
      templatefile("${path.module}/../../cloud-init/base.sh.tftpl", merge(local.common, {
        hostname  = "app-0${i + 1}"
        second_ip = local.ip.app_db[i]
        nft_rules = local.nft.app
      })),
      templatefile("${path.module}/../../cloud-init/app.sh.tftpl", {
        image         = var.image
        db_host       = local.db_primary_ip
        db_password   = var.db_password
        jwt_secret    = var.jwt_secret
        relay_host    = local.ip.edge_app
        slack_enabled = local.slack_enabled
        alert_detail  = var.alert_detail
      }),
    ]))]
    db = [for i in range(2) : (join("\n", [
      templatefile("${path.module}/../../cloud-init/base.sh.tftpl", merge(local.common, {
        hostname  = "db-0${i + 1}"
        second_ip = ""
        nft_rules = local.nft.db
      })),
      templatefile("${path.module}/../../cloud-init/db.sh.tftpl", {
        primary              = "db-0${i + 1}" == var.db_primary
        primary_ip           = local.db_primary_ip
        standby_ip           = local.db_standby_ip
        db_password          = var.db_password
        replication_password = var.replication_password
        offsite_enabled      = local.offsite_enabled
        offsite_public_key   = trimspace(var.offsite_public_key)
        ops_db_ip            = local.ip.ops_db
        replication_init = trimsuffix(templatefile("${path.module}/../../pg-replication-init.sh.tftpl", {
          replication_password = var.replication_password
          replica_ips          = [local.ip.db1, local.ip.db2]
        }), "\n")
      }),
    ]))]
    ops = (join("\n", [
      templatefile("${path.module}/../../cloud-init/base.sh.tftpl", merge(local.common, {
        hostname  = "ops-01"
        second_ip = local.ip.ops_db
        nft_rules = local.nft.ops
      })),
      templatefile("${path.module}/../../cloud-init/ops.sh.tftpl", {
        ops_app_ip         = local.ip.ops_app
        grafana_password   = var.grafana_password
        ops_alerts_enabled = local.ops_alerts_enabled
        ops_relay_url      = "http://${local.ip.edge_app}:8083/hook"
        offsite_enabled    = local.offsite_enabled
        offsite_host       = var.offsite_host
        offsite_port       = var.offsite_port
        offsite_key        = trimspace(var.offsite_private_key)
        db_ips             = [local.ip.db1, local.ip.db2]
        node_targets = {
          "edge-01" = local.ip.edge_app
          "app-01"  = local.ip.app_app[0]
          "app-02"  = local.ip.app_app[1]
          "ops-01"  = "127.0.0.1"
          "db-01"   = local.ip.db1
          "db-02"   = local.ip.db2
        }
        pg_targets     = { "db-01" = local.ip.db1, "db-02" = local.ip.db2 }
        haproxy_target = "${local.ip.edge_app}:8405"
      }),
    ]))
  }
}

