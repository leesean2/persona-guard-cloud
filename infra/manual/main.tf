# Console path: Solid Cloud gives this account no API keys, so Terraform cannot create the
# CloudStack resources. They are created in the web console instead (see README.md here), and
# this configuration only renders what goes inside the VMs: one cloud-init script per VM, from
# the same modules/bootstrap the API path uses. Nothing here talks to CloudStack.
#
#   terraform init && terraform apply -var-file=manual.tfvars
#   -> out/<vm>.userdata.sh  (paste into "Userdata" when creating that VM)
#
# The state and out/ hold the database, replication, JWT and Grafana secrets in plain text:
# keep this folder off git and off synced folders (OneDrive).

terraform {
  required_version = ">= 1.6"
  required_providers {
    random = {
      source  = "hashicorp/random"
      version = "~> 3.6"
    }
    local = {
      source  = "hashicorp/local"
      version = "~> 2.5"
    }
  }
}

variable "public_ip" {
  type        = string
  description = "Source NAT IP of the pg-dmz network, shown in the console after the network is created."
  validation {
    condition     = can(cidrhost("${var.public_ip}/32", 0))
    error_message = "public_ip must be an IPv4 address, e.g. 10.0.1.23."
  }
}
variable "admin_cidr" {
  type    = string
  default = "10.0.0.0/16"
}
variable "ssh_public_key" {
  type        = string
  description = "Public key (one line, ssh-ed25519 ... or ssh-rsa ...) installed for the ubuntu user."
}
variable "image_tag" {
  type        = string
  description = "Commit SHA on main whose images the publish workflow pushed to GHCR."
}
variable "ghcr_owner" {
  type    = string
  default = "leesean2"
}
variable "ghcr_user" {
  type    = string
  default = "leesean2"
}
variable "ghcr_token" {
  type        = string
  sensitive   = true
  default     = ""
  description = "read:packages token; leave empty when both packages are public."
}
variable "slack_webhook_url" {
  type      = string
  sensitive = true
  default   = ""
}
variable "ops_slack_webhook_url" {
  type        = string
  sensitive   = true
  default     = ""
  description = "Webhook of the Slack operations channel (DB/VM alerts). Empty = no infrastructure alerts."
}
variable "db_primary" {
  type        = string
  default     = "db-01"
  description = "Current primary DB node (db-01 or db-02); see docs/availability.md 4.3."
}
variable "alert_detail" {
  type    = string
  default = "reasons"
  validation {
    condition     = contains(["minimal", "reasons"], var.alert_detail)
    error_message = "alert_detail must be minimal or reasons."
  }
}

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
  source                = "../modules/bootstrap"
  public_ip             = var.public_ip
  admin_cidr            = var.admin_cidr
  ssh_public_key        = var.ssh_public_key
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
}

resource "local_sensitive_file" "user_data" {
  for_each        = nonsensitive(toset(keys(module.bootstrap.user_data)))
  filename        = "${path.module}/out/${each.key}.userdata.sh"
  content         = module.bootstrap.user_data[each.key]
  file_permission = "0600"
}

# What to create in the console for each VM (the README walks through it).
output "vms" {
  value = {
    "edge-01" = { offering = "Medium", nic1 = "pg-dmz ${module.bootstrap.ip.edge_dmz}", nic2 = "pg-app ${module.bootstrap.ip.edge_app}" }
    "app-01"  = { offering = "Small", nic1 = "pg-app ${module.bootstrap.ip.app_app[0]}", nic2 = "pg-db ${module.bootstrap.ip.app_db[0]}" }
    "app-02"  = { offering = "Small", nic1 = "pg-app ${module.bootstrap.ip.app_app[1]}", nic2 = "pg-db ${module.bootstrap.ip.app_db[1]}" }
    "db-01"   = { offering = "Medium", nic1 = "pg-db ${module.bootstrap.ip.db1}", nic2 = "-" }
    "db-02"   = { offering = "Small", nic1 = "pg-db ${module.bootstrap.ip.db2}", nic2 = "-" }
    "ops-01"  = { offering = "Small", nic1 = "pg-app ${module.bootstrap.ip.ops_app}", nic2 = "pg-db ${module.bootstrap.ip.ops_db}" }
  }
}

output "analyst_url" {
  value = "https://${var.public_ip}/analyst"
}

# terraform output -raw jwt_secret  (to mint analyst tokens)
output "jwt_secret" {
  value     = random_password.jwt.result
  sensitive = true
}
output "grafana_admin_password" {
  value     = random_password.grafana.result
  sensitive = true
}
