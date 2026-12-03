variable "public_ip" {
  type        = string
  description = "Source NAT IP of the dmz network (the public entry point; goes into the edge certificate)."
}
variable "admin_cidr" { type = string }
variable "ssh_public_key" { type = string }
variable "ghcr_user" { type = string }
variable "ghcr_token" {
  type      = string
  sensitive = true
}
variable "image" { type = string }
variable "relay_image" { type = string }
variable "slack_webhook_url" {
  type      = string
  sensitive = true
}
variable "alert_detail" { type = string }
variable "ops_slack_webhook_url" {
  type        = string
  sensitive   = true
  default     = ""
  description = "Slack incoming webhook of the operations channel (DB and VM alerts from Prometheus). Empty = no infrastructure alerts."
}
variable "db_password" {
  type      = string
  sensitive = true
}
variable "replication_password" {
  type      = string
  sensitive = true
}
variable "jwt_secret" {
  type      = string
  sensitive = true
}
variable "grafana_password" {
  type      = string
  sensitive = true
}
variable "db_primary" {
  type        = string
  default     = "db-01"
  description = "Which DB node is the primary (db-01 or db-02). Switch after a failover so re-created VMs match the running roles."
  validation {
    condition     = contains(["db-01", "db-02"], var.db_primary)
    error_message = "db_primary must be db-01 or db-02."
  }
}

# Off-account backup copy (terraform-backup/): ops-01 pulls the newest dump from the standby and
# pushes it to the backup VM. Empty host = no off-account copy (the console path, a new account).
variable "offsite_host" {
  type        = string
  default     = ""
  description = "Backup VM address (capstone project, Shared Network). Empty = disabled."
}
variable "offsite_port" {
  type        = number
  default     = 443
  description = "Port the backup VM's sshd receives on (443: the only TCP port the app tier may send to)."
}
variable "offsite_private_key" {
  type        = string
  default     = ""
  sensitive   = true
  description = "ops-01's key for the DB nodes (dump read only) and the backup VM (upload only)."
}
variable "offsite_public_key" {
  type    = string
  default = ""
}
