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
