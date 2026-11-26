# --- CloudStack access (console > Accounts > your user > Generate keys) ---
variable "cs_api_url" {
  type    = string
  default = "https://dku.kloud.zone/client/api"
}
variable "cs_api_key" {
  type      = string
  sensitive = true
}
variable "cs_secret_key" {
  type      = string
  sensitive = true
}

# --- Values checked in the DKU console on 2026-11-18 ---
variable "zone" {
  type    = string
  default = "DKU"
}
variable "template" {
  type        = string
  default     = "Ubuntu_24.04"
  description = "20 GB root disk; the console does not allow a different root size."
}
variable "network_offering" {
  type    = string
  default = "DefaultIsolatedNetworkOfferingWithSourceNatService"
}
variable "offering_small" {
  type    = string
  default = "Small" # 1 vCPU / 2 GB
}
variable "offering_medium" {
  type    = string
  default = "Medium" # 2 vCPU / 4 GB
}

# --- Access ---
variable "admin_cidr" {
  type        = string
  default     = "10.0.0.0/16"
  description = "Who may reach the public IP (443, 22). The VPN client got 10.0.0.10 in testing."
}
variable "ssh_public_key" {
  type        = string
  description = "Your public key (e.g. contents of ~/.ssh/id_ed25519.pub). Same key on every VM."
}

# --- Images (pushed by .github/workflows/publish.yml) ---
variable "image_tag" {
  type        = string
  description = "Commit SHA of a main-branch build, e.g. the output of `git rev-parse HEAD`."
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
  description = "read:packages token for private GHCR packages. Leave empty if the packages are public."
}

# --- Application ---
variable "slack_webhook_url" {
  type        = string
  sensitive   = true
  default     = ""
  description = "Slack incoming webhook. Empty = alerts stay in the outbox (no delivery)."
}
variable "ops_slack_webhook_url" {
  type        = string
  sensitive   = true
  default     = ""
  description = "Slack incoming webhook of the operations channel (DB and VM alerts). Empty = no infrastructure alerts."
}
variable "alert_detail" {
  type    = string
  default = "reasons" # minimal | reasons. Do not use full: it would send report text to Slack.
  validation {
    condition     = contains(["minimal", "reasons"], var.alert_detail)
    error_message = "alert_detail must be minimal or reasons (full would send report text to an external SaaS)."
  }
}
