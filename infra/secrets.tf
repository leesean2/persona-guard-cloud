# Generated once and kept in the Terraform state. The state therefore holds secrets in plain text:
# keep terraform.tfstate off git and off synced folders.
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
