output "cidr" {
  value = local.cidr
}

output "ip" {
  value = local.ip
}

# Plain-text cloud-init scripts by VM name (edge-01, app-01, app-02, db-01, db-02, ops-01).
output "user_data" {
  sensitive = true
  value = {
    "edge-01" = local.user_data_by_role.edge
    "app-01"  = local.user_data_by_role.app[0]
    "app-02"  = local.user_data_by_role.app[1]
    "db-01"   = local.user_data_by_role.db[0]
    "db-02"   = local.user_data_by_role.db[1]
    "ops-01"  = local.user_data_by_role.ops
  }
}
