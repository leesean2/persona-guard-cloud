output "public_ip" {
  value = cloudstack_network.tier["dmz"].source_nat_ip_address
}

output "analyst_url" {
  value = "https://${cloudstack_network.tier["dmz"].source_nat_ip_address}/analyst"
}

output "ssh" {
  value = {
    edge           = "ssh ubuntu@${cloudstack_network.tier["dmz"].source_nat_ip_address}"
    app            = "ssh -J ubuntu@${cloudstack_network.tier["dmz"].source_nat_ip_address} ubuntu@${local.ip.app_app[0]}"
    ops            = "ssh -J ubuntu@${cloudstack_network.tier["dmz"].source_nat_ip_address} ubuntu@${local.ip.ops_app}"
    db             = "ssh -J ubuntu@${cloudstack_network.tier["dmz"].source_nat_ip_address},ubuntu@${local.ip.ops_app} ubuntu@${local.ip.db1}"
    grafana_tunnel = "ssh -J ubuntu@${cloudstack_network.tier["dmz"].source_nat_ip_address} -L 3000:${local.ip.ops_app}:3000 ubuntu@${local.ip.ops_app}"
  }
}

# Mint tokens: powershell -ExecutionPolicy Bypass -File ./manual/mint-tokens.ps1 -State terraform.tfstate
output "jwt_secret" {
  value     = random_password.jwt.result
  sensitive = true
}

output "grafana_admin_password" {
  value     = random_password.grafana.result
  sensitive = true
}
