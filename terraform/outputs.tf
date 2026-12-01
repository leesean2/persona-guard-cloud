output "analyst_url" {
  description = "분석가 콘솔 주소 (dmz 공인 IP)"
  value       = "https://${data.cloudstack_ipaddress.dmz.ip_address}/analyst"
}

output "vm_ids" {
  description = "VM 이름 → 인스턴스 ID"
  value       = { for k, m in module.vm : k => m.id }
}

output "edge_cert_not_after" {
  description = "edge 서버 인증서 만료 시각 (만료 30일 전부터 plan에 재발급이 나타남)"
  value       = tls_locally_signed_cert.edge.validity_end_time
}

output "public_ip" {
  description = "dmz 공인 IP (scripts/deploy-edge-cert.sh가 사용)"
  value       = data.cloudstack_ipaddress.dmz.ip_address
}
