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

output "app_source_nat_ip" {
  description = "app 계층이 밖으로 나갈 때의 주소 (백업 VM이 443을 이 주소에서만 받는다)"
  value       = data.cloudstack_ipaddress.app.ip_address
}

output "offsite_public_key" {
  description = "ops-01의 백업 전송 키 (terraform-backup/이 백업 VM에 등록)"
  value       = tls_private_key.offsite.public_key_openssh
}

output "user_data_sha256" {
  description = "VM별로 지금 코드가 렌더링하는 cloud-init의 해시 (scripts/userdata_drift.py가 VM이 실제로 받은 것과 비교)"
  value       = { for k in keys(module.vm) : k => nonsensitive(sha256(trimspace(module.bootstrap.user_data[k]))) }
}
