output "backup_ip" {
  description = "백업 VM 주소. terraform/의 offsite_host 변수에 넣는다."
  value       = cloudstack_instance.backup.ip_address
}
