output "id" {
  value = cloudstack_instance.this.id
}

output "private_ips" {
  value = merge(
    { primary = var.ip_address },
    { for k, n in var.extra_nics : k => n.ip_address }
  )
}
