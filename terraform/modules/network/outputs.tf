output "network_ids" {
  value = { for k, n in cloudstack_network.this : k => n.id }
}
