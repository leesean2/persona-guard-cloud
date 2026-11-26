resource "cloudstack_instance" "this" {
  name                 = var.name
  display_name         = var.name
  zone                 = var.zone
  template             = var.template
  service_offering     = var.service_offering
  network_id           = var.network_id
  ip_address           = var.ip_address
  keypair              = var.keypair
  user_data            = var.user_data
  affinity_group_names = var.affinity_group_names
  expunge              = var.expunge

  # 이미 떠 있는 VM(콘솔에서 만든 것)을 import한 뒤 user_data나 키페어 때문에
  # 재생성되지 않게 한다. 새로 만들 때는 두 값 모두 정상적으로 적용된다.
  lifecycle {
    ignore_changes = [user_data, keypair]
  }
}

resource "cloudstack_nic" "extra" {
  for_each = var.extra_nics

  network_id         = each.value.network_id
  ip_address         = each.value.ip_address
  virtual_machine_id = cloudstack_instance.this.id
}
