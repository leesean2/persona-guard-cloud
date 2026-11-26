# Six VMs, 8 vCPU / 16 GB / 6 volumes / 120 GiB in total: exactly the account limits for CPU,
# memory and primary storage (the template's root disk is fixed at 20 GB).
#
#   edge-01  Medium  dmz (+app)   HAProxy, rdap-relay, alert-relay
#   app-01   Small   app (+db)    persona-guard
#   app-02   Small   app (+db)    persona-guard
#   db-01    Medium  db           PostgreSQL primary
#   db-02    Small   db           PostgreSQL standby
#   ops-01   Small   app (+db)    Prometheus, Grafana

resource "cloudstack_ssh_keypair" "ops" {
  name       = "persona-guard"
  public_key = trimspace(var.ssh_public_key)
}

locals {
  slack_enabled = var.slack_webhook_url != ""


}

locals {
  # Rendered once (in modules/bootstrap) so the instances and the replace triggers below see the
  # same value.
  user_data = {
    edge = base64encode(module.bootstrap.user_data["edge-01"])
    app  = [for n in ["app-01", "app-02"] : base64encode(module.bootstrap.user_data[n])]
    db   = [for n in ["db-01", "db-02"] : base64encode(module.bootstrap.user_data[n])]
    ops  = base64encode(module.bootstrap.user_data["ops-01"])
  }
}

# CloudStack applies a changed user_data by stop/update/start, but cloud-init runs the scripts
# only on an instance's first boot, so the change would never take effect. Replace the VM
# instead whenever its rendered bootstrap script changes.
resource "terraform_data" "user_data" {
  for_each = {
    edge  = local.user_data.edge
    app-0 = local.user_data.app[0]
    app-1 = local.user_data.app[1]
    db-0  = local.user_data.db[0]
    db-1  = local.user_data.db[1]
    ops   = local.user_data.ops
  }
  input = sha256(each.value)
}

# --- edge-01 -------------------------------------------------------------------------------
resource "cloudstack_instance" "edge" {
  name             = "edge-01"
  service_offering = var.offering_medium
  template         = var.template
  zone             = var.zone
  network_id       = cloudstack_network.tier["dmz"].id
  ip_address       = local.ip.edge_dmz
  keypair          = cloudstack_ssh_keypair.ops.name
  expunge          = true

  user_data = local.user_data.edge

  # Egress rules first: the bootstrap script needs apt and the registries right away.
  depends_on = [cloudstack_egress_firewall.tier]

  lifecycle {
    replace_triggered_by = [terraform_data.user_data["edge"]]
  }
}

resource "cloudstack_nic" "edge_app" {
  network_id         = cloudstack_network.tier["app"].id
  ip_address         = local.ip.edge_app
  virtual_machine_id = cloudstack_instance.edge.id
}

# --- app-01, app-02 --------------------------------------------------------------------------
resource "cloudstack_instance" "app" {
  count            = 2
  name             = "app-0${count.index + 1}"
  service_offering = var.offering_small
  template         = var.template
  zone             = var.zone
  network_id       = cloudstack_network.tier["app"].id
  ip_address       = local.ip.app_app[count.index]
  keypair          = cloudstack_ssh_keypair.ops.name
  expunge          = true

  user_data = local.user_data.app[count.index]

  # Egress rules first: the bootstrap script needs apt and the registries right away.
  depends_on = [cloudstack_egress_firewall.tier]

  lifecycle {
    replace_triggered_by = [terraform_data.user_data["app-${count.index}"]]
  }
}

resource "cloudstack_nic" "app_db" {
  count              = 2
  network_id         = cloudstack_network.tier["db"].id
  ip_address         = local.ip.app_db[count.index]
  virtual_machine_id = cloudstack_instance.app[count.index].id
}

# --- db-01 (primary), db-02 (standby) -------------------------------------------------------
resource "cloudstack_instance" "db" {
  count            = 2
  name             = "db-0${count.index + 1}"
  service_offering = count.index == 0 ? var.offering_medium : var.offering_small
  template         = var.template
  zone             = var.zone
  network_id       = cloudstack_network.tier["db"].id
  ip_address       = count.index == 0 ? local.ip.db1 : local.ip.db2
  keypair          = cloudstack_ssh_keypair.ops.name
  expunge          = true

  user_data = local.user_data.db[count.index]

  # Egress rules first: the bootstrap script needs apt and the registries right away.
  depends_on = [cloudstack_egress_firewall.tier]

  lifecycle {
    replace_triggered_by = [terraform_data.user_data["db-${count.index}"]]
  }
}

# --- ops-01 ----------------------------------------------------------------------------------
resource "cloudstack_instance" "ops" {
  name             = "ops-01"
  service_offering = var.offering_small
  template         = var.template
  zone             = var.zone
  network_id       = cloudstack_network.tier["app"].id
  ip_address       = local.ip.ops_app
  keypair          = cloudstack_ssh_keypair.ops.name
  expunge          = true

  user_data = local.user_data.ops

  # Egress rules first: the bootstrap script needs apt and the registries right away.
  depends_on = [cloudstack_egress_firewall.tier]

  lifecycle {
    replace_triggered_by = [terraform_data.user_data["ops"]]
  }
}

resource "cloudstack_nic" "ops_db" {
  network_id         = cloudstack_network.tier["db"].id
  ip_address         = local.ip.ops_db
  virtual_machine_id = cloudstack_instance.ops.id
}
