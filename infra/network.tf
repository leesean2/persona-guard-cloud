# Three isolated networks, each with its own virtual router (VR). Isolated networks are not
# routed to each other: tiers talk only through VMs that have a NIC on both networks
# (edge: dmz+app, app/ops: app+db), and those VMs do not forward packets (docker ip-forward off).
# VRs do not count against the account's CPU/memory/instance limits (checked 2026-11-18).
resource "cloudstack_network" "tier" {
  for_each = local.cidr

  name             = "pg-${each.key}"
  display_text     = "persona-guard ${each.key}"
  cidr             = each.value
  network_offering = var.network_offering
  zone             = var.zone

  # The dmz network's source NAT IP doubles as the public entry point (port forwarding).
  source_nat_ip = each.key == "dmz"
}

# Egress default policy on these networks is Deny. Open only what provisioning needs:
# 80 (Ubuntu apt), 443 (Docker repo, GHCR, RDAP, Slack), 123/udp (NTP).
resource "cloudstack_egress_firewall" "tier" {
  for_each   = local.cidr
  network_id = cloudstack_network.tier[each.key].id

  rule {
    cidr_list = [each.value]
    protocol  = "tcp"
    ports     = ["80", "443"]
  }
  rule {
    cidr_list = [each.value]
    protocol  = "udp"
    ports     = ["123"]
  }
}

# Public entry: only HTTPS and SSH (jump host), only from the VPN/school range.
resource "cloudstack_firewall" "public" {
  ip_address_id = cloudstack_network.tier["dmz"].source_nat_ip_id

  rule {
    cidr_list = [var.admin_cidr]
    protocol  = "tcp"
    ports     = ["443", "22"]
  }
}

resource "cloudstack_port_forward" "edge" {
  ip_address_id = cloudstack_network.tier["dmz"].source_nat_ip_id

  forward {
    protocol           = "tcp"
    private_port       = 443
    public_port        = 443
    virtual_machine_id = cloudstack_instance.edge.id
  }
  forward {
    protocol           = "tcp"
    private_port       = 22
    public_port        = 22
    virtual_machine_id = cloudstack_instance.edge.id
  }
}
