# conftest verify --policy policy
package main

import rego.v1

mknet(k, id, cidr) := {"address": sprintf("module.network.cloudstack_network.this[\"%s\"]", [k]), "type": "cloudstack_network", "change": {"actions": ["no-op"], "after": {"id": id, "name": sprintf("pg-%s", [k]), "cidr": cidr}}}

vm(name, netid, id) := {"address": sprintf("module.vm[\"%s\"].cloudstack_instance.this", [name]), "type": "cloudstack_instance", "change": {"actions": ["no-op"], "after": {"id": id, "name": name, "network_id": netid, "affinity_group_names": ["g"]}}}

base := [
	mknet("dmz", "n1", "172.16.1.0/24"),
	mknet("app", "n2", "172.16.2.0/24"),
	mknet("db", "n3", "172.16.3.0/24"),
	vm("edge-01", "n1", "v-edge"),
	vm("db-01", "n3", "v-db"),
]

with_res(extra) := {"resource_changes": array.concat(base, extra)}

fw(rules) := {"address": "module.ingress.cloudstack_firewall.this", "type": "cloudstack_firewall", "change": {"actions": ["create"], "after": {"rule": rules}}}

egress(k, rules) := {"address": sprintf("module.network.cloudstack_egress_firewall.this[\"%s\"]", [k]), "type": "cloudstack_egress_firewall", "change": {"actions": ["create"], "after": {"rule": rules}}}

pf(port, vmid) := {"address": "module.ingress.cloudstack_port_forward.this", "type": "cloudstack_port_forward", "change": {"actions": ["create"], "after": {"forward": [{"public_port": port, "virtual_machine_id": vmid}]}}}

test_current_shape_passes if {
	count(deny) == 0 with input as with_res([
		fw([{"cidr_list": ["10.0.0.0/17"], "protocol": "tcp", "ports": ["443"]}]),
		egress("db", [{"cidr_list": ["172.16.3.10/32"], "protocol": "udp", "ports": ["123"], "dest_cidr_list": []}]),
		pf(443, "v-edge"),
	])
}

test_world_open_firewall_denied if {
	count(deny) > 0 with input as with_res([fw([{"cidr_list": ["0.0.0.0/0"], "protocol": "tcp", "ports": ["443"]}])])
}

test_db_port_on_public_ip_denied if {
	count(deny) > 0 with input as with_res([fw([{"cidr_list": ["10.0.0.0/17"], "protocol": "tcp", "ports": ["5432"]}])])
}

test_port_forward_to_db_denied if {
	count(deny) > 0 with input as with_res([pf(443, "v-db")])
}

test_static_nat_denied if {
	count(deny) > 0 with input as with_res([{"address": "cloudstack_static_nat.x", "type": "cloudstack_static_nat", "change": {"actions": ["create"], "after": {}}}])
}

test_egress_all_protocol_denied if {
	count(deny) > 0 with input as with_res([egress("db", [{"cidr_list": ["172.16.3.0/24"], "protocol": "all", "ports": [], "dest_cidr_list": []}])])
}

test_egress_unlisted_port_denied if {
	count(deny) > 0 with input as with_res([egress("db", [{"cidr_list": ["172.16.3.0/24"], "protocol": "tcp", "ports": ["5432"], "dest_cidr_list": []}])])
}

test_egress_source_outside_network_denied if {
	count(deny) > 0 with input as with_res([egress("db", [{"cidr_list": ["10.0.0.0/8"], "protocol": "tcp", "ports": ["443"], "dest_cidr_list": []}])])
}

test_db_vm_on_dmz_denied if {
	count(deny) > 0 with input as with_res([vm("db-09", "n1", "v-x")])
}

test_db_nic_on_dmz_denied if {
	count(deny) > 0 with input as with_res([{"address": "module.vm[\"db-01\"].cloudstack_nic.extra[\"dmz\"]", "type": "cloudstack_nic", "change": {"actions": ["create"], "after": {}}}])
}

test_egress_plain_http_denied if {
	count(deny) > 0 with input as with_res([egress("app", [{"cidr_list": ["172.16.2.11/32"], "protocol": "tcp", "ports": ["80"], "dest_cidr_list": []}])])
}

test_db_tcp_egress_denied if {
	count(deny) > 0 with input as with_res([egress("db", [{"cidr_list": ["172.16.3.10/32"], "protocol": "tcp", "ports": ["443"], "dest_cidr_list": []}])])
}

test_deleting_or_replacing_a_vm_nic_or_disk_is_denied if {
	count(deny) > 0 with input as with_res([{"address": "module.vm[\"db-01\"].cloudstack_instance.this", "type": "cloudstack_instance", "change": {"actions": ["delete"], "after": null}}])
	count(deny) > 0 with input as with_res([{"address": "module.vm[\"db-01\"].cloudstack_instance.this", "type": "cloudstack_instance", "change": {"actions": ["delete", "create"], "after": {"name": "db-01", "network_id": "n3", "affinity_group_names": ["g"]}}}])
	count(deny) > 0 with input as with_res([{"address": "module.vm[\"app-01\"].cloudstack_nic.extra[\"db\"]", "type": "cloudstack_nic", "change": {"actions": ["delete"], "after": null}}])
	count(deny) > 0 with input as with_res([{"address": "cloudstack_disk.backup", "type": "cloudstack_disk", "change": {"actions": ["delete"], "after": null}}])
}
