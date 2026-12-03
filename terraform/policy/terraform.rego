# persona-guard 인프라 보안 정책 (conftest, plan JSON 대상)
#   terraform show -json plan.tfplan | conftest test --policy policy -
# deny  = 위반 시 실패 (보안 1순위 요구사항)
# warn  = 통과하지만 보고 (알려진 위험, 가용성 2순위 요구사항)
package main

import rego.v1

# ---- 요구사항 값 ----------------------------------------------------------
public_ports := {"443", "22"} # 공인 IP에서 열 수 있는 포트
egress_ports := {"443", "123"} # 네트워크 밖으로 나갈 수 있는 포트 (평문 HTTP 80 금지)
world := {"0.0.0.0/0", "::/0"}

# 계층(네트워크 키)별로 붙을 수 있는 VM 이름 접두사
allowed_tier := {
	"dmz": {"edge"},
	"app": {"edge", "app", "ops"},
	"db": {"app", "ops", "db"},
}

# ---- 입력 정리 -------------------------------------------------------------
resources := [r |
	some r in input.resource_changes
	not "delete" in r.change.actions
]

after(r) := r.change.after

of_type(t) := [r | some r in resources; r.type == t]

# module.vm["app-01"]... -> "app-01"
vm_name(addr) := name if {
	m := regex.find_all_string_submatch_n(`module\.vm\["([^"]+)"\]`, addr, 1)
	name := m[0][1]
}

prefix(name) := split(name, "-")[0]

# 네트워크 키(dmz/app/db)와 실제 ID 대응. 새로 구축할 때는 ID가 아직 없으므로 주소를 함께 쓴다.
net_key_by_id[after(r).id] := k if {
	some r in of_type("cloudstack_network")
	after(r).id
	k := trim_prefix(after(r).name, "pg-")
}

net_cidr[k] := after(r).cidr if {
	some r in of_type("cloudstack_network")
	k := trim_prefix(after(r).name, "pg-")
}

# VM이 붙는 네트워크: 기본 NIC + 추가 NIC
vm_tier contains [name, k] if {
	some r in of_type("cloudstack_instance")
	name := after(r).name
	k := net_key_by_id[after(r).network_id]
}

vm_tier contains [name, k] if {
	some r in of_type("cloudstack_nic")
	name := vm_name(r.address)
	m := regex.find_all_string_submatch_n(`extra\["([^"]+)"\]`, r.address, 1)
	k := m[0][1]
}

edge_vm_ids contains after(r).id if {
	some r in of_type("cloudstack_instance")
	prefix(after(r).name) == "edge"
	after(r).id
}

# ---- deny: VM·NIC·디스크 삭제 (2026-12-02 사고) ------------------------------
# 운영 VM과 그 안의 데이터를 지우는 plan은 통과시키지 않는다. 교체(replace)도 삭제를 포함한다.
# 정말 다시 만들어야 하면 이 규칙을 고치는 커밋을 따로 만들어 리뷰를 거친다.
protected_types := {"cloudstack_instance", "cloudstack_nic", "cloudstack_disk"}

deny contains msg if {
	some r in input.resource_changes
	r.type in protected_types
	"delete" in r.change.actions
	msg := sprintf("%s: 삭제(또는 교체) 계획 - 운영 VM·NIC·디스크는 지우지 않는다", [r.address])
}

# ---- deny: 공인 IP 방화벽 -------------------------------------------------
deny contains msg if {
	some r in of_type("cloudstack_firewall")
	some rule in after(r).rule
	some c in rule.cidr_list
	c in world
	msg := sprintf("%s: 공인 IP 포트 %v가 인터넷 전체(%s)에 열려 있음", [r.address, rule.ports, c])
}

deny contains msg if {
	some r in of_type("cloudstack_firewall")
	some rule in after(r).rule
	rule.protocol != "tcp"
	msg := sprintf("%s: 공인 IP에 tcp 외 프로토콜(%s) 허용", [r.address, rule.protocol])
}

deny contains msg if {
	some r in of_type("cloudstack_firewall")
	some rule in after(r).rule
	some p in rule.ports
	not p in public_ports
	msg := sprintf("%s: 공인 IP에 허용 목록 밖 포트 %s", [r.address, p])
}

# ---- deny: 포트 포워딩 ------------------------------------------------------
deny contains msg if {
	some r in of_type("cloudstack_port_forward")
	some f in after(r).forward
	not sprintf("%d", [f.public_port]) in public_ports
	msg := sprintf("%s: 허용 목록 밖 공인 포트 %d 포워딩", [r.address, f.public_port])
}

deny contains msg if {
	some r in of_type("cloudstack_port_forward")
	some f in after(r).forward
	f.virtual_machine_id
	count(edge_vm_ids) > 0
	not f.virtual_machine_id in edge_vm_ids
	msg := sprintf("%s: edge가 아닌 VM(%s)으로 포트 포워딩", [r.address, f.virtual_machine_id])
}

deny contains msg if {
	some r in of_type("cloudstack_static_nat")
	msg := sprintf("%s: static NAT은 VM 전체를 공인 IP에 노출하므로 금지", [r.address])
}

# ---- deny: egress -----------------------------------------------------------
deny contains msg if {
	some r in of_type("cloudstack_egress_firewall")
	some rule in after(r).rule
	lower(rule.protocol) in {"all", "icmp"}
	msg := sprintf("%s: egress에 %s 프로토콜 전체 허용", [r.address, rule.protocol])
}

deny contains msg if {
	some r in of_type("cloudstack_egress_firewall")
	some rule in after(r).rule
	some p in rule.ports
	not p in egress_ports
	msg := sprintf("%s: egress 허용 목록 밖 포트 %s", [r.address, p])
}

deny contains msg if {
	some r in of_type("cloudstack_egress_firewall")
	m := regex.find_all_string_submatch_n(`this\["([^"]+)"\]`, r.address, 1)
	k := m[0][1]
	some rule in after(r).rule
	some c in rule.cidr_list
	not net.cidr_contains(net_cidr[k], c)
	msg := sprintf("%s: egress 출발지 %s가 네트워크 %s(%s) 밖", [r.address, c, k, net_cidr[k]])
}

deny contains msg if {
	some r in of_type("cloudstack_egress_firewall")
	contains(r.address, `this["db"]`)
	some rule in after(r).rule
	lower(rule.protocol) == "tcp"
	msg := sprintf("%s: db 계층의 TCP egress(%v) 금지 (업데이트 때만 임시 허용)", [r.address, rule.ports])
}

warn contains msg if {
	some r in of_type("cloudstack_egress_firewall")
	some rule in after(r).rule
	some c in rule.cidr_list
	not endswith(c, "/32")
	msg := sprintf("%s: egress 출발지 %s가 호스트(/32)가 아닌 대역", [r.address, c])
}

# ---- deny: 계층 분리 ---------------------------------------------------------
deny contains msg if {
	some [name, k] in vm_tier
	not prefix(name) in allowed_tier[k]
	msg := sprintf("VM %s가 허용되지 않은 계층 네트워크 %s에 연결됨", [name, k])
}

# ---- warn -------------------------------------------------------------------
warn contains msg if {
	some r in of_type("cloudstack_firewall")
	some rule in after(r).rule
	"22" in rule.ports
	msg := sprintf("%s: SSH(22)가 공인 IP로 열려 있음 (출발지 %v)", [r.address, rule.cidr_list])
}

warn contains msg if {
	some r in of_type("cloudstack_egress_firewall")
	some rule in after(r).rule
	count(rule.dest_cidr_list) == 0
	msg := sprintf("%s: egress 포트 %v의 목적지가 제한되지 않음", [r.address, rule.ports])
}

no_affinity(r) if object.get(after(r), "affinity_group_names", null) == null

no_affinity(r) if count(after(r).affinity_group_names) == 0

warn contains msg if {
	some r in of_type("cloudstack_instance")
	prefix(after(r).name) in {"app", "db"}
	no_affinity(r)
	msg := sprintf("%s: anti-affinity 그룹 없음 (같은 호스트 장애에 함께 영향)", [after(r).name])
}
