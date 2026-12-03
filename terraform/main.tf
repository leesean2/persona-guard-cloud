locals {
  # 계층별 격리 네트워크. 서로 라우팅되지 않으므로 계층 간 통신은 VM의 추가 NIC로만 가능하다.
  networks = {
    dmz = { cidr = "172.16.1.0/24" }
    app = { cidr = "172.16.2.0/24" }
    db  = { cidr = "172.16.3.0/24" }
  }

  # 계층별로 밖에 나갈 수 있는 포트 (기본 정책 Deny 위에 허용).
  #   dmz(edge): 443(패키지·인증서), 123(NTP)
  #   app(app, ops): 443(Slack/Mattermost 웹훅, RDAP), 123
  #   db: 123만. 처음 구축(이미지 pull)과 업데이트 때만 db_egress_https=true로 443을 잠깐 연다.
  # 80(평문 HTTP)은 어느 계층에도 열지 않는다. apt는 HTTPS 미러를 쓴다.
  egress = {
    dmz = { tcp = ["443"], udp = ["123"] }
    app = { tcp = ["443"], udp = ["123"] }
    db  = { tcp = var.db_egress_https ? ["443"] : [], udp = ["123"] }
  }

  # 밖으로 나가는 트래픽은 VM의 기본 NIC(기본 경로)로 나가므로, 그 네트워크의 egress 출발지는
  # 기본 NIC가 그 네트워크에 있는 VM 주소(/32)로만 한정한다(계층 전체 대역보다 좁음).
  egress_hosts = {
    for k in keys(local.networks) : k => sort([for name, v in local.vms : "${v.ip}/32" if v.net == k])
  }

  # 콘솔에 만들어 둔 VM 6대. extra_net/extra_ip는 두 번째 NIC(없으면 빈 문자열).
  vms = {
    edge-01 = { offering = "Medium", net = "dmz", ip = "172.16.1.10", extra_net = "app", extra_ip = "172.16.2.10", group = "" }
    app-01  = { offering = "Small", net = "app", ip = "172.16.2.11", extra_net = "db", extra_ip = "172.16.3.21", group = "app" }
    app-02  = { offering = "Small", net = "app", ip = "172.16.2.12", extra_net = "db", extra_ip = "172.16.3.22", group = "app" }
    ops-01  = { offering = "Small", net = "app", ip = "172.16.2.20", extra_net = "db", extra_ip = "172.16.3.20", group = "" }
    db-01   = { offering = "Medium", net = "db", ip = "172.16.3.10", extra_net = "", extra_ip = "", group = "db" }
    db-02   = { offering = "Small", net = "db", ip = "172.16.3.11", extra_net = "", extra_ip = "", group = "db" }
  }
}

module "network" {
  source = "./modules/network"

  zone             = var.zone
  network_offering = var.network_offering
  networks         = local.networks
  egress           = local.egress
  egress_hosts     = local.egress_hosts
  legacy_egress    = var.legacy_egress
}

resource "cloudstack_ssh_keypair" "this" {
  count      = var.ssh_public_key == null ? 0 : 1
  name       = "pg-key"
  public_key = var.ssh_public_key
}

resource "cloudstack_affinity_group" "this" {
  for_each = var.enable_anti_affinity ? toset(["app", "db"]) : toset([])

  name = "pg-${each.key}-anti-affinity"
  type = "host anti-affinity"
}

module "vm" {
  source   = "./modules/vm"
  for_each = local.vms

  name             = each.key
  zone             = var.zone
  template         = var.template
  service_offering = each.value.offering
  network_id       = module.network.network_ids[each.value.net]
  ip_address       = each.value.ip

  extra_nics = !var.manage_extra_nics ? {} : {
    for n in compact([each.value.extra_net]) : n => {
      network_id = module.network.network_ids[n]
      ip_address = each.value.extra_ip
    }
  }

  keypair = one(cloudstack_ssh_keypair.this[*].name)

  # cloud-init 설치 스크립트 (bootstrap.tf). image_tag가 없으면 빈 Ubuntu.
  user_data = var.image_tag == "" ? null : base64encode(module.bootstrap.user_data[each.key])

  affinity_group_names = [
    for g in compact([each.value.group]) : cloudstack_affinity_group.this[g].name
    if var.enable_anti_affinity
  ]
}

# dmz 네트워크의 source NAT 공인 IP. 격리 네트워크는 첫 VM이 뜰 때 IP를 받으므로 VM 생성 뒤에 조회한다.
# (네트워크 리소스의 source_nat_ip_* 속성은 import한 경우 비어 있어 쓰지 않는다)
#
# 순서는 edge-01 ID 참조로 건다. depends_on = [module.vm]이면 VM 입력(user_data 등)에 대기 중인 변경이
# 하나만 있어도 조회가 apply로 미뤄져 IP가 미정이 되고, 인증서·방화벽·포트 포워딩이 모두 교체로 잡힌다.
data "cloudstack_ipaddress" "dmz" {
  filter {
    name  = "associatednetworkid"
    value = module.vm["edge-01"].id != "" ? module.network.network_ids["dmz"] : ""
  }

  filter {
    name  = "issourcenat"
    value = "true"
  }
}

module "ingress" {
  source = "./modules/ingress"

  public_ip_id        = data.cloudstack_ipaddress.dmz.id
  edge_vm_id          = module.vm["edge-01"].id
  https_allowed_cidrs = var.https_allowed_cidrs
  ssh_allowed_cidrs   = var.ssh_allowed_cidrs
  expose_ssh          = var.expose_ssh
}

# app 계층의 source NAT 주소: ops-01이 계정 밖 백업 VM으로 보낼 때 이 주소로 나간다.
data "cloudstack_ipaddress" "app" {
  filter {
    name  = "associatednetworkid"
    value = module.network.network_ids["app"]
  }

  filter {
    name  = "issourcenat"
    value = "true"
  }
}
