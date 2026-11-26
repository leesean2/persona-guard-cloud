resource "cloudstack_network" "this" {
  for_each = var.networks

  name             = "pg-${each.key}"
  cidr             = each.value.cidr
  gateway          = cidrhost(each.value.cidr, 1)
  network_offering = var.network_offering
  zone             = var.zone
}

# 기본 egress 정책은 Deny이고, 허용 목록만 코드로 관리한다.
#
# managed = false인 이유: 프로바이더 v0.7.0의 cloudstack_egress_firewall은 managed = true일 때
# 코드에 없는 규칙을 상태에 담다가 플러그인이 비정상 종료된다(cidr_list에 집합 대신 문자열을 넣는 버그,
# resource_cloudstack_egress_firewall.go의 dummy rule). 그래서 Terraform은 자기 규칙만 관리하고,
# 코드 밖에서 생긴 규칙은 plan에 나오지 않으므로 별도 점검이 필요하다(README 참고).
#
# 출발지를 네트워크 CIDR 그대로(/24)가 아니라 절반씩(/25 두 개) 적는 이유:
# CloudStack은 같은 출발지·포트의 규칙을 중복으로 거부한다("conflicts with rule").
# 콘솔에서 만든 /24 규칙을 지우기 전에 같은 범위의 새 규칙을 먼저 만들어야
# 이관하는 동안 허용 규칙이 비지 않으므로, 범위는 같고 표현만 다른 /25 두 개를 쓴다.
locals {
  egress_sources = {
    for k, n in var.networks : k => [cidrsubnet(n.cidr, 1, 0), cidrsubnet(n.cidr, 1, 1)]
  }
}

resource "cloudstack_egress_firewall" "this" {
  for_each = var.networks

  network_id = cloudstack_network.this[each.key].id
  managed    = false

  # 현재 규칙: 출발지를 VM 주소(/32)로, 포트를 계층별 목록으로 제한
  dynamic "rule" {
    for_each = length(var.egress[each.key].udp) > 0 ? [1] : []
    content {
      cidr_list = var.egress_hosts[each.key]
      protocol  = "udp"
      ports     = var.egress[each.key].udp
    }
  }

  dynamic "rule" {
    for_each = length(var.egress[each.key].tcp) > 0 ? [1] : []
    content {
      cidr_list = var.egress_hosts[each.key]
      protocol  = "tcp"
      ports     = var.egress[each.key].tcp
    }
  }

  # 이관용 이전 규칙. 새 규칙이 생긴 뒤 legacy_egress = false로 지운다.
  dynamic "rule" {
    for_each = var.legacy_egress ? [1] : []
    content {
      cidr_list = local.egress_sources[each.key]
      protocol  = "udp"
      ports     = ["123"]
    }
  }

  dynamic "rule" {
    for_each = var.legacy_egress ? [1] : []
    content {
      cidr_list = local.egress_sources[each.key]
      protocol  = "tcp"
      ports     = ["80", "443"]
    }
  }
}
