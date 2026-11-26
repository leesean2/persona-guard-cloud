# 인터넷(캠퍼스) → edge-01 경로: 방화벽 + 포트 포워딩.
#
# vm_guest_ip = ""를 명시하는 이유: API가 돌려주는 값은 ""인데 생략하면 null이 되어,
# 같은 규칙인데도 집합 비교에서 다른 규칙으로 보인다. 그러면 프로바이더가 기존 규칙을
# 지우고 다시 만들어(443이면 분석가 페이지가 잠깐 끊김) 불필요한 교체가 일어난다.
resource "cloudstack_firewall" "this" {
  ip_address_id = var.public_ip_id
  managed       = true

  rule {
    cidr_list = var.https_allowed_cidrs
    protocol  = "tcp"
    ports     = ["443"]
  }

  dynamic "rule" {
    for_each = var.expose_ssh ? [1] : []
    content {
      cidr_list = var.ssh_allowed_cidrs
      protocol  = "tcp"
      ports     = ["22"]
    }
  }
}

resource "cloudstack_port_forward" "this" {
  ip_address_id = var.public_ip_id
  managed       = true

  forward {
    protocol           = "tcp"
    private_port       = 443
    public_port        = 443
    virtual_machine_id = var.edge_vm_id
    vm_guest_ip        = ""
  }

  dynamic "forward" {
    for_each = var.expose_ssh ? [1] : []
    content {
      protocol           = "tcp"
      private_port       = 22
      public_port        = 22
      virtual_machine_id = var.edge_vm_id
      vm_guest_ip        = ""
    }
  }
}
