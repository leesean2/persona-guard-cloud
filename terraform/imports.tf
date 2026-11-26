# 콘솔에서 만들어 둔 리소스를 상태로 가져온다 (Terraform >= 1.5의 import 블록).
# adopt_existing = true일 때만 동작한다. 아래 ID는 원래 계정(32213395)의 리소스 UUID이며 비밀 값이 아니다.
# 다른 계정에서 처음부터 구축할 때는 기본값(false) 그대로 두면 이 파일은 아무 일도 하지 않는다.
# 이미 상태에 들어간 리소스에는 import 블록이 다시 적용되지 않는다.
locals {
  existing_network_ids = {
    dmz = "7cc32280-e2cc-46e6-b324-f024010d8dde"
    app = "82b23cf1-a43c-48e3-a6c7-17f8b111f7ea"
    db  = "611b690d-1534-4fdd-909d-5db590726e06"
  }
  existing_vm_ids = {
    edge-01 = "3ac73a46-de7e-46de-ad6e-83cd4a3aa82f"
    app-01  = "3096c282-52fb-4c46-b0cc-f5617ae54bc7"
    app-02  = "19761ae2-132e-4f26-ab3f-b210c1eda0c7"
    ops-01  = "5afc5caa-46e3-4eff-8106-a948eb76e6a6"
    db-01   = "5c50eec8-599e-43ca-ba77-26d4b1e74d94"
    db-02   = "821f353e-20fb-4cf6-a8e1-094c6b8160e9"
  }
}

import {
  for_each = var.adopt_existing ? local.existing_network_ids : {}
  to       = module.network.cloudstack_network.this[each.key]
  id       = each.value
}

import {
  for_each = var.adopt_existing ? local.existing_vm_ids : {}
  to       = module.vm[each.key].cloudstack_instance.this
  id       = each.value
}

# 포트 포워딩은 공인 IP ID로 가져온다. (cloudstack_firewall / cloudstack_egress_firewall은
# 프로바이더가 import를 지원하지 않아 여기 없다. README 참고)
import {
  for_each = var.adopt_existing ? { dmz = "b1c49e05-dc46-4173-9fc2-4fdbe6f8179c" } : {}
  to       = module.ingress.cloudstack_port_forward.this
  id       = each.value
}

