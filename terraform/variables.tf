variable "zone" {
  description = "CloudStack 존 이름"
  type        = string
  default     = "DKU"
}

variable "template" {
  description = "VM 템플릿(OS 이미지) 이름"
  type        = string
  default     = "Ubuntu_24.04"
}

variable "network_offering" {
  description = "격리 네트워크 오퍼링 이름 (source NAT 포함)"
  type        = string
  default     = "DefaultIsolatedNetworkOfferingWithSourceNatService"
}

variable "https_allowed_cidrs" {
  description = "공인 IP의 443(분석가 콘솔·API)을 허용할 출발지 CIDR. 기본값은 10.0.0.0/16과 같은 범위를 /17 두 개로 적은 것(콘솔 규칙과 중복 충돌 없이 이관하기 위함)"
  type        = list(string)
  default     = ["10.0.0.0/17", "10.0.128.0/17"]
}

variable "ssh_allowed_cidrs" {
  description = "공인 IP의 22(SSH)를 허용할 출발지 CIDR. 기본값은 10.0.0.0/16과 같은 범위를 /17 두 개로 적은 것(콘솔 규칙과 중복 충돌 없이 이관하기 위함)"
  type        = list(string)
  default     = ["10.0.0.0/17", "10.0.128.0/17"]
}

variable "expose_ssh" {
  description = "공인 IP에서 edge-01의 SSH(22)를 열지 여부. 평소에는 닫아 두고, 필요할 때만 `-var expose_ssh=true`로 apply해 열었다가 작업 후 다시 apply로 닫는다. 여는 권한은 API 키를 가진 사람에게만 있다."
  type        = bool
  default     = false
}

variable "enable_anti_affinity" {
  description = "app, db VM을 서로 다른 호스트에 배치하는 anti-affinity 그룹 사용 여부 (Solid Cloud가 허용하는지 확인 후 true)"
  type        = bool
  default     = false
}

variable "ssh_public_key" {
  description = "VM 생성 시 등록할 SSH 공개키. null이면 키페어를 만들지 않는다. (공개키는 비밀이 아니지만 tfvars는 커밋하지 않는다)"
  type        = string
  default     = null
}

variable "manage_extra_nics" {
  description = "계층 간 추가 NIC(edge→app, app/ops→db)를 Terraform이 만들지 여부. 프로바이더가 NIC import를 지원하지 않으므로, 콘솔에서 만든 기존 VM을 가져와 쓰는 동안에는 false, 새로 구축(destroy 후 apply)할 때는 true."
  type        = bool
  default     = true
}

variable "legacy_egress" {
  description = "이관용: 이전 egress 규칙(계층 대역 /25, 80·443·123)을 함께 유지할지 여부. 새 규칙을 먼저 만든 뒤 false로 바꿔 지운다(허용 규칙이 비는 순간 없이 교체)."
  type        = bool
  default     = false
}

variable "adopt_existing" {
  description = "원래 계정에서 콘솔로 만든 리소스를 import 블록으로 가져올지 여부(imports.tf). 다른 계정에서 처음부터 구축할 때는 false."
  type        = bool
  default     = false
}
