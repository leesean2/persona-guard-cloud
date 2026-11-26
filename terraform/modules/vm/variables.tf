variable "name" {
  type = string
}

variable "zone" {
  type = string
}

variable "template" {
  type = string
}

variable "service_offering" {
  type = string
}

variable "network_id" {
  description = "기본(eth0) NIC가 붙을 네트워크 ID"
  type        = string
}

variable "ip_address" {
  description = "기본 NIC의 고정 사설 IP"
  type        = string
}

variable "extra_nics" {
  description = "추가 NIC (키는 임의 이름). 계층 간 통신 경로가 된다."
  type = map(object({
    network_id = string
    ip_address = string
  }))
  default = {}
}

variable "keypair" {
  type    = string
  default = null
}

variable "user_data" {
  description = "cloud-init 등 부팅 시 스크립트 (2단계에서 역할별 템플릿으로 채운다)"
  type        = string
  default     = null
}

variable "affinity_group_names" {
  type    = list(string)
  default = []
}

variable "expunge" {
  description = "destroy 시 VM을 즉시 완전 삭제해 쿼터를 돌려받는다"
  type        = bool
  default     = true
}
