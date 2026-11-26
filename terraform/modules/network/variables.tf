variable "zone" {
  type = string
}

variable "network_offering" {
  type = string
}

variable "networks" {
  description = "키 → CIDR. 네트워크 이름은 pg-<키>, 게이트웨이는 CIDR의 첫 주소(.1)."
  type        = map(object({ cidr = string }))
}

variable "egress" {
  description = "네트워크 키 → 밖으로 허용할 TCP/UDP 포트"
  type        = map(object({ tcp = list(string), udp = list(string) }))
}

variable "egress_hosts" {
  description = "네트워크 키 → egress 출발지로 허용할 주소(/32) 목록"
  type        = map(list(string))
}

variable "legacy_egress" {
  description = "이전 형태의 egress 규칙(/25 두 개, 80·443/TCP, 123/UDP)을 함께 유지할지 여부 (이관용)"
  type        = bool
  default     = false
}
