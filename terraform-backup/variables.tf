variable "main_state_path" {
  description = "terraform/의 상태 파일 경로 (ops-01 전송 키와 app 계층 NAT 주소를 읽는다)"
  type        = string
}

variable "project" {
  description = "백업 VM을 둘 CloudStack 프로젝트 (운영 VM과 다른 범위: 운영 쪽 destroy가 닿지 않는다)"
  type        = string
  default     = "capstone"
}

variable "network_id" {
  description = "프로젝트의 Shared Network ID (10.0.0.0/16, 캠퍼스 대역에서 바로 닿는다)"
  type        = string
}

variable "zone" {
  description = "CloudStack zone"
  type        = string
  default     = "DKU"
}

variable "template" {
  description = "OS 템플릿"
  type        = string
  default     = "Ubuntu_24.04"
}

variable "ssh_public_key" {
  description = "관리자 SSH 공개 키 (ubuntu 사용자)"
  type        = string
}

variable "admin_cidr" {
  description = "백업 VM의 22를 받는 출발지 (VPN 사용자는 10.0.0.x로 들어온다)"
  type        = string
  default     = "10.0.0.0/16"
}
