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

# ---- VM 안의 설치 (bootstrap.tf) ----------------------------------------------
variable "image_tag" {
  description = "앱·relay 이미지 태그(main 커밋 SHA, publish 워크플로가 GHCR에 올림). 비어 있으면 cloud-init 없이 빈 Ubuntu로 만든다."
  type        = string
  default     = ""
}

variable "ghcr_owner" {
  description = "GHCR 이미지 소유자 (ghcr.io/<owner>/persona-guard)"
  type        = string
  default     = "leesean2"
}

variable "ghcr_user" {
  description = "GHCR 로그인 사용자 (ghcr_token이 있을 때만 사용)"
  type        = string
  default     = "leesean2"
}

variable "ghcr_token" {
  description = "비공개 GHCR 패키지용 read:packages 토큰. 공개 패키지면 비워 둔다."
  type        = string
  sensitive   = true
  default     = ""
}

variable "slack_webhook_url" {
  description = "탐지 알림 Slack Webhook. 비우면 알림은 outbox에만 남는다."
  type        = string
  sensitive   = true
  default     = ""
}

variable "ops_slack_webhook_url" {
  description = "장애 경보(운영 채널) Slack Webhook. 비우면 Alertmanager 경보를 보내지 않는다."
  type        = string
  sensitive   = true
  default     = ""
}

variable "alert_detail" {
  description = "Slack으로 내보낼 탐지 알림 상세 수준. full은 신고 본문이 외부로 나가므로 막는다."
  type        = string
  default     = "reasons"
  validation {
    condition     = contains(["minimal", "reasons"], var.alert_detail)
    error_message = "alert_detail은 minimal 또는 reasons."
  }
}

variable "db_primary" {
  description = "현재 primary DB 노드(db-01 또는 db-02). 장애 전환 뒤 바꿔야 다시 만든 VM이 실제 역할과 맞는다."
  type        = string
  default     = "db-01"
}

variable "admin_cidr" {
  description = "edge-01의 nftables가 22·443을 받는 출발지 (VPN 사용자는 VR을 거쳐 10.0.0.x로 들어온다)"
  type        = string
  default     = "10.0.0.0/16"
}

variable "db_egress_https" {
  description = "db 계층의 443 egress를 잠깐 열지 여부. 처음 구축(apt, 이미지 pull)과 OS 업데이트 때만 true로 apply하고 끝나면 false로 되돌린다. 열려 있는 동안 정책 검사(deny)가 실패하는 것은 의도된 것이다."
  type        = bool
  default     = false
}

variable "offsite_host" {
  description = "계정 밖 백업 VM 주소 (terraform-backup/의 출력 backup_ip). 비우면 계정 밖 사본을 만들지 않는다."
  type        = string
  default     = ""
}
