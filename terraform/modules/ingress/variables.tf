variable "public_ip_id" {
  description = "dmz 네트워크 source NAT 공인 IP의 ID"
  type        = string
}

variable "edge_vm_id" {
  type = string
}

variable "https_allowed_cidrs" {
  type = list(string)
}

variable "ssh_allowed_cidrs" {
  type = list(string)
}

variable "expose_ssh" {
  type    = bool
  default = true
}
