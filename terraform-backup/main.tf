# 계정 밖 DB 백업 보관 VM. ops-01이 매일 standby의 최신 덤프를 443으로 올리고, 이 VM이 검증해 보관한다.
# 운영(terraform/)과 상태 파일·프로젝트가 따로라서 운영 쪽 apply·destroy가 이 VM과 디스크에 닿지 않는다.
# 2026-12-02 사고(운영 VM과 그 안의 백업이 함께 삭제)를 되풀이하지 않기 위한 사본이다.

data "terraform_remote_state" "main" {
  backend = "local"
  config = {
    path = var.main_state_path
  }
}

locals {
  main = data.terraform_remote_state.main.outputs
}

resource "cloudstack_instance" "backup" {
  name             = "pg-backup"
  display_name     = "pg-backup"
  project          = var.project
  zone             = var.zone
  template         = var.template
  service_offering = "Small"
  network_id       = var.network_id
  expunge          = false # 잘못 지워도 CloudStack 유예 기간 안에는 복구할 수 있게

  user_data = base64encode(templatefile("${path.module}/../infra/cloud-init/backup.sh.tftpl", {
    ssh_public_key     = trimspace(var.ssh_public_key)
    admin_cidr         = var.admin_cidr
    upload_from        = local.main.app_source_nat_ip
    offsite_public_key = trimspace(local.main.offsite_public_key)
  }))

  lifecycle {
    prevent_destroy = true
    ignore_changes  = [user_data]
  }
}

# 백업은 VM과 따로 사는 디스크에 둔다. VM을 다시 만들어도 cloud-init은 이미 파일시스템이 있는 디스크를 포맷하지 않는다.
resource "cloudstack_disk" "backup" {
  name               = "pg-backup-data"
  project            = var.project
  zone               = var.zone
  disk_offering      = "Medium"
  attach             = true
  virtual_machine_id = cloudstack_instance.backup.id

  lifecycle {
    prevent_destroy = true
  }
}
