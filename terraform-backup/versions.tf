terraform {
  required_version = ">= 1.5.0"

  required_providers {
    cloudstack = {
      source  = "cloudstack/cloudstack"
      version = "~> 0.6"
    }
  }
}

# 인증 정보는 terraform/과 같은 환경변수로 주입한다 (CLOUDSTACK_API_URL, _API_KEY, _SECRET_KEY).
provider "cloudstack" {}
