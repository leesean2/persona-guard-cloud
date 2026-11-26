terraform {
  required_version = ">= 1.6"

  required_providers {
    cloudstack = {
      source  = "cloudstack/cloudstack"
      version = "~> 0.7.0"
    }
    random = {
      source  = "hashicorp/random"
      version = "~> 3.6"
    }
  }
}

# Solid Cloud (DKU) is Apache CloudStack. Run terraform from a PC connected to the school VPN.
provider "cloudstack" {
  api_url    = var.cs_api_url
  api_key    = var.cs_api_key
  secret_key = var.cs_secret_key
}
