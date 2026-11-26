# 분석가 콘솔(edge-01) TLS 인증서. 자체 서명 인증서 대신 사설 CA를 코드로 만들고,
# 그 CA로 edge 서버 인증서를 발급한다. 브라우저에 CA를 한 번 신뢰시키면 경고가 사라지고,
# 갱신도 plan/apply로 한다(만료 30일 전부터 plan에 재발급이 나타남).
#
# 주의: 개인키는 terraform.tfstate에 평문으로 남는다. 상태 파일과 tls/ 폴더는 커밋·제출하지 않는다.

locals {
  edge_public_ip = data.cloudstack_ipaddress.dmz.ip_address
  tls_dir        = "${path.module}/tls"
}

resource "tls_private_key" "ca" {
  algorithm   = "ECDSA"
  ecdsa_curve = "P256"
}

resource "tls_self_signed_cert" "ca" {
  private_key_pem = tls_private_key.ca.private_key_pem

  subject {
    common_name  = "persona-guard Private CA"
    organization = "persona-guard (DKU infra course)"
  }

  is_ca_certificate     = true
  validity_period_hours = 24 * 365
  allowed_uses          = ["cert_signing", "crl_signing"]
}

resource "tls_private_key" "edge" {
  algorithm   = "ECDSA"
  ecdsa_curve = "P256"
}

resource "tls_cert_request" "edge" {
  private_key_pem = tls_private_key.edge.private_key_pem
  ip_addresses    = [local.edge_public_ip]

  subject {
    common_name  = local.edge_public_ip
    organization = "persona-guard"
  }
}

resource "tls_locally_signed_cert" "edge" {
  cert_request_pem   = tls_cert_request.edge.cert_request_pem
  ca_private_key_pem = tls_private_key.ca.private_key_pem
  ca_cert_pem        = tls_self_signed_cert.ca.cert_pem

  validity_period_hours = 24 * 90
  early_renewal_hours   = 24 * 30
  allowed_uses          = ["digital_signature", "key_encipherment", "server_auth"]
}

# 배포용 파일 (git·제출 제외: .gitignore의 terraform/tls/)
resource "local_file" "ca_cert" {
  filename        = "${local.tls_dir}/persona-guard-ca.crt"
  content         = tls_self_signed_cert.ca.cert_pem
  file_permission = "0644"
}

resource "local_file" "edge_fullchain" {
  filename        = "${local.tls_dir}/edge-fullchain.crt"
  content         = "${tls_locally_signed_cert.edge.cert_pem}${tls_self_signed_cert.ca.cert_pem}"
  file_permission = "0644"
}

resource "local_sensitive_file" "edge_key" {
  filename        = "${local.tls_dir}/edge.key"
  content         = tls_private_key.edge.private_key_pem
  file_permission = "0600"
}
