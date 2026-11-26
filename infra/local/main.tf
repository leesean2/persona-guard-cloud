# Local rehearsal of infra/ on Docker (Docker Desktop or any Docker Engine):
#   cd infra/local && terraform init && terraform apply
# Same three networks, addresses and NICs as the Solid Cloud VMs. Each "VM" is a small container
# that owns the network namespace; its services join it (network_mode = container:<vm>), which
# is what --network host on the real VM amounts to. HAProxy and the replication init script
# are rendered from the same templates as the cloud deployment (../haproxy.cfg.tftpl,
# ../pg-replication-init.sh.tftpl).
#
# Not covered here (CloudStack only): VR egress rules, port forwarding, NIC hot-plug, cloud-init.

terraform {
  required_version = ">= 1.6"
  required_providers {
    docker = {
      source  = "kreuzwerker/docker"
      version = "~> 4.7"
    }
    random = {
      source  = "hashicorp/random"
      version = "~> 3.6"
    }
    tls = {
      source  = "hashicorp/tls"
      version = "~> 4.0"
    }
  }
}

provider "docker" {}

variable "app_image" {
  type        = string
  default     = ""
  description = "Use an existing image instead of building ../../Dockerfile (e.g. pg-app:local)."
}

variable "slack_webhook_url" {
  type        = string
  sensitive   = true
  default     = ""
  description = "Real Slack webhook. Empty = a fake receiver that prints alerts (docker logs pgl-fake-slack)."
}

variable "https_port" {
  type    = number
  default = 8443
}

locals {
  cidr = { dmz = "172.16.1.0/24", app = "172.16.2.0/24", db = "172.16.3.0/24" }
  # Same plan as ../main.tf.
  vm = {
    edge = { dmz = "172.16.1.10", app = "172.16.2.10" }
    app1 = { app = "172.16.2.11", db = "172.16.3.21" }
    app2 = { app = "172.16.2.12", db = "172.16.3.22" }
    db1  = { db = "172.16.3.10" }
    db2  = { db = "172.16.3.11" }
  }
  app_ips   = [local.vm.app1.app, local.vm.app2.app]
  slack_url = var.slack_webhook_url != "" ? var.slack_webhook_url : "http://172.16.1.50:9000/slack"
  app_image = var.app_image != "" ? var.app_image : docker_image.app[0].image_id
  pgargs    = ["-c", "shared_buffers=512MB", "-c", "effective_cache_size=1GB", "-c", "wal_keep_size=1GB", "-c", "max_wal_senders=5"]
}

# --- Secrets (as in ../secrets.tf) -------------------------------------------------------------
resource "random_password" "db" {
  length  = 32
  special = false
}
resource "random_password" "replication" {
  length  = 32
  special = false
}
resource "random_password" "jwt" {
  length  = 48
  special = false
}

# --- Networks: dmz reaches out (relays, published port); app and db are internal --------------
resource "docker_network" "tier" {
  for_each = local.cidr
  name     = "pgl-${each.key}"
  internal = each.key != "dmz"
  ipam_config {
    subnet = each.value
  }
}

# --- Images --------------------------------------------------------------------------------------
resource "docker_image" "app" {
  count        = var.app_image == "" ? 1 : 0
  name         = "persona-guard:local"
  keep_locally = true
  # Rebuild (and so replace the app containers) whenever the code, UI or migrations change.
  triggers = {
    src = sha1(join("", [
      for f in sort(setunion(
        fileset("${path.module}/../..", "src/**"),
        fileset("${path.module}/../..", "static/**"),
        fileset("${path.module}/../..", "migrations/**"),
        fileset("${path.module}/../..", "{Cargo.toml,Cargo.lock,Dockerfile}"),
      )) :
      filesha1("${path.module}/../../${f}")
    ]))
  }
  build {
    context    = "${path.module}/../.."
    dockerfile = "Dockerfile"
  }
}

resource "docker_image" "relay" {
  name         = "persona-guard-relay:local"
  keep_locally = true
  build {
    context    = "${path.module}/../.."
    dockerfile = "deploy/relay.Dockerfile"
  }
}

resource "docker_image" "base" {
  for_each     = toset(["alpine:3.20", "haproxy:3.0-alpine", "postgres:16-alpine", "python:3.12-alpine"])
  name         = each.value
  keep_locally = true
}

# --- "VMs": network namespace owners -----------------------------------------------------------
resource "docker_container" "vm" {
  for_each = local.vm
  name     = "pgl-${each.key}"
  hostname = each.key
  image    = docker_image.base["alpine:3.20"].image_id
  command  = ["sleep", "infinity"]
  restart  = "unless-stopped"

  # Per-namespace, so it is set on the namespace owner (cloud: /etc/sysctl.d on the VM).
  # haproxy (uid 99) binds 443 on edge.
  sysctls = each.key == "edge" ? { "net.ipv4.ip_unprivileged_port_start" = "443" } : {}

  dynamic "networks_advanced" {
    for_each = each.value
    content {
      name         = docker_network.tier[networks_advanced.key].id
      ipv4_address = networks_advanced.value
    }
  }

  # The public entry point: on Solid Cloud the VR forwards 443 here; locally the host does.
  dynamic "ports" {
    for_each = each.key == "edge" ? [1] : []
    content {
      internal = 443
      external = var.https_port
    }
  }
}

# --- edge: HAProxy + relays --------------------------------------------------------------------
resource "tls_private_key" "edge" {
  algorithm = "RSA"
  rsa_bits  = 2048
}

resource "tls_self_signed_cert" "edge" {
  private_key_pem       = tls_private_key.edge.private_key_pem
  validity_period_hours = 24 * 30
  ip_addresses          = ["127.0.0.1"]
  dns_names             = ["localhost"]
  allowed_uses          = ["server_auth", "digital_signature", "key_encipherment"]
  subject {
    common_name = "persona-guard"
  }
}

resource "docker_container" "haproxy" {
  name         = "pgl-edge-haproxy"
  image        = docker_image.base["haproxy:3.0-alpine"].image_id
  network_mode = "container:${docker_container.vm["edge"].id}"
  restart      = "unless-stopped"
  upload {
    file    = "/usr/local/etc/haproxy/haproxy.cfg"
    content = templatefile("${path.module}/../haproxy.cfg.tftpl", { app_ips = local.app_ips })
  }
  upload {
    file    = "/usr/local/etc/haproxy/pg.pem"
    content = "${tls_self_signed_cert.edge.cert_pem}${tls_private_key.edge.private_key_pem}"
  }
}

resource "docker_container" "rdap_relay" {
  name         = "pgl-edge-rdap-relay"
  image        = docker_image.relay.image_id
  network_mode = "container:${docker_container.vm["edge"].id}"
  restart      = "unless-stopped"
  env          = ["PORT=8081"]
  command      = ["python", "-u", "/relay/rdap-relay.py"]
}

resource "docker_container" "alert_relay" {
  name         = "pgl-edge-alert-relay"
  image        = docker_image.relay.image_id
  network_mode = "container:${docker_container.vm["edge"].id}"
  restart      = "unless-stopped"
  env          = ["PORT=8082", "SLACK_URL=${local.slack_url}"]
  command      = ["python", "-u", "/relay/alert-relay.py"]
}

resource "docker_container" "fake_slack" {
  count   = var.slack_webhook_url == "" ? 1 : 0
  name    = "pgl-fake-slack"
  image   = docker_image.base["python:3.12-alpine"].image_id
  restart = "unless-stopped"
  networks_advanced {
    name         = docker_network.tier["dmz"].id
    ipv4_address = "172.16.1.50"
  }
  command = ["python", "-u", "-c", <<-PY
    import http.server, json
    class H(http.server.BaseHTTPRequestHandler):
        def do_POST(self):
            b = self.rfile.read(int(self.headers["Content-Length"]))
            try: d = json.loads(b); print("SLACK:", d.get("text") or d.get("assessment") or b[:300], flush=True)
            except Exception: print("SLACK:", b[:300], flush=True)
            self.send_response(200); self.end_headers(); self.wfile.write(b"ok")
        def log_message(self, *a): pass
    http.server.HTTPServer(("0.0.0.0", 9000), H).serve_forever()
  PY
  ]
}

# --- db: primary + streaming standby -----------------------------------------------------------
resource "docker_container" "db1" {
  name         = "pgl-db1-postgres"
  image        = docker_image.base["postgres:16-alpine"].image_id
  network_mode = "container:${docker_container.vm["db1"].id}"
  restart      = "unless-stopped"
  shm_size     = 256
  env          = ["POSTGRES_USER=persona", "POSTGRES_PASSWORD=${random_password.db.result}", "POSTGRES_DB=persona_guard"]
  command      = concat(["postgres"], local.pgargs)
  upload {
    file       = "/docker-entrypoint-initdb.d/10-replication.sh"
    executable = true
    content = templatefile("${path.module}/../pg-replication-init.sh.tftpl", {
      replication_password = random_password.replication.result
      replica_ips          = [local.vm.db1.db, local.vm.db2.db]
    })
  }
}

resource "docker_container" "db2" {
  name         = "pgl-db2-postgres"
  image        = docker_image.base["postgres:16-alpine"].image_id
  network_mode = "container:${docker_container.vm["db2"].id}"
  restart      = "unless-stopped"
  shm_size     = 256
  env          = ["PGPASSWORD=${random_password.replication.result}"]
  # First start: clone the primary (same pg_basebackup as cloud-init/db.sh.tftpl), then run.
  entrypoint = ["sh", "-c", <<-SH
    set -e
    D=/var/lib/postgresql/data
    if [ ! -s "$D/PG_VERSION" ]; then
      until pg_basebackup -h ${local.vm.db1.db} -U replicator -D "$D" -R -X stream; do
        rm -rf "$D"/*; sleep 3
      done
      chown -R postgres:postgres "$D"; chmod 700 "$D"
    fi
    exec docker-entrypoint.sh postgres ${join(" ", local.pgargs)}
  SH
  ]
  depends_on = [docker_container.db1]
}

# --- app nodes ---------------------------------------------------------------------------------
resource "docker_container" "app" {
  for_each     = { app1 = "app1", app2 = "app2" }
  name         = "pgl-${each.key}-persona-guard"
  image        = local.app_image
  network_mode = "container:${docker_container.vm[each.key].id}"
  restart      = "unless-stopped"
  stop_timeout = 30
  env = [
    "DATABASE_URL=postgres://persona:${random_password.db.result}@${local.vm.db1.db}:5432/persona_guard",
    "JWT_SECRET=${random_password.jwt.result}",
    "BIND_ADDR=0.0.0.0:8080",
    "RUST_LOG=info",
    "EVAL_WORKERS=2",
    "DOMAIN_CHECKS=true",
    "RDAP_RELAY_URL=http://${local.vm.edge.app}:8081",
    "ALERT_WEBHOOK_URL=http://${local.vm.edge.app}:8082/hook",
    "ALERT_DETAIL=reasons",
  ]
  depends_on = [docker_container.db1]
}

output "analyst_url" {
  value = "https://localhost:${var.https_port}/analyst"
}

output "ready_check" {
  value = "curl -k https://localhost:${var.https_port}/ready"
}

# Mint tokens from terraform.tfstate with: powershell -ExecutionPolicy Bypass -File ../manual/mint-tokens.ps1 -State terraform.tfstate
output "jwt_secret" {
  value     = random_password.jwt.result
  sensitive = true
}
