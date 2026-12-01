#!/usr/bin/env bash
# tls.tf가 만든 edge 서버 인증서(사설 CA 서명)를 edge-01의 HAProxy에 넣고 무중단으로 다시 읽힌다.
# 실행 시점: 새로 구축한 apply 직후, 그리고 만료 30일 전 plan/apply로 재발급된 뒤.
# 전제: VPN 연결, 공인 22 열림(-var expose_ssh=true), edge-01에 SSH 키 등록.
#   scripts/deploy-edge-cert.sh            # 공인 IP는 terraform output에서 읽음
#   scripts/deploy-edge-cert.sh 10.0.1.104
set -euo pipefail
cd "$(dirname "$0")/.."

ip=${1:-$(terraform output -raw public_ip)}
crt=tls/edge-fullchain.crt
key=tls/edge.key
ca=tls/persona-guard-ca.crt

# 짝이 맞지 않는 키를 넣으면 HAProxy가 443을 못 연다: 보내기 전에 확인한다.
[ "$(openssl x509 -in "$crt" -noout -pubkey | openssl sha256)" = "$(openssl pkey -in "$key" -pubout | openssl sha256)" ] \
  || { echo "인증서와 키가 짝이 아님: terraform apply를 다시 확인" >&2; exit 1; }
openssl verify -CAfile "$ca" "$crt" >/dev/null

# 이전 pem은 pg.pem.prev로 남긴다(되돌리기: 그 파일을 pg.pem으로 복사하고 같은 reload).
# 설정 검사가 실패하면 이전 pem으로 되돌리고 reload하지 않는다.
cat "$crt" "$key" | ssh "ubuntu@$ip" 'set -e
  umask 077; cat > /tmp/pg.pem.new
  sudo cp -a /etc/haproxy/pg.pem /etc/haproxy/pg.pem.prev
  sudo install -o 99 -g 99 -m 600 /tmp/pg.pem.new /etc/haproxy/pg.pem; rm -f /tmp/pg.pem.new
  if ! sudo docker exec haproxy haproxy -c -q -f /usr/local/etc/haproxy/haproxy.cfg; then
    sudo cp -a /etc/haproxy/pg.pem.prev /etc/haproxy/pg.pem; echo "haproxy 설정 검사 실패: 이전 인증서로 되돌림" >&2; exit 1
  fi
  sudo docker kill -s USR2 haproxy >/dev/null   # master-worker reload: 연결을 끊지 않는다
  # 만료 지표를 바로 갱신한다(안 하면 TlsCertExpiringSoon이 다음 정시 cron까지 계속 울린다).
  if [ -x /usr/local/sbin/pg-cert-metric ]; then sudo /usr/local/sbin/pg-cert-metric; fi'

sleep 2
served=$(echo | openssl s_client -connect "$ip:443" -CAfile "$ca" -verify_ip "$ip" -verify_return_error 2>/dev/null \
  | openssl x509 -noout -serial)
[ "$served" = "$(openssl x509 -in "$crt" -noout -serial)" ] || { echo "443에서 새 인증서가 보이지 않음 ($served)" >&2; exit 1; }
echo "ok: https://$ip 가 사설 CA 인증서($served, 만료 $(openssl x509 -in "$crt" -noout -enddate | cut -d= -f2))로 응답"
