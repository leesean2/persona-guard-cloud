#!/usr/bin/env python3
"""egress 드리프트 점검: CloudStack에 있는 egress 규칙 중 Terraform 상태에 없는 것을 찾는다.

cloudstack_egress_firewall은 프로바이더 버그 때문에 managed = false라서, 콘솔에서 추가한 규칙이
plan에 나오지 않는다. 이 스크립트가 그 공백을 메운다. 읽기 전용(list API만 호출).

  terraform show -json > /tmp/state.json   # 인증 정보가 환경변수에 있어야 함
  python3 scripts/egress_drift.py /tmp/state.json
종료 코드: 0 = 드리프트 없음, 1 = 코드 밖 규칙 있음, 2 = 실행 오류
"""
import base64, hashlib, hmac, json, os, sys, urllib.parse, urllib.request


def api(command, **params):
    if not (command.startswith("list") or command == "getVirtualMachineUserData"):
        raise SystemExit("read-only: list*·getVirtualMachineUserData만 허용")
    params.update(command=command, response="json", apikey=os.environ["CLOUDSTACK_API_KEY"])
    q = "&".join(f"{k}={urllib.parse.quote(str(v), safe='')}" for k, v in sorted(params.items()))
    sig = base64.b64encode(
        hmac.new(os.environ["CLOUDSTACK_SECRET_KEY"].encode(), q.lower().encode(), hashlib.sha1).digest()
    ).decode()
    url = f"{os.environ['CLOUDSTACK_API_URL']}?{q}&signature={urllib.parse.quote(sig, safe='')}"
    with urllib.request.urlopen(url, timeout=20) as r:
        return json.load(r)


def resources(module):
    yield from module.get("resources", [])
    for child in module.get("child_modules", []):
        yield from resources(child)


def main():
    if len(sys.argv) != 2:
        print(__doc__, file=sys.stderr)
        return 2
    state = json.load(open(sys.argv[1]))
    root = state.get("values", {}).get("root_module", {})
    managed = {}  # network_id -> set(rule uuid)
    for r in resources(root):
        if r["type"] != "cloudstack_egress_firewall":
            continue
        ids = {u for rule in r["values"].get("rule", []) for u in rule.get("uuids", {}).values()}
        managed[r["values"]["network_id"]] = (r["address"], ids)
    if not managed:
        print("상태에 egress 리소스가 없습니다", file=sys.stderr)
        return 2

    drift = 0
    for net_id, (addr, ids) in sorted(managed.items(), key=lambda x: x[1][0]):
        live = api("listEgressFirewallRules", networkid=net_id, listall="true")
        rules = live.get("listegressfirewallrulesresponse", {}).get("firewallrule", [])
        extra = [x for x in rules if x["id"] not in ids]
        missing = ids - {x["id"] for x in rules}
        print(f"{addr}: 실제 {len(rules)}개, 코드 {len(ids)}개")
        for x in extra:
            drift = 1
            print(f"  [코드 밖] {x['id']} {x['protocol']} {x.get('startport', '')}-{x.get('endport', '')} "
                  f"src={x.get('cidrlist', '')} dst={x.get('destcidrlist', '') or 'any'}")
        for u in sorted(missing):
            drift = 1
            print(f"  [사라짐] {u} (상태에는 있는데 실제로 없음 → terraform plan으로 복구)")
    print("드리프트 없음" if not drift else "드리프트 발견")
    return drift


if __name__ == "__main__":
    sys.exit(main())
