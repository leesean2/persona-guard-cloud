#!/usr/bin/env python3
"""user_data 드리프트 점검: VM이 만들어질 때 받은 cloud-init과 지금 코드가 렌더링하는 것을 비교한다.

modules/vm은 user_data를 ignore_changes로 두므로, tfvars나 템플릿을 바꿔도 plan은 No changes이고
운영 중인 VM에는 반영되지 않는다. 이 스크립트가 어느 VM이 코드와 다른 스크립트로 떠 있는지 알려 준다.
다르면 렌더링한 부분을 VM에서 직접 실행했는지 확인한다(그 뒤에도 VM이 받은 원본은 그대로라 계속 '다름'으로 나온다).
읽기 전용(getVirtualMachineUserData만 호출).

  terraform show -json plan.tfplan > /tmp/plan.json   # 인증 정보가 환경변수에 있어야 함
  python3 scripts/userdata_drift.py /tmp/plan.json
종료 코드: 0 = 모두 같음, 1 = 다른 VM 있음, 2 = 실행 오류
"""
import base64, hashlib, json, sys

from egress_drift import api


def main():
    if len(sys.argv) != 2:
        print(__doc__, file=sys.stderr)
        return 2
    out = json.load(open(sys.argv[1], encoding="utf-8"))["planned_values"]["outputs"]
    ids, want = out["vm_ids"]["value"], out["user_data_sha256"]["value"]
    differ = 0
    for name in sorted(ids):
        r = api("getVirtualMachineUserData", virtualmachineid=ids[name])
        live = base64.b64decode(r["getvirtualmachineuserdataresponse"]["virtualmachineuserdata"].get("userdata") or "")
        same = hashlib.sha256(live.strip()).hexdigest() == want[name]
        differ |= not same
        print(f"{name}: {'같음' if same else '다름 (코드 변경이 이 VM에 자동 반영되지 않음)'}")
    return int(differ)


if __name__ == "__main__":
    sys.exit(main())
