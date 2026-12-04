#!/usr/bin/env bash
# 제출용 zip을 만든다: git이 추적하는 파일만 담고(git archive), 시크릿·상태 파일이 없는지 검사한다.
#   scripts/package-submission.sh [출력파일] [추가할 폴더...]
# 추가 폴더(리포트 PDF, 캡처 등)도 같은 검사를 거친다.
# 과제 주의사항: API 키, 비밀번호, tfvars, tfstate, kubeconfig 실제 값이 들어가면 10점 감점.
set -euo pipefail

out="${1:-32213395_이은성_최종과제.zip}"
shift || true
case "$out" in /*) ;; *) out="$PWD/$out" ;; esac
extras=()
for e in "$@"; do extras+=("$(cd "$(dirname "$e")" && pwd)/$(basename "$e")"); done

cd "$(git rev-parse --show-toplevel)"

if [ -n "$(git status --porcelain --untracked-files=no)" ]; then
  echo "커밋하지 않은 변경이 있습니다. 커밋 후 다시 실행하세요 (git archive는 커밋된 내용만 담습니다)." >&2
  exit 1
fi

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
mkdir -p "$work/pkg"
git archive --format=tar HEAD | tar -x -C "$work/pkg"
for extra in ${extras[@]+"${extras[@]}"}; do
  cp -r "$extra" "$work/pkg/"
done

cd "$work/pkg"
fail=0

# 1) 들어가면 안 되는 파일 이름
forbidden=$(find . \( \
    -name '.env' -o -name '.env.*' -o \
    -name '*.tfstate' -o -name '*.tfstate.*' -o \
    \( -name '*.tfvars' -a ! -name '*.tfvars.example' \) -o -name '*.tfvars.json' -o \
    -name '.terraform' -o -name '*.tfplan' -o \
    -name 'kubeconfig' -o -name '*.kubeconfig' -o \
    -name 'id_rsa' -o -name 'id_ed25519' -o -name '*.key' \
  \) -print)
if [ -n "$forbidden" ]; then
  echo "[차단] 제출하면 안 되는 파일:" >&2; echo "$forbidden" >&2; fail=1
fi

# 2) 내용에 남은 실제 값 (예시 파일의 빈 값은 통과)
patterns='hooks\.slack\.com/services/T[A-Z0-9]+/|CLOUDSTACK_(API|SECRET)_KEY="[A-Za-z0-9_-]{20,}"|-----BEGIN [A-Z ]*PRIVATE KEY-----|xox[baprs]-[0-9A-Za-z-]{10,}'
hits=$(grep -rInE "$patterns" . 2>/dev/null || true)
if [ -n "$hits" ]; then
  # 값은 출력하지 않는다: 터미널·CI 로그에 시크릿이 다시 남는 것을 막기 위해 파일:줄만 보인다 (S4, 2026-12-04).
  echo "[차단] 시크릿으로 보이는 값 (위치만 표시):" >&2; echo "$hits" | cut -d: -f1,2 >&2; fail=1
fi

if [ "$fail" -ne 0 ]; then
  echo "제출 파일을 만들지 않았습니다. 위 항목을 제거하거나 마스킹하세요." >&2
  exit 1
fi

cd "$work"
python3 -c "import shutil,sys; shutil.make_archive(sys.argv[1], 'zip', 'pkg')" "$work/out"
cp "$work/out.zip" "$out"
echo "만들었습니다: $out ($(find pkg -type f | wc -l)개 파일)"
