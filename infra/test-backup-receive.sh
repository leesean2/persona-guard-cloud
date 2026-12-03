#!/usr/bin/env bash
# Test for pg-backup-receive (infra/cloud-init/backup.sh.tftpl): runs the receiver as written in the
# template against a temp dir, with pg_restore replaced by a marker check. Run by check.sh --static.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
T=$(mktemp -d); trap 'rm -rf "$T"' EXIT

# The receiver's heredoc, with Terraform's $${ escapes undone, pointed at $T.
awk '/^cat > \/usr\/local\/sbin\/pg-backup-receive/{f=1;next} f&&/^EOF$/{exit} f' "$here/cloud-init/backup.sh.tftpl" \
  | sed -e 's/\$\${/${/g' -e "s#^d=/srv/backup#d=$T#" -e 's/mountpoint -q "\$d"/true/' \
        -e 's/pg_restore --list "\$tmp"/grep -q PGDMP "$tmp"/' > "$T/recv"
grep -q 'grep -q PGDMP' "$T/recv" || { echo "FAIL: receiver not found in template"; exit 1; }
mkdir -p "$T/daily" "$T/weekly" "$T/monthly"
fail() { echo "FAIL: $*"; exit 1; }
up() { echo "${2:-PGDMP}" | bash "$T/recv" "$1" > /dev/null 2>&1; }

# 75 consecutive days of good dumps: three calendar months, so the monthly pruning runs.
for i in $(seq 0 74); do
  up "persona_guard-$(date -ud "2026-01-01 +$i day" +%Y%m%d)T183000Z.dump" || fail "day $i rejected"
done
n() { find "$T/$1" -name '*.dump' | wc -l | tr -d ' '; }
[ "$(n daily) $(n weekly) $(n monthly)" = "7 4 2" ] || fail "kept daily/weekly/monthly = $(n daily)/$(n weekly)/$(n monthly), want 7/4/2"
[ "$(ls "$T/daily" | tail -1)" = "persona_guard-20260316T183000Z.dump" ] || fail "newest daily is not the last upload"
[ "$(ls "$T/monthly" | head -1)" = "persona_guard-20260201T183000Z.dump" ] || fail "oldest monthly is not February 1"

# Refused: path tricks, bad names, broken archives (nothing left behind). Repeats are no-ops.
! up "../etc/passwd" || fail "accepted a path"
! up "persona_guard-2026.dump" || fail "accepted a bad name"
! up "persona_guard-20270101T000000Z.dump" garbage || fail "accepted a broken archive"
[ -z "$(find "$T" -maxdepth 1 -name '.incoming*')" ] || fail "temp file left behind"
[ ! -e "$T/daily/persona_guard-20270101T000000Z.dump" ] || fail "broken archive stored"
up "persona_guard-20260316T183000Z.dump" || fail "repeat upload failed"
echo "pg-backup-receive: ok (75 days -> 7 daily, 4 weekly, 2 monthly; bad input refused)"
