#!/usr/bin/env bash
# One real pair of devices on ephemeral loopback ports. No Python, jq or external network.
set -euo pipefail
umask 077
bin=$(cd "${1:-target/release}" && pwd)
for component in hub device client; do
  "$bin/team-workers-$component" --version
done
tmp=$(mktemp -d "${TMPDIR:-/tmp}/team-workers.XXXXXXXX")
pids=()
cleanup() {
  local p
  for p in "${pids[@]}"; do kill "$p" 2>/dev/null || true; done
  for p in "${pids[@]}"; do wait "$p" 2>/dev/null || true; done
  rm -rf "$tmp"
}
trap cleanup EXIT
trap 'exit 1' INT TERM
tmp=$(cd "$tmp" && pwd -P)
common=(env -i "HOME=$tmp" "PATH=/usr/bin:/bin" "TMPDIR=$tmp" "TW_STUN_URL=")
secret=$(od -An -N32 -tx1 /dev/urandom | tr -d '[:space:]')
[[ ${#secret} == 64 ]]
"${common[@]}" "CONTROL_TOKEN=$secret" "$bin/team-workers-hub" \
  --db "$tmp/hub.db" --ws-port 0 --http-port 0 --downloads "$tmp/downloads" >"$tmp/hub.log" 2>&1 &
pids+=("$!")
for ((i=0; i<200; i++)); do
  if grep -q '^WEB ' "$tmp/hub.log"; then break; fi
  sleep 0.05
done
base=$(awk '/^WEB /{sub(/\/login.html$/, "", $2);print $2}' "$tmp/hub.log")
ws=$(awk '/^WS /{print $2}' "$tmp/hub.log")
[[ $base == http://127.0.0.1:* && $ws == ws://127.0.0.1:*/ws ]] || { echo 'Hub did not start' >&2; exit 1; }
client() {
  "${common[@]}" "REMOTE_TOKEN=$secret" "REMOTE_SERVER=$base" "$bin/team-workers-client" --json "$@"
}
# Only extract generated ASCII identifiers, never general JSON values.
field() {
  sed -n 's/^[[:space:]]*"'"$1"'": "\([a-zA-Z0-9_-]*\)".*/\1/p'
}
ids=()
for name in left right; do
  mkdir -p "$tmp/$name/files"
  pair=$(client create "$name")
  id=$(field device_id <<<"$pair")
  key=$(field key <<<"$pair")
  [[ $id == dev-* && -n $key ]]
  ids+=("$id")
  printf '{"server_url":"%s","device_id":"%s","key":"%s","allowlist":["echo"],"allowed_roots":["files"]}\n' \
    "$ws" "$id" "$key" >"$tmp/$name/device.json"
  (
    cd "$tmp/$name"
    exec "${common[@]}" "$bin/team-workers-device" --config device.json --no-web --once
  ) >"$tmp/$name.log" 2>&1 &
  pids+=("$!")
done
for ((i=0; i<100; i++)); do
  online=$(client list | grep -c '"status": "online"' || true)
  if [[ $online == 2 ]]; then break; fi
  sleep 0.1
done
[[ $online == 2 ]] || { echo 'Devices did not come online' >&2; exit 1; }
left=${ids[0]}
right=${ids[1]}
client exec "$left" -- echo native-smoke | grep '"stdout": "native-smoke' >/dev/null
dd if=/dev/urandom of="$tmp/source" bs=65536 count=17 2>/dev/null
client upload "$left" input "$tmp/source" >/dev/null
job=$(client transfer "$left:input" "$right:output" --route relay | field id)
[[ $job == tx-* ]]
client transfer wait "$job" --timeout 30 >/dev/null
client download "$right" output "$tmp/copy" >/dev/null
cmp "$tmp/source" "$tmp/copy"
echo 'OK: two paired devices, exec, upload, relay, verified download'
