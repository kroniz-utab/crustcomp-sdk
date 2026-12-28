#!/usr/bin/env bash
# Publish crustcomp-sdk crates to crates.io one by one in dependency order.
#
# Usage:
#   scripts/publish-crates.sh                          # publish all (skips already-published versions)
#   scripts/publish-crates.sh crust-auth crust-logging # publish only the named crates
#   DRY_RUN=1 scripts/publish-crates.sh                # cargo publish --dry-run
#
# Handles crates.io rate limits (HTTP 429) by sleeping until the retry time.
set -euo pipefail

ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)

# Dependency order: leaf crates first, facade last.
PUBLISH_ORDER=(
  crust-config
  crust-ipc
  crust-inventory
  crust-logging
  crust-marketplace
  crust-plugin-sdk
  crust-recordstream
  crust-auth
  crustcomp-sdk
)

is_published() {
  local crate=$1 version=$2 code
  code=$(curl -s -o /dev/null -w '%{http_code}' \
    -H 'User-Agent: crustcomp-sdk-publish-script' \
    "https://crates.io/api/v1/crates/$crate/$version")
  [ "$code" = "200" ]
}

pkg_version() {
  local crate=$1
  (cd "$ROOT" && cargo pkgid -p "$crate" 2>/dev/null | sed 's/.*[#@]//')
}

publish_one() {
  local crate=$1
  local version
  version=$(pkg_version "$crate")
  [ -n "$version" ] || { echo "error: cannot resolve version for $crate" >&2; return 1; }

  if [ "${DRY_RUN:-0}" != "1" ]; then
    if is_published "$crate" "$version"; then
      echo "== $crate $version already published, skipping"
      return 0
    fi
  fi

  while true; do
    local mode=""
    if [ "${DRY_RUN:-0}" = "1" ]; then mode=" (dry-run)"; fi
    echo "== publishing $crate $version$mode"
    local out rc=0
    if [ "${DRY_RUN:-0}" = "1" ]; then
      out=$(cd "$ROOT" && cargo publish -p "$crate" --dry-run --allow-dirty 2>&1) || rc=$?
    else
      out=$(cd "$ROOT" && cargo publish -p "$crate" 2>&1) || rc=$?
    fi

    if [ "$rc" -eq 0 ]; then
      echo "== published $crate $version"
      return 0
    fi

    local after
    after=$(printf '%s\n' "$out" | grep -oP 'try again after \K.*?GMT' | head -1 || true)
    if [ -n "$after" ]; then
      local target now delay
      target=$(date -u -d "$after" +%s)
      now=$(date -u +%s)
      delay=$((target - now + 10))
      [ "$delay" -lt 10 ] && delay=10
      echo "== rate limited; sleeping ${delay}s until $after"
      sleep "$delay"
      continue
    fi

    printf '%s\n' "$out" | tail -20 >&2
    echo "error: cargo publish -p $crate failed" >&2
    return 1
  done
}

if [ "$#" -gt 0 ]; then
  selected=("$@")
else
  selected=("${PUBLISH_ORDER[@]}")
fi

# Refuse to publish crates that lack the licence files.
check_dir=$(mktemp -d)
trap 'rm -rf "$check_dir"' EXIT
allow_dirty=()
if [ "${DRY_RUN:-0}" = "1" ]; then allow_dirty=(--allow-dirty); fi
(cd "$ROOT" && cargo package --workspace --no-verify --target-dir "$check_dir" "${allow_dirty[@]}")
"$ROOT/scripts/check-packages.sh" "$check_dir/package"

for crate in "${selected[@]}"; do
  found=0
  for known in "${PUBLISH_ORDER[@]}"; do
    [ "$crate" = "$known" ] && { found=1; break; }
  done
  [ "$found" -eq 1 ] || { echo "error: unknown crate '$crate'" >&2; exit 1; }
  publish_one "$crate"
done

echo "done."
